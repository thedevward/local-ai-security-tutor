import json
import re
from pathlib import Path
from typing import Any, Dict, List
from .schemas import CveFinding


def _find_imported_modules(app_code: str) -> List[str]:
    modules = set()
    for match in re.findall(r"""require\(\s*["']([^"']+)["']\s*\)""", app_code):
        modules.add(match.split("/")[0].lower())
    for match in re.findall(r"""from\s+["']([^"']+)["']""", app_code):
        modules.add(match.split("/")[0].lower())
    return sorted(modules)


def extract_compact_findings(
    grype_json_path: Path,
    app_code_path: Path,
    max_findings: int = 12,
) -> Dict[str, Any]:
    raw = json.loads(grype_json_path.read_text(encoding="utf-8"))
    app_code = app_code_path.read_text(encoding="utf-8") if app_code_path.exists() else ""
    imported = _find_imported_modules(app_code)

    matches = raw.get("matches", [])
    severity_rank = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Negligible": 4}

    sorted_matches = sorted(
        matches,
        key=lambda m: severity_rank.get(m.get("vulnerability", {}).get("severity", "Negligible"), 99),
    )

    findings: List[CveFinding] = []
    for item in sorted_matches[:max_findings]:
        vuln = item.get("vulnerability", {})
        art = item.get("artifact", {})
        pkg = art.get("name", "unknown")
        pkg_lower = pkg.lower()
        reachable = pkg_lower in imported or any(pkg_lower in line.lower() for line in app_code.splitlines())

        evidence = (
            f"Package '{pkg}' is directly imported/referenced in {app_code_path.name}"
            if reachable
            else f"No direct import/reference to '{pkg}' found in {app_code_path.name}; likely OS/transitive/unused"
        )

        fix_versions = vuln.get("fix", {}).get("versions", []) if isinstance(vuln.get("fix"), dict) else []
        findings.append(
            CveFinding(
                cve_id=vuln.get("id", "UNKNOWN"),
                severity=vuln.get("severity", "Unknown"),
                package_name=pkg,
                installed_version=art.get("version", "unknown"),
                fix_versions=fix_versions[:3],
                reachable_in_app=reachable,
                evidence=evidence,
            )
        )

    return {
        "total_matches": len(matches),
        "app_imported_modules": imported,
        "findings": [f.__dict__ for f in findings],
    }