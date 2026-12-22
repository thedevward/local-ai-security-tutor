import json
from pathlib import Path
from tutor_sdk import extract_compact_findings, run_review_loop, write_skill_md


class StubOllamaClient:
    def __init__(self) -> None:
        self.mentor_calls = 0

    def chat_json(
        self,
        model: str,
        system_prompt: str,
        user_prompt: str,
        temperature: float = 0.1,
        num_ctx: int = 4096,
    ):
        if "review_verdict" in user_prompt:
            return {
                "skill_name": "minimal-node-cve-triage",
                "description": "Triage Node container CVEs using reachability and Chainguard base images.",
                "trigger_conditions": ["Grype reports findings on a Node container image"],
                "triage_steps": [
                    "Filter to reachable app dependencies",
                    "Compare against minimal base image",
                    "Verify with grype and cosign",
                ],
                "pass_criteria": [
                    "No hallucinated CVEs",
                    "Reachability explicitly evaluated",
                    "Verification command included",
                ],
            }

        if "mentor_response" in user_prompt:
            if "CVE-2099-99999" in user_prompt:
                return {
                    "passed": False,
                    "score": 30,
                    "checks_passed": ["testable_verification"],
                    "failures": ["Cited unverified CVE-2099-99999"],
                    "required_fixes": ["Only reference CVE-2024-12345 and zlib1g from scanner input."],
                }
            return {
                "passed": True,
                "score": 95,
                "checks_passed": [
                    "cites_real_findings",
                    "reachability_clarity",
                    "testable_verification",
                    "safe_remediation",
                ],
                "failures": [],
                "required_fixes": [],
            }

        self.mentor_calls += 1
        if self.mentor_calls == 1:
            return {
                "summary": "Mentions CVE-2099-99999 by mistake.",
                "reachable_vs_noise": "Most OS packages are not called directly.",
                "base_image_impact": "Moving to cgr.dev/chainguard/node:latest removes shell/apt tools.",
                "verification_steps": ["grype tutor-hardened:local"],
                "recommended_action": "Switch to minimal non-root base image.",
            }
        return {
            "summary": (
                "CVE-2024-12345 in zlib1g is not directly imported by app/server.js; "
                "triage via base image reduction rather than blind bumps."
            ),
            "reachable_vs_noise": (
                "app/server.js only requires express; zlib1g is not directly referenced "
                "in application code."
            ),
            "base_image_impact": (
                "cgr.dev/chainguard/node:latest runs as non-root node and strips "
                "unneeded distro packages."
            ),
            "verification_steps": [
                "grype tutor-hardened:local --only-fixed",
                "cosign verify cgr.dev/chainguard/node:latest",
            ],
            "recommended_action": (
                "Use multi-stage build into cgr.dev/chainguard/node:latest and verify signatures."
            ),
        }


def test_filter_and_loop_catches_hallucination_and_writes_skill(tmp_path: Path):
    grype_file = tmp_path / "grype.json"
    app_file = tmp_path / "server.js"
    grype_file.write_text(
        json.dumps(
            {
                "matches": [
                    {
                        "vulnerability": {
                            "id": "CVE-2024-12345",
                            "severity": "High",
                            "fix": {"versions": ["1.0.2"]},
                        },
                        "artifact": {"name": "zlib1g", "version": "1.2.13"},
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    app_file.write_text('const express = require("express");\n', encoding="utf-8")

    compact = extract_compact_findings(grype_file, app_file)
    assert compact["findings"][0]["cve_id"] == "CVE-2024-12345"
    assert compact["findings"][0]["reachable_in_app"] is False

    mentor, verdict, skill = run_review_loop(
        StubOllamaClient(), "llama3.1:8b", "qwen2.5-coder:7b", compact
    )
    assert verdict.passed is True, f"verdict={verdict!r} mentor={mentor!r}"
    assert verdict.failures == []
    assert "CVE-2024-12345" in mentor.summary

    skill_file = write_skill_md(skill, tmp_path / "skills")
    assert skill_file.exists()
    assert "minimal-node-cve-triage" in skill_file.read_text(encoding="utf-8")


def test_reachable_vs_unreachable_imports(tmp_path: Path):
    grype_file = tmp_path / "grype.json"
    app_file = tmp_path / "server.js"
    grype_file.write_text(
        json.dumps(
            {
                "matches": [
                    {
                        "vulnerability": {
                            "id": "CVE-2024-11111",
                            "severity": "Critical",
                            "fix": {"versions": ["4.21.2"]},
                        },
                        "artifact": {"name": "express", "version": "4.21.1"},
                    },
                    {
                        "vulnerability": {
                            "id": "CVE-2024-22222",
                            "severity": "High",
                            "fix": {"versions": ["2.4.12"]},
                        },
                        "artifact": {"name": "tar", "version": "2.4.10"},
                    },
                ]
            }
        ),
        encoding="utf-8",
    )
    app_file.write_text('const express = require("express");\n', encoding="utf-8")

    compact = extract_compact_findings(grype_file, app_file)
    by_pkg = {item["package_name"]: item for item in compact["findings"]}

    assert compact["app_imported_modules"] == ["express"]
    assert by_pkg["express"]["reachable_in_app"] is True
    assert by_pkg["tar"]["reachable_in_app"] is False