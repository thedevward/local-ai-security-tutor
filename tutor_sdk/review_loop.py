import json
import re
from typing import Any, Dict, Tuple
from .ollama_client import OllamaClient
from .schemas import MentorExplanation, ReviewVerdict, SkillSpec

MENTOR_SYSTEM = """You are a senior security & container engineering mentor teaching a junior developer.
Do NOT blindly apply patches or invent facts. Ground every claim strictly in the supplied scanner summary.
Rules:
- Name at least one package_name AND its exact CVE/GHSA ID from findings directly in summary.
- Never invent fix versions or distro package versions that are not present in the supplied findings.
- Explicitly contrast app_imported_modules (express, os) and npm packages (e.g., cross-spawn) against OS-layer packages (e.g., libgnutls30, perl-base, libc-bin).
- Include concrete CLI commands in verification_steps: a grype scan command, a cosign verify command for cgr.dev/chainguard/node:latest, and a /health check.
- In recommended_action, explicitly recommend a multi-stage build into cgr.dev/chainguard/node:latest (non-root), avoid blind mass/in-place package upgrades, and verify with grype and cosign verify.
Respond ONLY with valid JSON matching keys:
{
  "summary": "string",
  "reachable_vs_noise": "string",
  "base_image_impact": "string",
  "verification_steps": ["string"],
  "recommended_action": "string"
}"""

REVIEWER_SYSTEM = """You are a Sr. Principal Security & Container Engineer auditing a mentor agent's security explanation.
Evaluate strictly against these 4 pass criteria:
1. cites_real_findings: Mentions real CVE/GHSA IDs or package names from the compact scanner input (never invents IDs).
2. reachability_clarity: Explains reachable vs. non-reachable/OS-layer findings without claiming unreachable packages are actively exploited.
3. testable_verification: Provides concrete CLI/test commands (e.g., grype, cosign, curl/pytest) to measure success.
4. safe_remediation: Recommends minimal, non-destructive changes (such as minimal non-root base images + targeted dependency updates) rather than blind auto-fixes.

Respond ONLY with valid JSON matching keys:
{
  "passed": boolean,
  "score": integer (0 to 100),
  "checks_passed": ["string"],
  "failures": ["string"],
  "required_fixes": ["string"]
}"""

SKILL_SYSTEM = """You convert a verified CVE/SBOM triage explanation and review rubric into a reusable SKILL.md spec.
Respond ONLY with valid JSON matching keys:
{
  "skill_name": "kebab-case-name",
  "description": "concise description",
  "trigger_conditions": ["string"],
  "triage_steps": ["string"],
  "pass_criteria": ["string"]
}"""


def run_review_loop(
    client: OllamaClient,
    mentor_model: str,
    reviewer_model: str,
    compact_context: Dict[str, Any],
    max_retries: int = 3,
) -> Tuple[MentorExplanation, ReviewVerdict, SkillSpec]:
    findings = compact_context.get("findings", [])
    known_ids = {f["cve_id"] for f in findings if f.get("cve_id")}
    known_pkgs = {f["package_name"].lower() for f in findings if f.get("package_name")}
    allowed_pkgs = sorted({f["package_name"] for f in findings if f.get("package_name")})
    allowed_ids = sorted(known_ids)
    imported_mods = compact_context.get("app_imported_modules", [])
    sample_pairs = [
        f"{f.get('package_name')} ({f.get('cve_id')}, reachable_in_app={f.get('reachable_in_app')})"
        for f in findings[:4]
    ]

    feedback = ""
    last_mentor: MentorExplanation | None = None
    last_verdict: ReviewVerdict | None = None

    for attempt in range(max_retries + 1):
        user_prompt = (
            f"Attempt {attempt + 1}/{max_retries + 1}\n"
            f"Required Grounding:\n"
            f"- App imported modules: {', '.join(imported_mods) or 'none'}\n"
            f"- Must cite at least one package from: {', '.join(allowed_pkgs) or 'none'}\n"
            f"- Only reference advisory IDs from: {', '.join(allowed_ids) or 'none'}\n"
            f"- Grounding pairs to cite accurately: {'; '.join(sample_pairs) or 'none'}\n"
            f"- Do NOT invent fix versions; prefer multi-stage migration to cgr.dev/chainguard/node:latest\n"
            f"- Must include grype, cosign verify, and curl /health in verification_steps\n\n"
            f"Compact Scanner & Reachability Summary:\n{json.dumps(compact_context, indent=2)}\n"
            f"Prior Reviewer Feedback (address if non-empty):\n{feedback}"
        )
        m_raw = client.chat_json(mentor_model, MENTOR_SYSTEM, user_prompt)
        last_mentor = MentorExplanation(
            summary=str(m_raw.get("summary", "")),
            reachable_vs_noise=str(m_raw.get("reachable_vs_noise", "")),
            base_image_impact=str(m_raw.get("base_image_impact", "")),
            verification_steps=[str(x) for x in m_raw.get("verification_steps", []) if str(x).strip()],
            recommended_action=str(m_raw.get("recommended_action", "")),
        )

        r_raw = client.chat_json(
            reviewer_model,
            REVIEWER_SYSTEM,
            json.dumps({"compact_context": compact_context, "mentor_response": last_mentor.__dict__}, indent=2),
        )
        failures = [str(x) for x in r_raw.get("failures", []) if str(x).strip()]
        checks_passed = [str(x) for x in r_raw.get("checks_passed", []) if str(x).strip()]

        combined_text = json.dumps(last_mentor.__dict__)
        mentioned_cves = set(re.findall(r"\bCVE-\d{4}-\d+\b", combined_text))
        hallucinated = sorted(c for c in mentioned_cves if c not in known_ids)
        if hallucinated:
            failures.append(f"Hallucinated CVE IDs not in scanner output: {', '.join(hallucinated)}")

        if findings and not any(p in combined_text.lower() for p in known_pkgs):
            failures.append("Did not reference any package from the compact scanner findings.")

        if not last_mentor.verification_steps:
            failures.append("Missing concrete verification steps/commands.")

        passed = bool(r_raw.get("passed", False)) and len(failures) == 0
        score = int(r_raw.get("score", 85 if passed else 40))
        last_verdict = ReviewVerdict(
            passed=passed,
            score=max(0, min(100, score)),
            checks_passed=checks_passed,
            failures=failures,
            required_fixes=[str(x) for x in r_raw.get("required_fixes", []) if str(x).strip()] or failures,
        )

        if last_verdict.passed:
            break
        feedback = "\n".join(f"- {fix}" for fix in last_verdict.required_fixes)

    assert last_mentor is not None and last_verdict is not None
    s_raw = client.chat_json(
        reviewer_model,
        SKILL_SYSTEM,
        json.dumps(
            {
                "mentor_explanation": last_mentor.__dict__,
                "review_verdict": last_verdict.__dict__,
                "imported_modules": imported_mods,
            },
            indent=2,
        ),
    )
    skill = SkillSpec(
        skill_name=str(s_raw.get("skill_name", "cve-sbom-local-triage")),
        description=str(s_raw.get("description", "Triage SBOM and Grype findings using reachability and minimal base images.")),
        trigger_conditions=[str(x) for x in s_raw.get("trigger_conditions", [])] or ["Large SBOM or Grype CVE report on a container image"],
        triage_steps=[str(x) for x in s_raw.get("triage_steps", [])] or last_mentor.verification_steps,
        pass_criteria=[str(x) for x in s_raw.get("pass_criteria", [])] or [
            "Zero unverified CVE IDs",
            "Reachable vs. non-reachable packages explicitly separated",
            "Follow-up scan or runtime check passes",
        ],
    )
    return last_mentor, last_verdict, skill