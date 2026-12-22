import argparse
import json
import os
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tutor_sdk import OllamaClient, extract_compact_findings, run_review_loop, write_skill_md


def main() -> None:
    parser = argparse.ArgumentParser(description="Run Local Mentor + Review-Agent loop on Grype/SBOM output")
    parser.add_argument("--grype-json", required=True, type=Path)
    parser.add_argument("--sbom-json", required=False, type=Path)
    parser.add_argument("--app-file", required=True, type=Path)
    parser.add_argument("--out-dir", required=True, type=Path)
    parser.add_argument("--ollama-url", default=os.getenv("OLLAMA_HOST", "http://127.0.0.1:11434"))
    parser.add_argument("--mentor-model", default=os.getenv("MENTOR_MODEL", "llama3.1:8b"))
    parser.add_argument("--reviewer-model", default=os.getenv("REVIEWER_MODEL", "qwen2.5-coder:7b"))
    parser.add_argument("--max-findings", type=int, default=8)
    args = parser.parse_args()

    compact = extract_compact_findings(args.grype_json, args.app_file, max_findings=args.max_findings)
    client = OllamaClient(base_url=args.ollama_url)
    mentor, verdict, skill = run_review_loop(
        client=client,
        mentor_model=args.mentor_model,
        reviewer_model=args.reviewer_model,
        compact_context=compact,
    )

    args.out_dir.mkdir(parents=True, exist_ok=True)
    report_path = args.out_dir / "review_report.json"
    report_path.write_text(
        json.dumps(
            {
                "compact_context": compact,
                "mentor": mentor.__dict__,
                "verdict": verdict.__dict__,
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    print(f"Review passed: {verdict.passed} (score={verdict.score})")
    print(f"Report written to: {report_path}")

    if not verdict.passed:
        print("Skill generation skipped because review did not pass.")
        print("Failures:", verdict.failures)
        raise SystemExit(1)

    skill_path = write_skill_md(skill, args.out_dir)
    print(f"Skill written to: {skill_path}")


if __name__ == "__main__":
    main()