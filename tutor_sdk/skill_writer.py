import re
from pathlib import Path
from .schemas import SkillSpec


def _slugify(name: str) -> str:
    slug = re.sub(r"[^a-z0-9-]+", "-", name.lower()).strip("-")
    return slug or "cve-sbom-local-triage"


def write_skill_md(skill: SkillSpec, out_dir: Path) -> Path:
    slug = _slugify(skill.skill_name)
    skill_dir = out_dir / slug
    skill_dir.mkdir(parents=True, exist_ok=True)
    skill_path = skill_dir / "SKILL.md"

    triggers_md = "\n".join(f"- {t}" for t in skill.trigger_conditions)
    steps_md = "\n".join(f"{idx + 1}. {s}" for idx, s in enumerate(skill.triage_steps))
    criteria_md = "\n".join(f"- [ ] {c}" for c in skill.pass_criteria)

    content = f"""---
name: {slug}
description: {skill.description}
---

# {slug}

## When to Trigger
{triggers_md}

## Triage Workflow
{steps_md}

## Pass Criteria (Definition of Done)
{criteria_md}
"""
    skill_path.write_text(content, encoding="utf-8")
    return skill_path