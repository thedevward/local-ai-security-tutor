from dataclasses import dataclass, field
from typing import List


@dataclass
class CveFinding:
    cve_id: str
    severity: str
    package_name: str
    installed_version: str
    fix_versions: List[str]
    reachable_in_app: bool
    evidence: str


@dataclass
class MentorExplanation:
    summary: str
    reachable_vs_noise: str
    base_image_impact: str
    verification_steps: List[str]
    recommended_action: str


@dataclass
class ReviewVerdict:
    passed: bool
    score: int
    checks_passed: List[str]
    failures: List[str]
    required_fixes: List[str]


@dataclass
class SkillSpec:
    skill_name: str
    description: str
    trigger_conditions: List[str]
    triage_steps: List[str]
    pass_criteria: List[str]