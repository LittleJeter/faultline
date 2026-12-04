import re
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, Field, field_validator

from app.config import settings

MITRE_RE = re.compile(r"^T\d{4}(\.\d{3})?$")
RULE_ID_RE = re.compile(r"^FL-DET-\d{3}$")


class MitreRef(BaseModel):
    tactic: str
    technique_id: str
    technique_name: str

    @field_validator("technique_id")
    @classmethod
    def check_mitre(cls, v: str) -> str:
        if not MITRE_RE.match(v):
            raise ValueError(f"Invalid MITRE technique ID: {v}")
        return v


class DetectionRule(BaseModel):
    id: str
    name: str
    description: str
    severity: Literal["critical", "high", "medium", "low"]
    enabled_by_default: bool = True
    primitives: list[str] = Field(min_length=1)
    mitre_attack: MitreRef
    match: dict[str, Any] = Field(default_factory=dict)
    any_of: list[dict[str, Any]] = Field(default_factory=list)
    false_positives: list[str] = Field(default_factory=list)
    rationale: str = ""
    raw_yaml: str = Field(default="", exclude=True)
    source_file: str = Field(default="", exclude=True)

    @field_validator("id")
    @classmethod
    def check_id(cls, v: str) -> str:
        if not RULE_ID_RE.match(v):
            raise ValueError(f"Invalid rule ID '{v}' (expected FL-DET-###)")
        return v


def load_rules(rules_dir: Path | None = None) -> list[DetectionRule]:
    target = rules_dir or settings.rules_dir
    if not target.exists():
        return []
    rules: list[DetectionRule] = []
    seen: set[str] = set()
    for p in sorted(target.glob("*.yaml")):
        raw = p.read_text(encoding="utf-8")
        data = yaml.safe_load(raw)
        rule = DetectionRule.model_validate(data)
        if rule.id in seen:
            raise ValueError(f"Duplicate rule ID {rule.id}")
        seen.add(rule.id)
        rule.raw_yaml = raw
        rule.source_file = p.name
        rules.append(rule)
    return rules


def _get_nested(event: dict[str, Any], path: str) -> Any:
    cur: Any = event
    for part in path.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    return cur


def _check_pred(actual: Any, expected: Any) -> bool:
    if isinstance(expected, dict):
        for op, val in expected.items():
            if op == "in" and actual not in val:
                return False
            elif op == "contains":
                if actual is None:
                    return False
                hay = str(actual).lower()
                targets = val if isinstance(val, list) else [val]
                if not any(str(t).lower() in hay for t in targets):
                    return False
            elif op == "exists":
                present = actual is not None and actual != ""
                if present != bool(val):
                    return False
            elif op == "eq" and actual != val:
                return False
        return True
    if isinstance(expected, list):
        return actual in expected
    return actual == expected


def matches_event(rule: DetectionRule, event: dict[str, Any]) -> bool:
    # Ignore failed CloudTrail API calls
    if event.get("errorCode"):
        return False
    for k, exp in rule.match.items():
        if not _check_pred(_get_nested(event, k), exp):
            return False
    if rule.any_of:
        return any(
            all(_check_pred(_get_nested(event, k), exp) for k, exp in branch.items())
            for branch in rule.any_of
        )
    return True


def to_sigma(rule: DetectionRule) -> str:
    selection: dict[str, Any] = {}
    for k, v in rule.match.items():
        selection[k] = v["in"] if isinstance(v, dict) and "in" in v else v
    if rule.any_of and not selection:
        selection = {k: (v["in"] if isinstance(v, dict) and "in" in v else v) for k, v in rule.any_of[0].items()}
    doc = {
        "title": f"{rule.name} (Starting Point)",
        "id": rule.id.lower(),
        "status": "experimental",
        "description": rule.description.strip(),
        "logsource": {"product": "aws", "service": "cloudtrail"},
        "detection": {"selection": selection, "condition": "selection"},
        "falsepositives": rule.false_positives,
        "level": rule.severity,
        "tags": [
            f"attack.{rule.mitre_attack.tactic.lower().replace(' ', '_')}",
            f"attack.{rule.mitre_attack.technique_id.lower()}",
        ],
    }
    return yaml.safe_dump(doc, sort_keys=False).strip()
