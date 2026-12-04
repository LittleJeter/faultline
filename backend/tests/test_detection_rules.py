import pytest
import yaml

from app.config import BACKEND_DIR
from app.detections.engine import load_rules, matches_event
from app.detections.validate_rules import validate_all


def _load_cases():
    rules = {r.id: r for r in load_rules()}
    out = []
    for p in sorted((BACKEND_DIR / "detections" / "tests").glob("*.yaml")):
        data = yaml.safe_load(p.read_text(encoding="utf-8"))
        rule = rules[data["rule_id"]]
        for case in data["cases"]:
            out.append(
                pytest.param(
                    rule,
                    case["events"],
                    bool(case["should_trigger"]),
                    id=f"{rule.id}::{case['name']}",
                )
            )
    return out


def test_validate_all_rules_passes():
    ok, errors = validate_all()
    assert ok, f"Rule validation failed: {errors}"


@pytest.mark.parametrize(("rule", "events", "should_trigger"), _load_cases())
def test_rule_fixture_cases(rule, events, should_trigger):
    hit = any(matches_event(rule, ev) for ev in events)
    assert hit is should_trigger
