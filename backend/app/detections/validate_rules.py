"""CLI validator for Faultline Detection-as-Code rules and positive/negative fixtures."""

import sys
from pathlib import Path

import yaml

from app.config import BACKEND_DIR, settings
from app.detections.engine import load_rules, matches_event


def validate_all(rules_dir: Path | None = None, tests_dir: Path | None = None) -> tuple[bool, list[str]]:
    r_dir = rules_dir or settings.rules_dir
    t_dir = tests_dir or (BACKEND_DIR / "detections" / "tests")
    errors: list[str] = []

    try:
        rules = load_rules(r_dir)
    except Exception as exc:
        return False, [f"Schema error: {exc}"]

    if not rules:
        return False, [f"No rules found in {r_dir}"]

    by_id = {r.id: r for r in rules}
    cov = {r.id: {"pos": 0, "neg": 0} for r in rules}

    if not t_dir.exists():
        return False, [f"Missing tests directory: {t_dir}"]

    for tf in sorted(t_dir.glob("*.yaml")):
        payload = yaml.safe_load(tf.read_text(encoding="utf-8"))
        rid = payload.get("rule_id")
        if rid not in by_id:
            errors.append(f"{tf.name}: unknown rule_id {rid}")
            continue
        rule = by_id[rid]
        for case in payload.get("cases", []):
            hit = any(matches_event(rule, ev) for ev in case.get("events", []))
            want = bool(case.get("should_trigger"))
            if hit != want:
                errors.append(f"{rid}::{case.get('name')}: expected should_trigger={want}, got {hit}")
            cov[rid]["pos" if want else "neg"] += 1

    for r in rules:
        if cov[r.id]["pos"] < 1 or cov[r.id]["neg"] < 1:
            errors.append(f"{r.id}: requires >=1 positive and >=1 negative test fixture")

    return len(errors) == 0, errors


def main() -> int:
    ok, errors = validate_all()
    if not ok:
        print("Faultline Detection-as-Code validation FAILED:")
        for e in errors:
            print(f"  - {e}")
        return 1
    rules = load_rules()
    print(f"Faultline Detection-as-Code validation PASSED ({len(rules)} rules verified).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
