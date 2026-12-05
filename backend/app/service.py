"""Application orchestration layer connecting snapshot storage, graph analysis, replay, and patching."""

import re
from collections import Counter, defaultdict
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.analyzer.account_review import (
    ARCHETYPES,
    apply_principal_trim_in_memory,
    build_account_review_summary,
    build_principal_dossier,
    simulate_principal_query,
)
from app.analyzer.graph_solver import ADMIN_NODE, enumerate_paths, node_kind, node_name, path_id
from app.analyzer.privesc_catalog import PRIMITIVES
from app.database import EnvironmentRecord, PrincipalReviewRecord, ReplayRun, RuleToggle
from app.detections.engine import DetectionRule, load_rules, to_sigma
from app.ingestion.aws_iam_parser import looks_like_aws_iam, parse_aws_iam
from app.ingestion.labs import LABS
from app.ingestion.terraform_parser import looks_like_terraform, parse_terraform
from app.purple.replay import grade_path_coverage
from app.remediation.patcher import build_remediation_bundle, verify_patch_in_memory
from app.snapshot import Snapshot

UNMODELED_BOUNDARIES = [
    {
        "area": "AWS Organizations SCPs & RCPs",
        "detail": "Account-level snapshots do not include parent OU Service Control Policies unless merged externally.",
    },
    {
        "area": "Resource-Based Policies (S3 / KMS / SNS)",
        "detail": "Cross-principal resource policies outside IAM & Lambda role bindings are not evaluated in static IAM mode.",
    },
    {
        "area": "Runtime Condition Context Keys",
        "detail": "Condition blocks (e.g., aws:SourceIp,iam:PassedToService) are preserved and marked Conditional rather than guessed.",
    },
]

SYSTEM_INVARIANTS = [
    {
        "name": "Deterministic Policy & Graph Solver",
        "detail": "Allow, Explicit Deny, Permissions Boundaries, and 12 escalation primitives are solved deterministically with zero LLM use.",
    },
    {
        "name": "Conditions Never Assumed Safe or Exploitable",
        "detail": "Statements gated by IAM Condition keys are surfaced as Conditional so analysts verify runtime context explicitly.",
    },
    {
        "name": "Patches Prove Elimination by Re-Evaluation",
        "detail": "Verify Patch mutates an in-memory copy of the snapshot and re-runs the full graph solver to prove the path disappears.",
    },
]

STATE_PRIORITY = {
    "silent_blind_spot": 0,
    "partial_coverage": 1,
    "monitored": 2,
    "blocked_by_guardrail": 3,
}


def seed_defaults(db: Session) -> None:
    existing_envs = {e.slug: e for e in db.scalars(select(EnvironmentRecord)).all()}
    for idx, (slug, meta) in enumerate(LABS.items()):
        raw = meta["builder"]()
        snap = parse_aws_iam(raw) if meta["kind"] == "aws_iam" else parse_terraform(raw)
        dumped = snap.model_dump(mode="json")
        if slug not in existing_envs:
            db.add(
                EnvironmentRecord(
                    slug=slug,
                    name=meta["name"],
                    source_kind=snap.source_kind,
                    description=meta["description"],
                    is_active=(idx == 0 and not existing_envs),
                    is_builtin=True,
                    snapshot_data=dumped,
                    original_snapshot_data=dumped,
                    patches_applied=[],
                )
            )
        else:
            rec = existing_envs[slug]
            rec.original_snapshot_data = dumped
            if not rec.patches_applied:
                rec.snapshot_data = dumped
    existing_toggles = {t.rule_id for t in db.scalars(select(RuleToggle)).all()}
    for rule in load_rules():
        if rule.id not in existing_toggles:
            db.add(RuleToggle(rule_id=rule.id, enabled=rule.enabled_by_default))
    db.commit()


def get_active_env(db: Session) -> EnvironmentRecord:
    env = db.scalar(select(EnvironmentRecord).where(EnvironmentRecord.is_active.is_(True)))
    if not env:
        env = db.scalar(select(EnvironmentRecord).limit(1))
    if not env:
        raise ValueError("No environment loaded")
    return env


def active_rules_with_state(db: Session) -> tuple[list[DetectionRule], dict[str, bool]]:
    rules = load_rules()
    toggles = {t.rule_id: t.enabled for t in db.scalars(select(RuleToggle)).all()}
    state = {r.id: toggles.get(r.id, r.enabled_by_default) for r in rules}
    return rules, state


def _format_path(
    snap: Snapshot,
    edges: list[dict[str, Any]],
    active_rules: list[DetectionRule],
    all_rules: list[DetectionRule],
    include_remediation: bool = False,
) -> dict[str, Any]:
    pid = path_id(edges)
    cov = grade_path_coverage(edges, active_rules)
    start_id = edges[0]["from_id"]
    end_id = edges[-1]["to_id"]
    chain_ids = [start_id, *[e["to_id"] for e in edges]]

    nodes = [
        {"id": nid, "name": node_name(snap, nid), "kind": node_kind(snap, nid)}
        for nid in chain_ids
    ]

    formatted_hops = []
    for idx, (e, hop_cov) in enumerate(zip(edges, cov["hops"], strict=True)):
        prim = PRIMITIVES[e["primitive_id"]]
        formatted_hops.append(
            {
                "hop_index": idx,
                "primitive_id": e["primitive_id"],
                "primitive_name": prim["name"],
                "summary": prim["summary"],
                "mitre_id": prim["mitre"],
                "tactic": prim["tactic"],
                "from_id": e["from_id"],
                "from_name": node_name(snap, e["from_id"]),
                "to_id": e["to_id"],
                "to_name": node_name(snap, e["to_id"]),
                "status": e["status"],
                "confidence": e["confidence"],
                "guardrail_reason": e.get("guardrail_reason"),
                "required_permissions": e["required"],
                "detected": hop_cov["detected"],
                "matched_rules": hop_cov["matched_rules"],
                "replay_events": hop_cov["events"],
            }
        )

    confidence = "conditional" if any(e["confidence"] == "conditional" for e in edges) else "confirmed"
    prim_labels = " → ".join(PRIMITIVES[e["primitive_id"]]["name"] for e in edges)

    out: dict[str, Any] = {
        "id": pid,
        "start_principal": node_name(snap, start_id),
        "start_arn": start_id,
        "target_principal": node_name(snap, end_id),
        "target_arn": end_id,
        "hop_count": len(edges),
        "title": f"{node_name(snap, start_id)} → {node_name(snap, end_id)}",
        "subtitle": prim_labels,
        "coverage_state": cov["coverage_state"],
        "confidence": confidence,
        "detected_hops": cov["detected_hops"],
        "silent_hops": cov["silent_hops"],
        "primitives": [e["primitive_id"] for e in edges],
        "mitre_techniques": list(dict.fromkeys(PRIMITIVES[e["primitive_id"]]["mitre"] for e in edges)),
        "guardrail_reason": edges[-1].get("guardrail_reason"),
        "nodes": nodes,
        "hops": formatted_hops,
    }
    if include_remediation:
        out["remediation"] = build_remediation_bundle(snap, edges, all_rules)
    return out


def analyze_active_environment(
    db: Session, *, include_remediation: bool = False
) -> tuple[EnvironmentRecord, Snapshot, list[dict[str, Any]], set[str]]:
    env = get_active_env(db)
    snap = Snapshot.model_validate(env.snapshot_data)
    all_rules, state = active_rules_with_state(db)
    enabled_rules = [r for r in all_rules if state[r.id]]

    raw_paths, admins = enumerate_paths(snap)
    formatted = [
        _format_path(snap, p, enabled_rules, all_rules, include_remediation=include_remediation)
        for p in raw_paths
    ]
    formatted.sort(
        key=lambda x: (STATE_PRIORITY.get(x["coverage_state"], 9), x["hop_count"], x["start_principal"])
    )
    return env, snap, formatted, admins


def build_overview(db: Session) -> dict[str, Any]:
    env, snap, paths, admins = analyze_active_environment(db)
    all_rules, state = active_rules_with_state(db)

    counts = Counter(p["coverage_state"] for p in paths)
    exploitable = [p for p in paths if p["coverage_state"] != "blocked_by_guardrail"]
    silent = counts.get("silent_blind_spot", 0)
    partial = counts.get("partial_coverage", 0)
    monitored = counts.get("monitored", 0)
    blocked = counts.get("blocked_by_guardrail", 0)

    covered_pct = (
        round((monitored / len(exploitable)) * 100) if exploitable else 100
    )
    conditional_count = sum(1 for p in exploitable if p["confidence"] == "conditional")

    # MITRE / Primitive coverage matrix
    by_tactic: dict[str, list[dict[str, Any]]] = defaultdict(list)
    path_hits_by_prim = Counter(
        pid for p in exploitable for pid in p["primitives"]
    )
    silent_hits_by_prim = Counter(
        h["primitive_id"]
        for p in exploitable
        for h in p["hops"]
        if not h["detected"]
    )

    for pid, meta in PRIMITIVES.items():
        covering_rules = [r for r in all_rules if pid in r.primitives and state[r.id]]
        by_tactic[meta["tactic"]].append(
            {
                "primitive_id": pid,
                "primitive_name": meta["name"],
                "mitre_id": meta["mitre"],
                "active_rule_ids": [r.id for r in covering_rules],
                "exploitable_occurrences": path_hits_by_prim.get(pid, 0),
                "silent_occurrences": silent_hits_by_prim.get(pid, 0),
            }
        )

    review_map = _review_state_map(db, env.slug)
    account_review = build_account_review_summary(snap, admins, paths, review_map)
    by_arn_review = {d["arn"]: d for d in account_review["principals"]}

    topology_nodes = [
        {
            "id": p.arn,
            "name": p.name,
            "kind": "admin" if p.arn in admins else p.kind,
            "has_boundary": bool(p.permissions_boundary_arn),
            "unusual_flags": by_arn_review[p.arn]["counts"]["unusual_flags"] if p.arn in by_arn_review else 0,
            "posture": by_arn_review[p.arn]["posture"] if p.arn in by_arn_review else "aligned",
        }
        for p in sorted(snap.principals.values(), key=lambda x: (x.arn in admins, x.kind, x.name))
    ]
    if any(n["id"] == ADMIN_NODE for p in paths for n in p["nodes"]):
        topology_nodes.append(
            {
                "id": ADMIN_NODE,
                "name": "Account Administrator (*:*)",
                "kind": "admin",
                "has_boundary": False,
                "unusual_flags": 0,
                "posture": "aligned",
            }
        )

    return {
        "environment": {
            "slug": env.slug,
            "name": env.name,
            "source_kind": env.source_kind,
            "description": env.description,
            "account_id": snap.account_id,
            "principal_count": len(snap.principals),
            "admin_count": len(admins),
            "policy_count": len(snap.policies),
            "function_count": len(snap.functions),
            "patches_applied": env.patches_applied or [],
            "unresolved": snap.unresolved,
        },
        "kpis": {
            "exploitable_paths": len(exploitable),
            "silent_blind_spots": silent,
            "partial_coverage": partial,
            "monitored_paths": monitored,
            "blocked_by_guardrail": blocked,
            "conditional_paths": conditional_count,
            "coverage_percent": covered_pct,
            "active_rules": sum(1 for v in state.values() if v),
            "total_rules": len(all_rules),
            "flagged_principals": account_review["summary"]["critical_drift"]
            + account_review["summary"]["excess_drift"],
            "total_unusual_flags": account_review["summary"]["total_unusual_flags"],
        },
        "priority_paths": paths[:6],
        "topology_nodes": topology_nodes,
        "primitive_matrix": [
            {"tactic": t, "items": items} for t, items in by_tactic.items()
        ],
        "unmodeled_boundaries": UNMODELED_BOUNDARIES,
        "invariants": SYSTEM_INVARIANTS,
    }


def import_custom_snapshot(
    db: Session, *, name: str, raw_data: dict[str, Any], description: str = ""
) -> EnvironmentRecord:
    if looks_like_aws_iam(raw_data):
        snap = parse_aws_iam(raw_data)
    elif looks_like_terraform(raw_data):
        snap = parse_terraform(raw_data)
    else:
        raise ValueError(
            "Unrecognized JSON document. Expected AWS `GetAccountAuthorizationDetails` "
            "(UserDetailList / RoleDetailList / Policies) or `terraform show -json` (planned_values / values)."
        )

    slug_base = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-") or "imported-env"
    slug = f"custom-{slug_base[:40]}"
    for e in db.scalars(select(EnvironmentRecord)).all():
        e.is_active = False

    dumped = snap.model_dump(mode="json")
    existing = db.get(EnvironmentRecord, slug)
    if existing:
        existing.name = name
        existing.source_kind = snap.source_kind
        existing.description = description or f"Imported {snap.source_kind} snapshot"
        existing.snapshot_data = dumped
        existing.original_snapshot_data = dumped
        existing.patches_applied = []
        existing.is_active = True
        env = existing
    else:
        env = EnvironmentRecord(
            slug=slug,
            name=name,
            source_kind=snap.source_kind,
            description=description or f"Imported {snap.source_kind} snapshot",
            is_active=True,
            is_builtin=False,
            snapshot_data=dumped,
            original_snapshot_data=dumped,
            patches_applied=[],
        )
        db.add(env)
    db.commit()
    db.refresh(env)
    return env


def verify_or_apply_patch(db: Session, target_pid: str, apply: bool = False) -> dict[str, Any]:
    env = get_active_env(db)
    snap = Snapshot.model_validate(env.snapshot_data)
    raw_paths, _ = enumerate_paths(snap)
    matched_edges = next((p for p in raw_paths if path_id(p) == target_pid), None)
    if matched_edges is None:
        raise KeyError(f"Attack path '{target_pid}' not found in active environment")
    if any(e["status"] == "blocked_by_guardrail" for e in matched_edges):
        raise ValueError("Path is already blocked by an existing IAM guardrail")

    result = verify_patch_in_memory(snap, target_pid, matched_edges)
    patched_snap: Snapshot = result.pop("patched_snapshot")

    if apply and result["eliminated"]:
        env.snapshot_data = patched_snap.model_dump(mode="json")
        applied_log = list(env.patches_applied or [])
        applied_log.append(
            {
                "path_id": target_pid,
                "rationale": result["rationale"],
                "applied_at": datetime.now(UTC).isoformat(),
            }
        )
        env.patches_applied = applied_log
        db.commit()
        result["applied"] = True
    else:
        result["applied"] = False

    return result


def record_replay_run(db: Session, target_pid: str) -> dict[str, Any]:
    env, snap, _, _ = analyze_active_environment(db)
    raw_paths, _ = enumerate_paths(snap)
    matched = next((p for p in raw_paths if path_id(p) == target_pid), None)
    if matched is None:
        raise KeyError(f"Attack path '{target_pid}' not found")
    all_rules, state = active_rules_with_state(db)
    enabled = [r for r in all_rules if state[r.id]]
    formatted = _format_path(snap, matched, enabled, all_rules, include_remediation=True)
    db.add(
        ReplayRun(
            env_slug=env.slug,
            path_id=target_pid,
            coverage_state=formatted["coverage_state"],
            detected_hops=formatted["detected_hops"],
            silent_hops=formatted["silent_hops"],
        )
    )
    db.commit()
    return formatted


def list_rules_payload(db: Session) -> list[dict[str, Any]]:
    all_rules, state = active_rules_with_state(db)
    _, _, paths, _ = analyze_active_environment(db)
    exploitable = [p for p in paths if p["coverage_state"] != "blocked_by_guardrail"]

    out = []
    for r in all_rules:
        matching_paths = [
            p["id"] for p in exploitable if set(p["primitives"]) & set(r.primitives)
        ]
        out.append(
            {
                "id": r.id,
                "name": r.name,
                "description": r.description,
                "severity": r.severity,
                "enabled": state[r.id],
                "enabled_by_default": r.enabled_by_default,
                "primitives": r.primitives,
                "mitre_attack": r.mitre_attack.model_dump(),
                "false_positives": r.false_positives,
                "rationale": r.rationale,
                "source_file": r.source_file,
                "raw_yaml": r.raw_yaml,
                "sigma_yaml": to_sigma(r),
                "matching_path_ids": matching_paths,
            }
        )
    return out


def _review_state_map(db: Session, env_slug: str) -> dict[str, dict[str, Any]]:
    rows = db.scalars(
        select(PrincipalReviewRecord).where(PrincipalReviewRecord.env_slug == env_slug)
    ).all()
    return {
        r.principal_arn: {
            "archetype_override": r.archetype_override,
            "decision": r.decision,
            "notes": r.notes,
            "updated_at": r.updated_at.isoformat() if r.updated_at else None,
        }
        for r in rows
    }


def clear_environment_reviews(db: Session, env_slug: str) -> None:
    db.execute(delete(PrincipalReviewRecord).where(PrincipalReviewRecord.env_slug == env_slug))


def list_account_review(db: Session) -> dict[str, Any]:
    env, snap, paths, admins = analyze_active_environment(db)
    review_map = _review_state_map(db, env.slug)
    return build_account_review_summary(snap, admins, paths, review_map)


def get_principal_dossier_payload(db: Session, principal_arn: str) -> dict[str, Any]:
    env, snap, paths, admins = analyze_active_environment(db)
    p = snap.principals.get(principal_arn)
    if not p:
        raise KeyError(f"Principal '{principal_arn}' not found in active environment")
    review_map = _review_state_map(db, env.slug)
    return build_principal_dossier(
        snap, p, admins, paths, review_state=review_map.get(principal_arn), include_trim=True
    )


def update_principal_review_state(
    db: Session,
    *,
    principal_arn: str,
    decision: str | None = None,
    archetype_override: str | None = "__unset__",
    notes: str | None = None,
) -> dict[str, Any]:
    valid_decisions = {"unreviewed", "approved", "needs_trim", "revoke"}
    if decision is not None and decision not in valid_decisions:
        raise ValueError(f"Invalid decision '{decision}'")
    if (
        archetype_override not in ("__unset__", None, "")
        and archetype_override not in ARCHETYPES
    ):
        raise ValueError(f"Unknown archetype '{archetype_override}'")

    env, snap, paths, admins = analyze_active_environment(db)
    p = snap.principals.get(principal_arn)
    if not p:
        raise KeyError(f"Principal '{principal_arn}' not found")

    rec = db.scalar(
        select(PrincipalReviewRecord).where(
            PrincipalReviewRecord.env_slug == env.slug,
            PrincipalReviewRecord.principal_arn == principal_arn,
        )
    )
    if rec is None:
        rec = PrincipalReviewRecord(env_slug=env.slug, principal_arn=principal_arn)
        db.add(rec)

    if decision is not None:
        rec.decision = decision
    if archetype_override != "__unset__":
        rec.archetype_override = archetype_override or None
    if notes is not None:
        rec.notes = notes
    rec.updated_at = datetime.now(UTC)
    db.commit()

    review_map = _review_state_map(db, env.slug)
    return build_principal_dossier(
        snap, p, admins, paths, review_state=review_map.get(principal_arn), include_trim=True
    )


def verify_or_apply_principal_trim(
    db: Session, *, principal_arn: str, apply: bool = False
) -> dict[str, Any]:
    env, snap, before_paths, before_admins = analyze_active_environment(db)
    p = snap.principals.get(principal_arn)
    if not p:
        raise KeyError(f"Principal '{principal_arn}' not found")

    review_map = _review_state_map(db, env.slug)
    before_dossier = build_principal_dossier(
        snap, p, before_admins, before_paths, review_state=review_map.get(principal_arn), include_trim=True
    )
    archetype_id = before_dossier["archetype"]["id"]

    patched_snap, rationale = apply_principal_trim_in_memory(
        snap, principal_arn, archetype_id, before_admins
    )

    all_rules, state = active_rules_with_state(db)
    enabled_rules = [r for r in all_rules if state[r.id]]
    after_raw_paths, after_admins = enumerate_paths(patched_snap)
    after_paths = [
        _format_path(patched_snap, ep, enabled_rules, all_rules, include_remediation=False)
        for ep in after_raw_paths
    ]
    after_dossier = build_principal_dossier(
        patched_snap,
        patched_snap.principals[principal_arn],
        after_admins,
        after_paths,
        review_state=review_map.get(principal_arn),
        include_trim=True,
    )

    before_exploitable = sum(1 for x in before_paths if x["coverage_state"] != "blocked_by_guardrail")
    after_exploitable = sum(1 for x in after_paths if x["coverage_state"] != "blocked_by_guardrail")

    applied = False
    if apply:
        env.snapshot_data = patched_snap.model_dump(mode="json")
        applied_log = list(env.patches_applied or [])
        applied_log.append(
            {
                "path_id": f"trim:{p.name}",
                "rationale": rationale,
                "applied_at": datetime.now(UTC).isoformat(),
            }
        )
        env.patches_applied = applied_log
        db.commit()
        applied = True

    return {
        "principal_arn": principal_arn,
        "principal_name": p.name,
        "archetype_id": archetype_id,
        "rationale": rationale,
        "before_excess": before_dossier["counts"]["excess"],
        "after_excess": after_dossier["counts"]["excess"],
        "before_flags": before_dossier["counts"]["unusual_flags"],
        "after_flags": after_dossier["counts"]["unusual_flags"],
        "paths_eliminated_count": max(0, before_exploitable - after_exploitable),
        "applied": applied,
        "dossier": after_dossier if applied else before_dossier,
    }


def simulate_principal_access(
    db: Session, *, principal_arn: str, action: str, resource: str
) -> dict[str, Any]:
    env, snap, _, admins = analyze_active_environment(db)
    p = snap.principals.get(principal_arn)
    if not p:
        raise KeyError(f"Principal '{principal_arn}' not found in active environment")
    if not action.strip():
        raise ValueError("Action is required (e.g., s3:DeleteBucket or iam:CreateAccessKey)")
    review_map = _review_state_map(db, env.slug)
    return simulate_principal_query(
        snap,
        p,
        action.strip(),
        (resource or "*").strip() or "*",
        admins,
        review_state=review_map.get(principal_arn),
    )


def build_audit_report(db: Session) -> dict[str, Any]:
    ov = build_overview(db)
    _, snap, paths, admins = analyze_active_environment(db, include_remediation=True)
    env_info = ov["environment"]
    kpis = ov["kpis"]
    review_map = _review_state_map(db, env_info["slug"])
    review = build_account_review_summary(snap, admins, paths, review_map)
    generated_at = datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC")

    exploitable = [p for p in paths if p["coverage_state"] != "blocked_by_guardrail"]
    silent_paths = [p for p in paths if p["coverage_state"] == "silent_blind_spot"]
    drifted = [
        d for d in review["principals"] if d["posture"] in ("critical_drift", "excess_drift")
    ]

    lines: list[str] = [
        f"# Faultline IAM Posture & Access Review Sign-Off — {env_info['name']}",
        "",
        f"- **Generated:** {generated_at}",
        f"- **Account / Source:** `{env_info['account_id']}` (`{env_info['source_kind']}`)",
        f"- **Principals Audited:** {review['summary']['total_principals']} "
        f"({review['summary']['reviewed_count']} reviewed, {len(drifted)} drifted, "
        f"{review['summary']['stale_credential_count']} with credential/dormancy flags)",
        f"- **Escalation Paths:** {kpis['exploitable_paths']} exploitable "
        f"({kpis['silent_blind_spots']} silent blind spots, {kpis['monitored_paths']} monitored, "
        f"{kpis['blocked_by_guardrail']} guardrail-blocked)",
        f"- **CloudTrail Detection Coverage:** {kpis['coverage_percent']}% "
        f"({kpis['active_rules']}/{kpis['total_rules']} YAML rules enabled)",
        "",
        "---",
        "",
        "## 1. Silent Detection Blind Spots & Exploitable Escalation Chains",
        "",
    ]

    if not exploitable:
        lines.append("Zero exploitable privilege-escalation paths detected in this snapshot.")
        lines.append("")
    else:
        for p in exploitable:
            badge = (
                "SILENT BLIND SPOT"
                if p["coverage_state"] == "silent_blind_spot"
                else p["coverage_state"].upper()
            )
            lines.append(
                f"### [{badge}] {p['title']} ({p['hop_count']} hop{'s' if p['hop_count'] > 1 else ''})"
            )
            lines.append(f"- **Chain:** `{p['subtitle']}` (`{', '.join(p['mitre_techniques'])}`)")
            if p.get("remediation"):
                lines.append(f"- **Fix Rationale:** {p['remediation']['rationale']}")
            lines.append("")

    lines.extend(
        [
            "---",
            "",
            "## 2. Principal Entitlement & Credential Hygiene Review",
            "",
            "| Principal | Kind | Contract | Posture | Excess | Flags | Reviewer Verdict | Notes |",
            "|---|---|---|---|---:|---:|---|---|",
        ]
    )
    for d in review["principals"]:
        lines.append(
            f"| `{d['name']}` | {d['kind']} | {d['archetype']['label']} | "
            f"`{d['posture']}` | {d['counts']['excess']} | {d['counts']['unusual_flags']} | "
            f"**{d['review']['decision']}** | {d['review']['notes'] or '—'} |"
        )
    lines.append("")

    if drifted:
        lines.extend(["### Priority Account Remediations", ""])
        for d in drifted:
            lines.append(f"#### `{d['name']}` ({d['archetype']['label']})")
            for f in d["unusual_flags"]:
                lines.append(f"- **[{f['severity'].upper()}] `{f['code']}`** — {f['title']} (`{f['evidence']}`)")
            for act in d["recommended_actions"]:
                cmd_part = f" — `{act['command']}`" if act.get("command") else ""
                lines.append(f"  - *{act['priority_label']}:* {act['title']}{cmd_part}")
            lines.append("")

    lines.extend(
        [
            "---",
            "",
            "## 3. Unmodeled Boundaries & Verification Notes",
            "",
        ]
    )
    for b in ov["unmodeled_boundaries"]:
        lines.append(f"- **{b['area']}:** {b['detail']}")

    json_report = {
        "generated_at": generated_at,
        "environment": env_info,
        "kpis": kpis,
        "silent_blind_spot_count": len(silent_paths),
        "exploitable_paths": [
            {
                "id": p["id"],
                "title": p["title"],
                "subtitle": p["subtitle"],
                "coverage_state": p["coverage_state"],
                "confidence": p["confidence"],
                "mitre_techniques": p["mitre_techniques"],
                "remediation_rationale": (p.get("remediation") or {}).get("rationale"),
            }
            for p in exploitable
        ],
        "account_review_summary": review["summary"],
        "principals": [
            {
                "name": d["name"],
                "arn": d["arn"],
                "kind": d["kind"],
                "contract": d["archetype"]["label"],
                "posture": d["posture"],
                "decision": d["review"]["decision"],
                "notes": d["review"]["notes"],
                "excess_grants": [e["action"] for e in d["ledger"]["excess"]],
                "unusual_flags": [f["code"] for f in d["unusual_flags"]],
                "recommended_actions": d["recommended_actions"],
            }
            for d in review["principals"]
        ],
        "unmodeled_boundaries": ov["unmodeled_boundaries"],
    }

    return {
        "filename_base": f"faultline-audit-{env_info['slug']}",
        "generated_at": generated_at,
        "markdown": "\n".join(lines) + "\n",
        "json_report": json_report,
    }
