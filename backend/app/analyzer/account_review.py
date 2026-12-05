"""Deterministic Account & Principal Entitlement Review, Affiliation Mapper, and Anomaly Detector.

Answers four core IAM & SOC access-review questions for every principal in an environment:
1. Who/what is this account affiliated with? (groups, peers, inbound/outbound AssumeRole trusts,
   bound Lambda functions, policy provenance, permissions boundaries, escalation paths).
2. What permissions is this account *supposed* to have? (explicit Role Archetype Contract, inferred
   deterministically from path/group/trust/naming or overridden by the reviewer).
3. What permissions does it *currently* have? (3-bucket ledger: In-Contract Expected, Excess / Drift,
   and Neutralized by Guardrail via PermissionsBoundary or Explicit Deny).
4. What was added that looks unusual? (structural IAM anomaly flags: out-of-band inline grants on
   group-managed users, peer-group outliers, dormant *:* policy versions, compute service roles
   holding AdministratorAccess, unconditioned/external trust policies, shadow-admin reachability).
"""

from __future__ import annotations

import copy
import difflib
import json
from fnmatch import fnmatchcase
from typing import Any

from app.analyzer.policy_eval import (
    action_matches,
    attached_policy_arns,
    evaluate,
    identity_statements,
    is_admin,
    trust_allows_principal,
)
from app.snapshot import PolicyDocument, Principal, Snapshot, Statement, document_to_iam

ARCHETYPES: dict[str, dict[str, Any]] = {
    "engineering_user": {
        "id": "engineering_user",
        "label": "Engineering User",
        "summary": "Human developer with read-only telemetry/console visibility and MFA/scoped audit role assumption.",
        "expected_summary": [
            "Read/List/Describe across cloud services (ReadOnlyAccess)",
            "sts:AssumeRole only into non-admin or read-only audit roles",
        ],
        "allowed_patterns": [
            "*:get*",
            "*:list*",
            "*:describe*",
            "sts:getcalleridentity",
            "sts:assumerole",
        ],
        "forbid_unscoped_passrole": True,
        "require_boundary": False,
        "allow_full_admin": False,
    },
    "data_analyst": {
        "id": "data_analyst",
        "label": "Data & Analytics Identity",
        "summary": "Analytics user or ETL reader querying curated S3 buckets, Athena workgroups, and CloudWatch logs.",
        "expected_summary": [
            "s3:GetObject, s3:ListBucket, scoped s3:PutObject on analytics buckets",
            "athena:*Query*, glue:Get*, logs:CreateLogStream, logs:PutLogEvents",
        ],
        "allowed_patterns": [
            "s3:get*",
            "s3:list*",
            "s3:putobject",
            "athena:*query*",
            "athena:get*",
            "athena:list*",
            "glue:get*",
            "glue:list*",
            "logs:createlogstream",
            "logs:putlogevents",
            "logs:describe*",
        ],
        "forbid_unscoped_passrole": True,
        "require_boundary": False,
        "allow_full_admin": False,
    },
    "cicd_automation": {
        "id": "cicd_automation",
        "label": "CI/CD & Release Automation",
        "summary": "Deployment bot or pipeline role updating non-admin application artifacts with service-scoped PassRole.",
        "expected_summary": [
            "Scoped lambda:CreateFunction / UpdateFunctionCode / GetFunction / InvokeFunction on non-admin workloads",
            "Scoped s3:GetObject / PutObject and CloudWatch Logs writes",
            "iam:PassRole strictly scoped to non-admin exec roles with iam:PassedToService condition",
        ],
        "allowed_patterns": [
            "*:get*",
            "*:list*",
            "*:describe*",
            "lambda:createfunction",
            "lambda:updatefunctioncode",
            "lambda:invokefunction",
            "s3:putobject",
            "logs:*",
            "iam:passrole",
            "sts:assumerole",
        ],
        "forbid_unscoped_passrole": True,
        "require_boundary": False,
        "allow_full_admin": False,
    },
    "support_readonly": {
        "id": "support_readonly",
        "label": "Support & Audit Read-Only",
        "summary": "Support or security audit identity inspecting account metadata without credential or policy write access.",
        "expected_summary": [
            "iam:List*, iam:Get*, and read-only service Describe/List actions",
            "sts:AssumeRole into non-admin read-only audit roles; zero credential or policy mutation",
        ],
        "allowed_patterns": [
            "*:get*",
            "*:list*",
            "*:describe*",
            "*:generatecredentialreport",
            "sts:assumerole",
        ],
        "forbid_unscoped_passrole": True,
        "require_boundary": False,
        "allow_full_admin": False,
    },
    "sandbox_contractor": {
        "id": "sandbox_contractor",
        "label": "Sandbox / Contractor Identity",
        "summary": "Temporary or intern identity restricted to workload experimentation inside a mandatory IAM guardrail.",
        "expected_summary": [
            "Workload actions (s3:*, lambda:*, logs:*) enclosed by a PermissionsBoundary or Explicit Deny on IAM writes",
            "Zero effective iam:* self-escalation permissions",
        ],
        "allowed_patterns": [
            "s3:*",
            "logs:*",
            "lambda:get*",
            "lambda:list*",
            "lambda:invokefunction",
            "iam:listattacheduserpolicies",
        ],
        "forbid_unscoped_passrole": True,
        "require_boundary": True,
        "allow_full_admin": False,
    },
    "workload_service_role": {
        "id": "workload_service_role",
        "label": "Compute Workload Execution Role",
        "summary": "AWS service role assumed by Lambda, EC2, ECS, or Glue for narrow runtime data and log operations.",
        "expected_summary": [
            "CloudWatch Logs emission (logs:CreateLogStream, logs:PutLogEvents)",
            "Resource-scoped S3 / DynamoDB / SQS / KMS runtime access — never AdministratorAccess (*:*)",
        ],
        "allowed_patterns": [
            "logs:createloggroup",
            "logs:createlogstream",
            "logs:putlogevents",
            "s3:getobject",
            "s3:putobject",
            "s3:listbucket",
            "dynamodb:get*",
            "dynamodb:put*",
            "dynamodb:query",
            "sqs:*message*",
        ],
        "forbid_unscoped_passrole": True,
        "require_boundary": False,
        "allow_full_admin": False,
    },
    "platform_admin": {
        "id": "platform_admin",
        "label": "Designated Break-Glass / Platform Admin",
        "summary": "Explicit Tier-0 administrative role or break-glass account subject to MFA and strict trust hygiene.",
        "expected_summary": [
            "Administrative control (*:*) isolated to /admins/ or OrgAdmin roles",
            "Role trust gated by aws:MultiFactorAuthPresent with zero wildcard or external trust",
        ],
        "allowed_patterns": ["*"],
        "forbid_unscoped_passrole": False,
        "require_boundary": False,
        "allow_full_admin": True,
    },
}

HIGH_RISK_PROBES: list[tuple[str, str]] = [
    ("iam:CreateAccessKey", "*"),
    ("iam:CreateLoginProfile", "*"),
    ("iam:UpdateLoginProfile", "*"),
    ("iam:AttachUserPolicy", "*"),
    ("iam:AttachRolePolicy", "*"),
    ("iam:AttachGroupPolicy", "*"),
    ("iam:PutUserPolicy", "*"),
    ("iam:PutRolePolicy", "*"),
    ("iam:CreatePolicyVersion", "*"),
    ("iam:SetDefaultPolicyVersion", "*"),
    ("iam:PassRole", "*"),
    ("iam:UpdateAssumeRolePolicy", "*"),
    ("sts:AssumeRole", "*"),
    ("lambda:CreateFunction", "*"),
    ("lambda:UpdateFunctionCode", "*"),
    ("ec2:RunInstances", "*"),
    ("glue:CreateDevEndpoint", "*"),
    ("kms:Decrypt", "*"),
    ("secretsmanager:GetSecretValue", "*"),
]

SENSITIVE_PEER_ACTIONS = {
    "iam:passrole",
    "iam:createaccesskey",
    "iam:putuserpolicy",
    "iam:attachuserpolicy",
    "iam:setdefaultpolicyversion",
    "sts:assumerole",
    "ec2:runinstances",
    "lambda:createfunction",
    "lambda:updatefunctioncode",
    "glue:createdevendpoint",
}

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def _account_from_arn(arn: str) -> str:
    parts = arn.split(":")
    return parts[4] if len(parts) > 4 else ""


def infer_archetype(snap: Snapshot, p: Principal) -> tuple[str, str]:
    """Deterministically infer (archetype_id, inference_reason) for an IAM principal."""
    lname = p.name.lower()
    lpath = p.path.lower()

    if "/admin" in lpath or lname.startswith(("break.glass", "orgadmin", "platform-admin")):
        return "platform_admin", f"Matched administrative path/naming convention ({p.path}{p.name})"

    if p.kind == "role" and p.trust_policy:
        services = [
            svc
            for s in p.trust_policy.statements
            if s.effect == "Allow"
            for svc in s.principals.get("Service", [])
        ]
        if services:
            if any(k in lname for k in ("pipeline", "deploy", "ci", "worker")):
                return "cicd_automation", f"Service role ({services[0]}) named as CI/pipeline worker"
            if any(k in lname for k in ("etl", "analyst", "reporting")):
                return "data_analyst", f"Service role ({services[0]}) scoped to reporting/ETL workload"
            return "workload_service_role", f"Assumed by AWS compute service ({', '.join(services)})"

    if any(k in lname for k in ("intern", "sandbox", "contractor", "temp")) or (
        p.permissions_boundary_arn and "sandbox" in p.permissions_boundary_arn.lower()
    ):
        return "sandbox_contractor", "Matched temporary/sandbox identity or sandbox boundary"

    if any(k in lname for k in ("support", "audit", "reader")) or any(
        arn.endswith("/ReadOnlyAccess") for arn in p.attached_policy_arns
    ):
        return "support_readonly", "Matched support/audit/read-only naming or managed policy"

    if "Engineering" in p.groups:
        return "engineering_user", "Inherited baseline from Engineering IAM group"

    if any(k in lname for k in ("ci", "deploy", "release", "pipeline", "build")):
        return "cicd_automation", "Matched CI/CD deployment or automation naming"

    if any(k in lname for k in ("analyst", "data", "etl", "reporting")):
        return "data_analyst", "Matched data/analytics naming convention"

    if any(k in lname for k in ("dev", "ops", "eng")):
        return "engineering_user", "Matched developer/ops naming convention"

    return ("workload_service_role" if p.kind == "role" else "engineering_user"), (
        f"Default baseline for IAM {p.kind}"
    )


def _probe_representative_action(pattern: str) -> str:
    """Turn a wildcard pattern into a concrete probe action for policy_eval.evaluate()."""
    pl = pattern.lower()
    if pl == "*":
        return "iam:CreateUser"
    if pl.endswith(":*"):
        svc = pattern.split(":", 1)[0]
        sample = {
            "s3": "s3:PutObject",
            "iam": "iam:CreateUser",
            "lambda": "lambda:CreateFunction",
            "logs": "logs:PutLogEvents",
            "ec2": "ec2:RunInstances",
            "glue": "glue:CreateDevEndpoint",
        }.get(svc.lower(), f"{svc}:AdminAction")
        return sample
    if "*" in pattern:
        return pattern.replace("*", "Sample")
    return pattern


def _action_in_contract(
    snap: Snapshot,
    p: Principal,
    archetype_id: str,
    action: str,
    resource: str,
    stmt: Statement,
    admins: set[str],
) -> tuple[bool, str]:
    """Return (is_expected, reason) for a statement grant `(action, resource)` under `archetype_id`."""
    spec = ARCHETYPES[archetype_id]
    al = action.lower()

    if spec["allow_full_admin"]:
        return True, "Permitted by Designated Platform Admin contract"

    if al == "*" or al == "iam:*":
        return False, f"Wildcard administrative action '{action}' exceeds {spec['label']} contract"

    matched_pattern = any(fnmatchcase(al, pat.lower()) for pat in spec["allowed_patterns"])
    if not matched_pattern:
        return False, f"Action '{action}' is outside the expected {spec['label']} capability set"

    # Contextual checks even when action prefix matches
    if al == "iam:passrole" and spec["forbid_unscoped_passrole"]:
        has_pts = "iam:PassedToService" in json.dumps(stmt.conditions)
        targets_admin = resource == "*" or any(
            resource == a or fnmatchcase(a, resource) for a in admins
        )
        if resource == "*" or not has_pts or targets_admin:
            return (
                False,
                "iam:PassRole is unscoped (Resource '*' or missing iam:PassedToService or targets Admin role)",
            )

    if al == "sts:assumerole" and archetype_id in (
        "engineering_user",
        "cicd_automation",
        "support_readonly",
    ):
        # Check if the target role is Admin or chains directly to an Admin workload
        target_role = snap.principals.get(resource)
        if resource == "*":
            return False, "sts:AssumeRole on '*' allows hopping into unintended roles"
        if resource in admins:
            return False, "Assumes a Tier-0 Admin role directly"
        if target_role:
            # Check if target role can mutate a Lambda running as Admin
            admin_fn_arns = {fn.arn for fn in snap.functions if fn.role_arn in admins}
            for _, ts in identity_statements(snap, target_role):
                if ts.effect == "Allow" and any(
                    action_matches(a, "lambda:UpdateFunctionCode") for a in ts.actions
                ):
                    if any(r == "*" or r in admin_fn_arns for r in ts.resources):
                        return (
                            False,
                            f"Target role '{target_role.name}' modifies Lambda bound to Tier-0 Admin role",
                        )

    if al == "lambda:updatefunctioncode" and archetype_id == "cicd_automation":
        admin_fn_arns = {fn.arn for fn in snap.functions if fn.role_arn in admins}
        if resource == "*" or resource in admin_fn_arns:
            return (
                False,
                "lambda:UpdateFunctionCode targets a function executing with Tier-0 Admin privileges",
            )

    return True, f"Aligned with {spec['label']} baseline"


def _source_label(ref: dict[str, Any]) -> str:
    src = ref.get("source")
    if src == "inline":
        return f"Inline: {ref.get('policy_name')}"
    if src == "group_inline":
        return f"Group Inline ({ref.get('owner')}): {ref.get('policy_name')}"
    if src == "managed":
        via = f" via group {ref['via_group']}" if ref.get("via_group") else ""
        ver = f" ({ref['version_id']})" if ref.get("version_id") else ""
        return f"Managed: {ref.get('policy_name')}{ver}{via}"
    return "Policy"


def _build_affiliations(
    snap: Snapshot, p: Principal, admins: set[str], paths: list[dict[str, Any]]
) -> dict[str, Any]:
    groups_detail = []
    peers: set[str] = set()
    for gname in p.groups:
        grp = snap.groups.get(gname)
        member_names = sorted(
            u.name for u in snap.principals.values() if u.kind == "user" and gname in u.groups
        )
        for m in member_names:
            if m != p.name:
                peers.add(m)
        groups_detail.append(
            {
                "name": gname,
                "arn": grp.arn if grp else f"arn:aws:iam::{snap.account_id}:group/{gname}",
                "attached_policies": [a.rsplit("/", 1)[-1] for a in (grp.attached_policy_arns if grp else [])],
                "peer_members": [m for m in member_names if m != p.name],
            }
        )

    # Outbound AssumeRole targets
    outbound_roles = []
    for cand in snap.principals.values():
        if cand.kind != "role" or cand.arn == p.arn:
            continue
        trust_ok, explicit, trust_cond = trust_allows_principal(cand, p.arn)
        if not trust_ok:
            continue
        ev = evaluate(snap, p, "sts:AssumeRole", cand.arn)
        if ev["status"] == "allowed":
            outbound_roles.append(
                {
                    "role_name": cand.name,
                    "role_arn": cand.arn,
                    "is_admin": cand.arn in admins,
                    "explicit_in_trust": explicit,
                    "conditional": bool(trust_cond or ev["conditional"]),
                }
            )

    # Inbound trust (for roles)
    inbound_trust = []
    if p.kind == "role" and p.trust_policy:
        for s in p.trust_policy.statements:
            if s.effect != "Allow":
                continue
            for svc in s.principals.get("Service", []):
                inbound_trust.append(
                    {
                        "principal": svc,
                        "kind": "service",
                        "is_external": False,
                        "is_wildcard": svc == "*",
                        "conditions": s.conditions,
                    }
                )
            for aws_p in s.principals.get("AWS", []):
                acct = _account_from_arn(aws_p)
                is_wc = aws_p == "*"
                is_ext = bool(acct and acct != snap.account_id)
                resolved_p = snap.principals.get(aws_p)
                inbound_trust.append(
                    {
                        "principal": resolved_p.name if resolved_p else aws_p,
                        "principal_arn": aws_p,
                        "kind": resolved_p.kind if resolved_p else ("wildcard" if is_wc else "aws_account"),
                        "is_external": is_ext,
                        "is_wildcard": is_wc,
                        "conditions": s.conditions,
                    }
                )

    bound_functions = [
        {"name": fn.name, "arn": fn.arn}
        for fn in snap.functions
        if fn.role_arn == p.arn
    ]

    policies_summary = []
    for name, doc in p.inline_policies.items():
        policies_summary.append(
            {
                "name": name,
                "kind": "inline",
                "arn": None,
                "via_group": None,
                "statement_count": len(doc.statements),
                "non_default_versions": 0,
            }
        )
    for arn, via_group in attached_policy_arns(snap, p):
        pol = snap.policies.get(arn)
        policies_summary.append(
            {
                "name": pol.name if pol else arn.rsplit("/", 1)[-1],
                "kind": "aws_managed" if (pol and pol.aws_managed) or ":aws:policy/" in arn else "customer_managed",
                "arn": arn,
                "via_group": via_group,
                "statement_count": len(pol.default_document().statements) if pol else 0,
                "non_default_versions": max(len(pol.versions) - 1, 0) if pol else 0,
            }
        )

    boundary_info = None
    if p.permissions_boundary_arn:
        bpol = snap.policies.get(p.permissions_boundary_arn)
        boundary_info = {
            "arn": p.permissions_boundary_arn,
            "name": bpol.name if bpol else p.permissions_boundary_arn.rsplit("/", 1)[-1],
        }

    related_paths = [
        {
            "id": pt["id"],
            "title": pt["title"],
            "subtitle": pt["subtitle"],
            "coverage_state": pt["coverage_state"],
            "hop_count": pt["hop_count"],
            "role_in_path": "entry" if pt["start_arn"] == p.arn else "intermediate",
        }
        for pt in paths
        if any(n["id"] == p.arn for n in pt["nodes"])
    ]

    return {
        "groups": groups_detail,
        "peer_principals": sorted(peers),
        "outbound_roles": outbound_roles,
        "inbound_trust": inbound_trust,
        "bound_functions": bound_functions,
        "policies": policies_summary,
        "permissions_boundary": boundary_info,
        "related_paths": related_paths,
    }


def _collect_entitlement_ledger(
    snap: Snapshot, p: Principal, archetype_id: str, admins: set[str]
) -> dict[str, list[dict[str, Any]]]:
    expected: list[dict[str, Any]] = []
    excess: list[dict[str, Any]] = []
    clipped: list[dict[str, Any]] = []

    seen_keys: set[tuple[str, str, str]] = set()

    for ref, stmt in identity_statements(snap, p):
        if stmt.effect == "Deny":
            continue

        actions = stmt.actions if stmt.actions else [f"NotAction({','.join(stmt.not_actions)})"]
        resources = stmt.resources or ["*"]

        for act in actions:
            for res in resources:
                src = _source_label(ref)
                dedup_key = (act, res, src)
                if dedup_key in seen_keys:
                    continue
                seen_keys.add(dedup_key)

                probe_act = "iam:CreateUser" if act.startswith("NotAction(") else _probe_representative_action(act)
                probe_res = "arn:aws:s3:::probe-bucket/*" if res == "*" and probe_act.startswith("s3:") else res
                ev = evaluate(snap, p, probe_act, probe_res)

                entry_base = {
                    "action": act,
                    "resource": res,
                    "source": src,
                    "source_ref": ref,
                    "conditional": bool(stmt.conditions) or ev["conditional"],
                    "conditions": stmt.conditions,
                }

                if ev["status"] in ("boundary_block", "explicit_deny"):
                    blocker = (
                        ev["blocking"][0].get("policy_name", "IAM Guardrail")
                        if ev["blocking"]
                        else "IAM Guardrail"
                    )
                    clipped.append(
                        {
                            **entry_base,
                            "status": ev["status"],
                            "reason": f"Blocked by {'PermissionsBoundary' if ev['status'] == 'boundary_block' else 'Explicit Deny'} ({blocker})",
                        }
                    )
                    continue

                if act.startswith("NotAction("):
                    excess.append(
                        {
                            **entry_base,
                            "status": "excess",
                            "reason": "NotAction grant implicitly permits broad actions outside allowlist",
                        }
                    )
                    continue

                in_contract, reason = _action_in_contract(
                    snap, p, archetype_id, act, res, stmt, admins
                )
                if in_contract:
                    expected.append({**entry_base, "status": "expected", "reason": reason})
                else:
                    excess.append({**entry_base, "status": "excess", "reason": reason})

    return {"expected": expected, "excess": excess, "clipped": clipped}


def _detect_unusual_flags(
    snap: Snapshot,
    p: Principal,
    archetype_id: str,
    ledger: dict[str, list[dict[str, Any]]],
    affiliations: dict[str, Any],
    admins: set[str],
) -> list[dict[str, Any]]:
    flags: list[dict[str, Any]] = []
    direct_admin = p.arn in admins

    # 1. Compute / Service Role holding full AdministratorAccess
    if p.kind == "role" and archetype_id != "platform_admin" and direct_admin:
        svcs = [t["principal"] for t in affiliations["inbound_trust"] if t["kind"] == "service"]
        flags.append(
            {
                "code": "OVERPRIVILEGED_SERVICE_ROLE",
                "severity": "critical",
                "title": "Workload role holds full AdministratorAccess (*:*)",
                "detail": (
                    f"Role '{p.name}' is assumed by {', '.join(svcs) or 'workloads'} yet carries unrestricted "
                    "Tier-0 administrative permissions instead of workload-scoped actions."
                ),
                "evidence": ", ".join(pol["name"] for pol in affiliations["policies"]),
            }
        )

    # 2. Human / Bot IAM User holding AdministratorAccess outside /admins/ break-glass
    if p.kind == "user" and archetype_id != "platform_admin" and direct_admin:
        flags.append(
            {
                "code": "UNEXPECTED_ADMIN_USER",
                "severity": "critical",
                "title": "Non-admin IAM user granted AdministratorAccess",
                "detail": (
                    f"IAM user '{p.name}' ({ARCHETYPES[archetype_id]['label']}) holds full *:* privileges "
                    "outside designated /admins/ break-glass principals."
                ),
                "evidence": ", ".join(pol["name"] for pol in affiliations["policies"]),
            }
        )

    # 3. Out-of-band direct inline policy on a group-affiliated user
    if p.kind == "user" and p.groups and p.inline_policies:
        inline_names = ", ".join(p.inline_policies.keys())
        flags.append(
            {
                "code": "UNUSUAL_INLINE_ON_GROUP_USER",
                "severity": "high",
                "title": "Direct inline policy attached to group-managed user",
                "detail": (
                    f"'{p.name}' inherits baseline access from group(s) ({', '.join(p.groups)}), "
                    f"but has bespoke inline policy '{inline_names}' attached directly to the user."
                ),
                "evidence": f"InlinePolicy: {inline_names}",
            }
        )

    # 4. Peer-Group Entitlement Outlier
    if p.kind == "user" and p.groups:
        peer_users = [
            u
            for u in snap.principals.values()
            if u.kind == "user" and u.arn != p.arn and (set(u.groups) & set(p.groups))
        ]
        if peer_users:
            outlier_actions: list[str] = []
            for probe_act, probe_res in HIGH_RISK_PROBES:
                if probe_act.lower() not in SENSITIVE_PEER_ACTIONS:
                    continue
                # For sts:AssumeRole, check actual outbound roles
                if probe_act == "sts:AssumeRole":
                    my_roles = {r["role_arn"] for r in affiliations["outbound_roles"]}
                    peer_roles = {
                        cand.arn
                        for pu in peer_users
                        for cand in snap.principals.values()
                        if cand.kind == "role"
                        and trust_allows_principal(cand, pu.arn)[0]
                        and evaluate(snap, pu, "sts:AssumeRole", cand.arn)["status"] == "allowed"
                    }
                    unique_roles = my_roles - peer_roles
                    if unique_roles:
                        outlier_actions.extend(
                            f"sts:AssumeRole ({r.rsplit('/', 1)[-1]})" for r in sorted(unique_roles)
                        )
                    continue

                if evaluate(snap, p, probe_act, probe_res)["status"] == "allowed":
                    peers_have = any(
                        evaluate(snap, pu, probe_act, probe_res)["status"] == "allowed"
                        for pu in peer_users
                    )
                    if not peers_have:
                        outlier_actions.append(probe_act)

            if outlier_actions:
                flags.append(
                    {
                        "code": "PEER_GROUP_OUTLIER",
                        "severity": "high",
                        "title": f"Holds privileged capabilities absent from {', '.join(p.groups)} peers",
                        "detail": (
                            f"Compared against group peer(s) ({', '.join(u.name for u in peer_users)}), "
                            f"'{p.name}' uniquely possesses: {', '.join(outlier_actions)}."
                        ),
                        "evidence": ", ".join(outlier_actions),
                    }
                )

    # 5. Dormant Non-Default Policy Version with Admin / Wildcard Grant
    for arn, _ in attached_policy_arns(snap, p):
        pol = snap.policies.get(arn)
        if not pol or len(pol.versions) <= 1:
            continue
        for ver in pol.versions:
            if ver.is_default:
                continue
            has_star = any(
                s.effect == "Allow" and "*" in s.actions and "*" in s.resources
                for s in ver.document.statements
            )
            if has_star:
                flags.append(
                    {
                        "code": "DORMANT_ADMIN_POLICY_VERSION",
                        "severity": "critical",
                        "title": f"Attached policy '{pol.name}' retains dormant *:* version ({ver.version_id})",
                        "detail": (
                            f"Non-default version '{ver.version_id}' on '{pol.name}' grants full *:* admin. "
                            "Any iam:SetDefaultPolicyVersion grant silently restores full administrative control."
                        ),
                        "evidence": f"{pol.name}@{ver.version_id}",
                    }
                )

    # 6. Excess / Out-of-Contract High-Risk Additions
    if ledger["excess"] and not direct_admin:
        excess_acts = list(dict.fromkeys(e["action"] for e in ledger["excess"]))
        sev = (
            "high"
            if any(
                any(fnmatchcase(pr.lower(), a.lower()) or fnmatchcase(a.lower(), pr.lower()) for pr, _ in HIGH_RISK_PROBES)
                for a in excess_acts
            )
            else "medium"
        )
        flags.append(
            {
                "code": "EXCESS_CONTRACT_DRIFT",
                "severity": sev,
                "title": f"{len(ledger['excess'])} effective grant(s) exceed {ARCHETYPES[archetype_id]['label']} baseline",
                "detail": (
                    f"Principal currently holds active permissions outside its intended role contract: "
                    f"{', '.join(excess_acts[:5])}{'…' if len(excess_acts) > 5 else ''}."
                ),
                "evidence": ", ".join(excess_acts[:4]),
            }
        )

    # 7. Trust Policy Hygiene Flags (Wildcard, External Account, Unconditioned Human Trust)
    for t in affiliations["inbound_trust"]:
        if t["is_wildcard"]:
            flags.append(
                {
                    "code": "WILDCARD_TRUST_POLICY",
                    "severity": "critical",
                    "title": "Role trust policy allows Principal '*'",
                    "detail": "Any AWS principal can attempt sts:AssumeRole against this role.",
                    "evidence": "Principal: *",
                }
            )
        elif t["is_external"] and "sts:ExternalId" not in json.dumps(t["conditions"]):
            flags.append(
                {
                    "code": "EXTERNAL_TRUST_NO_EXTERNAL_ID",
                    "severity": "high",
                    "title": "Cross-account trust missing sts:ExternalId condition",
                    "detail": f"External principal '{t['principal']}' is trusted without confused-deputy ExternalId protection.",
                    "evidence": str(t["principal"]),
                }
            )
        elif (
            direct_admin
            and t["kind"] in ("user", "aws_account")
            and "MultiFactorAuthPresent" not in json.dumps(t["conditions"])
        ):
            flags.append(
                {
                    "code": "ADMIN_TRUST_WITHOUT_MFA",
                    "severity": "high",
                    "title": "Admin role trust does not enforce MFA",
                    "detail": f"Principal '{t['principal']}' can assume Tier-0 role '{p.name}' without aws:MultiFactorAuthPresent.",
                    "evidence": str(t["principal"]),
                }
            )

    # 8. Standing Human IAM User Admin (Break-glass without STS session expiry)
    if p.kind == "user" and archetype_id == "platform_admin" and direct_admin:
        flags.append(
            {
                "code": "STANDING_IAM_USER_ADMIN",
                "severity": "low",
                "title": "Standing IAM user holds permanent AdministratorAccess",
                "detail": (
                    "Break-glass IAM users use long-lived credentials rather than MFA-gated temporary STS role sessions. "
                    "Verify hardware MFA and zero active access keys."
                ),
                "evidence": p.arn,
            }
        )

    # 9. Shadow Admin (Transitive Admin Reachability on Non-Admin Principal)
    exploitable_related = [
        rp for rp in affiliations["related_paths"] if rp["coverage_state"] != "blocked_by_guardrail"
    ]
    if not direct_admin and exploitable_related:
        min_hops = min(rp["hop_count"] for rp in exploitable_related)
        silent_any = any(rp["coverage_state"] == "silent_blind_spot" for rp in exploitable_related)
        flags.append(
            {
                "code": "SHADOW_ADMIN_REACHABLE",
                "severity": "critical" if silent_any else "high",
                "title": f"Shadow Admin — reaches Tier-0 Admin in {min_hops} hop(s)",
                "detail": (
                    f"Although '{p.name}' is not an Administrator directly, it participates in "
                    f"{len(exploitable_related)} exploitable privilege escalation chain(s)"
                    f"{' (including silent detection blind spots)' if silent_any else ''}."
                ),
                "evidence": exploitable_related[0]["subtitle"],
            }
        )

    # 10. Guardrail-Neutralized Untidy Inline Grants (Informational / Low Hygiene Warning)
    if ledger["clipped"] and not ledger["excess"]:
        clipped_acts = ", ".join(dict.fromkeys(c["action"] for c in ledger["clipped"]))
        flags.append(
            {
                "code": "CLIPPED_PRIVILEGED_ATTEMPT",
                "severity": "low",
                "title": "Identity policy contains privileged grants neutralized by guardrail",
                "detail": (
                    f"Policy grants ({clipped_acts}) are currently blocked by a PermissionsBoundary or Explicit Deny. "
                    "If the guardrail is ever detached, escalation becomes immediately exploitable."
                ),
                "evidence": ledger["clipped"][0]["reason"],
            }
        )

    # 11. Credential Hygiene & Dormancy Signals (only evaluated when telemetry_present is True!)
    creds = p.credentials
    if creds.telemetry_present:
        if p.kind == "user" and creds.has_console_password and creds.mfa_enabled is False:
            flags.append(
                {
                    "code": "CONSOLE_WITHOUT_MFA",
                    "severity": "high",
                    "title": "Console password active without MFA device",
                    "detail": (
                        f"IAM user '{p.name}' has interactive console sign-in enabled without MFA protection."
                    ),
                    "evidence": "has_console_password=true · mfa_enabled=false",
                }
            )
        for ak in creds.access_keys:
            if ak.status != "Active":
                continue
            if (ak.age_days or 0) >= 90 and ak.last_used_days_ago is None:
                flags.append(
                    {
                        "code": "NEVER_USED_ACCESS_KEY",
                        "severity": "medium",
                        "title": f"Active access key {ak.key_id} ({ak.age_days}d old) has never been used",
                        "detail": (
                            f"Long-lived key '{ak.key_id}' on '{p.name}' carries active API credentials with zero recorded usage."
                        ),
                        "evidence": f"{ak.key_id} · age={ak.age_days}d · last_used=never",
                    }
                )
            elif (ak.age_days or 0) >= 90 and (ak.last_used_days_ago or 0) >= 90:
                flags.append(
                    {
                        "code": "STALE_UNUSED_ACCESS_KEY",
                        "severity": "high",
                        "title": f"Dormant access key {ak.key_id} unused for {ak.last_used_days_ago} days",
                        "detail": (
                            f"Active key '{ak.key_id}' ({ak.age_days}d old) has not signed a request in "
                            f"{ak.last_used_days_ago} days."
                        ),
                        "evidence": f"{ak.key_id} · age={ak.age_days}d · idle={ak.last_used_days_ago}d",
                    }
                )
            elif (ak.age_days or 0) >= 90:
                flags.append(
                    {
                        "code": "ACCESS_KEY_ROTATION_OVERDUE",
                        "severity": "low",
                        "title": f"Access key {ak.key_id} exceeds 90-day rotation window ({ak.age_days}d)",
                        "detail": (
                            f"Key '{ak.key_id}' is still actively used ({ak.last_used_days_ago}d ago) but exceeds "
                            "the 90-day rotation policy."
                        ),
                        "evidence": f"{ak.key_id} · age={ak.age_days}d · last_used={ak.last_used_days_ago}d",
                    }
                )
        if p.kind == "role" and (creds.role_last_used_days_ago or 0) >= 90:
            sev_role = "high" if direct_admin else "medium"
            flags.append(
                {
                    "code": "DORMANT_PRIVILEGED_ROLE",
                    "severity": sev_role,
                    "title": f"Role unused for {creds.role_last_used_days_ago} days",
                    "detail": (
                        f"IAM role '{p.name}' has zero recorded STS assumptions in {creds.role_last_used_days_ago} days"
                        f"{' despite holding full AdministratorAccess' if direct_admin else ''}."
                    ),
                    "evidence": f"RoleLastUsed={creds.role_last_used_days_ago}d ago",
                }
            )

    flags.sort(key=lambda f: SEVERITY_ORDER.get(f["severity"], 9))
    return flags


def _strip_excess_from_document(
    snap: Snapshot,
    p: Principal,
    archetype_id: str,
    doc: PolicyDocument,
    admins: set[str],
) -> PolicyDocument:
    """Return a cleaned copy of `doc` with out-of-contract Allow actions surgically removed."""
    new_statements: list[Statement] = []
    for stmt in doc.statements:
        if stmt.effect == "Deny":
            new_statements.append(stmt.model_copy(deep=True))
            continue
        if stmt.not_actions:
            # Drop dangerous NotAction grants during least-privilege trim
            continue

        kept_actions: list[str] = []
        resources = stmt.resources or ["*"]
        for act in stmt.actions:
            # Keep action only if it is in-contract across all resources in this statement
            if all(
                _action_in_contract(snap, p, archetype_id, act, res, stmt, admins)[0]
                for res in resources
            ):
                kept_actions.append(act)

        if kept_actions:
            cloned = stmt.model_copy(deep=True)
            cloned.actions = kept_actions
            new_statements.append(cloned)

    return PolicyDocument(statements=new_statements)


def build_principal_trim_preview(
    snap: Snapshot,
    p: Principal,
    archetype_id: str,
    admins: set[str],
) -> dict[str, Any] | None:
    """Build a Side-by-Side Before/After IAM JSON diff stripping excess permissions from `p`."""
    # Prefer trimming direct inline policies first, then attached customer-managed policies,
    # or detaching AWS-managed AdministratorAccess if out-of-contract.
    for inline_name, doc in p.inline_policies.items():
        trimmed = _strip_excess_from_document(snap, p, archetype_id, doc, admins)
        before_str = json.dumps(document_to_iam(doc), indent=2) + "\n"
        after_obj = (
            document_to_iam(trimmed)
            if trimmed.statements
            else {"Version": "2012-10-17", "Statement": [], "_comment": f"Delete inline policy '{inline_name}'"}
        )
        after_str = json.dumps(after_obj, indent=2) + "\n"
        if before_str != after_str:
            diff = "".join(
                difflib.unified_diff(
                    before_str.splitlines(keepends=True),
                    after_str.splitlines(keepends=True),
                    fromfile=f"a/{p.name}/inline/{inline_name}.json",
                    tofile=f"b/{p.name}/inline/{inline_name}.json",
                )
            )
            return {
                "target_kind": "inline_policy",
                "policy_label": f"Inline Policy: {inline_name} on {p.name}",
                "policy_id": inline_name,
                "before_json": before_str,
                "after_json": after_str,
                "unified_diff": diff,
                "rationale": (
                    f"Strips out-of-contract actions from inline policy '{inline_name}' so '{p.name}' "
                    f"conforms to the {ARCHETYPES[archetype_id]['label']} baseline."
                ),
            }

    for arn in p.attached_policy_arns:
        pol = snap.policies.get(arn)
        if pol and not pol.aws_managed and ":aws:policy/" not in arn:
            doc = pol.default_document()
            trimmed = _strip_excess_from_document(snap, p, archetype_id, doc, admins)
            before_str = json.dumps(document_to_iam(doc), indent=2) + "\n"
            after_str = json.dumps(document_to_iam(trimmed), indent=2) + "\n"
            has_dormant = len(pol.versions) > 1
            if before_str != after_str or has_dormant:
                diff = "".join(
                    difflib.unified_diff(
                        before_str.splitlines(keepends=True),
                        after_str.splitlines(keepends=True),
                        fromfile=f"a/policy/{pol.name}.json",
                        tofile=f"b/policy/{pol.name}.json",
                    )
                )
                return {
                    "target_kind": "customer_managed_policy",
                    "policy_label": f"Managed Policy: {pol.name}"
                    + (" (+ prune dormant versions)" if has_dormant else ""),
                    "policy_id": arn,
                    "before_json": before_str,
                    "after_json": after_str,
                    "unified_diff": diff,
                    "rationale": (
                        f"Removes excess statements from '{pol.name}'"
                        + (" and deletes non-default policy versions" if has_dormant else "")
                        + f" to align '{p.name}' with {ARCHETYPES[archetype_id]['label']}."
                    ),
                }

        if ":aws:policy/AdministratorAccess" in arn and not ARCHETYPES[archetype_id]["allow_full_admin"]:
            before_doc = {
                "Principal": p.arn,
                "AttachedManagedPolicies": p.attached_policy_arns,
            }
            after_doc = {
                "Principal": p.arn,
                "AttachedManagedPolicies": [x for x in p.attached_policy_arns if x != arn],
            }
            before_str = json.dumps(before_doc, indent=2) + "\n"
            after_str = json.dumps(after_doc, indent=2) + "\n"
            return {
                "target_kind": "detach_aws_managed",
                "policy_label": f"Attachment: AdministratorAccess on {p.name}",
                "policy_id": arn,
                "before_json": before_str,
                "after_json": after_str,
                "unified_diff": "".join(
                    difflib.unified_diff(
                        before_str.splitlines(keepends=True),
                        after_str.splitlines(keepends=True),
                        fromfile=f"a/{p.name}/attachments.json",
                        tofile=f"b/{p.name}/attachments.json",
                    )
                ),
                "rationale": (
                    f"Detaches AWS-managed AdministratorAccess from '{p.name}' "
                    f"({ARCHETYPES[archetype_id]['label']} should never carry unrestricted *:*)."
                ),
            }

    return None


def apply_principal_trim_in_memory(
    snap: Snapshot,
    principal_arn: str,
    archetype_id: str,
    admins: set[str],
) -> tuple[Snapshot, str]:
    """Return `(mutated_snapshot_copy, rationale)` after trimming excess permissions on `principal_arn`."""
    mut = copy.deepcopy(snap)
    p = mut.principals.get(principal_arn)
    if not p:
        raise KeyError(f"Principal '{principal_arn}' not found")

    preview = build_principal_trim_preview(mut, p, archetype_id, admins)
    if not preview:
        raise ValueError(f"No trimmable excess permissions found on '{p.name}'")

    kind = preview["target_kind"]
    pid = preview["policy_id"]
    if kind == "inline_policy":
        trimmed = _strip_excess_from_document(mut, p, archetype_id, p.inline_policies[pid], admins)
        if trimmed.statements:
            p.inline_policies[pid] = trimmed
        else:
            del p.inline_policies[pid]
    elif kind == "customer_managed_policy":
        pol = mut.policies[pid]
        default_v = pol.default_version()
        trimmed = _strip_excess_from_document(mut, p, archetype_id, pol.default_document(), admins)
        if default_v:
            default_v.document = trimmed
            pol.versions = [default_v]
    elif kind == "detach_aws_managed":
        p.attached_policy_arns = [a for a in p.attached_policy_arns if a != pid]

    return mut, preview["rationale"]


def review_status_grade(flags: list[dict[str, Any]], excess_count: int) -> str:
    sevs = {f["severity"] for f in flags}
    if "critical" in sevs:
        return "critical_drift"
    if "high" in sevs or excess_count > 0:
        return "excess_drift"
    if flags:
        return "hygiene_notice"
    return "aligned"


def _build_recommended_actions(
    snap: Snapshot,
    p: Principal,
    archetype_id: str,
    ledger: dict[str, list[dict[str, Any]]],
    flags: list[dict[str, Any]],
    affiliations: dict[str, Any],
    trim_preview: dict[str, Any] | None,
) -> list[dict[str, Any]]:
    """Synthesize concrete, prioritized remediation & detection steps for `p`."""
    actions: list[dict[str, Any]] = []
    flag_codes = {f["code"] for f in flags}

    # 1. Compute / non-admin user holding full AdministratorAccess
    if "OVERPRIVILEGED_SERVICE_ROLE" in flag_codes or "UNEXPECTED_ADMIN_USER" in flag_codes:
        admin_pol = next(
            (pol for pol in affiliations["policies"] if "AdministratorAccess" in pol["name"]),
            None,
        )
        pol_arn = (admin_pol and admin_pol["arn"]) or "arn:aws:iam::aws:policy/AdministratorAccess"
        cmd = (
            f"aws iam detach-role-policy --role-name {p.name} --policy-arn {pol_arn}"
            if p.kind == "role"
            else f"aws iam detach-user-policy --user-name {p.name} --policy-arn {pol_arn}"
        )
        actions.append(
            {
                "priority": "p1_immediate",
                "priority_label": "P1 · Immediate",
                "title": f"Detach AdministratorAccess from {p.kind} '{p.name}'",
                "rationale": (
                    f"Replace unrestricted *:* privileges with a scoped customer-managed policy matching "
                    f"the {ARCHETYPES[archetype_id]['label']} contract."
                ),
                "command": cmd,
                "can_auto_trim": trim_preview is not None,
            }
        )

    # 2. Dormant *:* policy versions on attached customer-managed policy
    if "DORMANT_ADMIN_POLICY_VERSION" in flag_codes:
        for arn, _ in attached_policy_arns(snap, p):
            pol = snap.policies.get(arn)
            if not pol:
                continue
            for ver in pol.versions:
                if not ver.is_default and any(
                    s.effect == "Allow" and "*" in s.actions and "*" in s.resources
                    for s in ver.document.statements
                ):
                    actions.append(
                        {
                            "priority": "p1_immediate",
                            "priority_label": "P1 · Immediate",
                            "title": f"Delete dormant admin version {ver.version_id} on '{pol.name}'",
                            "rationale": (
                                f"Retained version {ver.version_id} grants *:* and turns iam:SetDefaultPolicyVersion "
                                "into a one-call silent privilege escalation."
                            ),
                            "command": f"aws iam delete-policy-version --policy-arn {arn} --version-id {ver.version_id}",
                            "can_auto_trim": trim_preview is not None,
                        }
                    )

    # 3. Direct inline policy on group-managed user or excess contract grants
    if "UNUSUAL_INLINE_ON_GROUP_USER" in flag_codes:
        for iname in p.inline_policies:
            actions.append(
                {
                    "priority": "p1_immediate",
                    "priority_label": "P1 · Immediate",
                    "title": f"Remove out-of-band inline policy '{iname}' from user '{p.name}'",
                    "rationale": (
                        f"'{p.name}' already inherits baseline permissions via group ({', '.join(p.groups)}); "
                        "move legitimate shared access into group/role policies and remove bespoke user grants."
                    ),
                    "command": f"aws iam delete-user-policy --user-name {p.name} --policy-name {iname}",
                    "can_auto_trim": trim_preview is not None,
                }
            )
    elif ledger["excess"] and "OVERPRIVILEGED_SERVICE_ROLE" not in flag_codes and "UNEXPECTED_ADMIN_USER" not in flag_codes:
        excess_list = ", ".join(dict.fromkeys(e["action"] for e in ledger["excess"]))
        if p.inline_policies:
            first_inline = next(iter(p.inline_policies.keys()))
            cmd = (
                f"aws iam put-{p.kind}-policy --{p.kind}-name {p.name} "
                f"--policy-name {first_inline} --policy-document file://trimmed-policy.json"
            )
        elif p.attached_policy_arns:
            cmd = (
                f"aws iam create-policy-version --policy-arn {p.attached_policy_arns[0]} "
                "--policy-document file://trimmed-policy.json --set-as-default"
            )
        else:
            cmd = f"# Review excess actions on {p.arn}: {excess_list}"
        actions.append(
            {
                "priority": "p1_immediate" if "SHADOW_ADMIN_REACHABLE" in flag_codes else "p2_short_term",
                "priority_label": "P1 · Immediate" if "SHADOW_ADMIN_REACHABLE" in flag_codes else "P2 · Short-Term",
                "title": f"Trim {len(ledger['excess'])} out-of-contract grant(s) ({excess_list})",
                "rationale": (
                    f"Scopes '{p.name}' back down to its {ARCHETYPES[archetype_id]['label']} baseline "
                    "and removes unused mutation or PassRole surface."
                ),
                "command": cmd,
                "can_auto_trim": trim_preview is not None,
            }
        )

    # 4. Silent Detection Blind Spot Warning on Related Paths
    silent_paths = [
        rp for rp in affiliations["related_paths"] if rp["coverage_state"] == "silent_blind_spot"
    ]
    if silent_paths:
        actions.append(
            {
                "priority": "p2_short_term",
                "priority_label": "P2 · Detection Coverage",
                "title": f"Close {len(silent_paths)} silent CloudTrail blind spot(s) involving '{p.name}'",
                "rationale": (
                    f"Escalation chain ({silent_paths[0]['subtitle']}) executes without triggering active "
                    "CloudTrail rules. Enable matching Detection-as-Code rules in Matrix & Rules."
                ),
                "command": None,
                "can_auto_trim": False,
                "jump_path_id": silent_paths[0]["id"],
            }
        )

    # 5. Trust Policy Hardening
    if (
        "WILDCARD_TRUST_POLICY" in flag_codes
        or "EXTERNAL_TRUST_NO_EXTERNAL_ID" in flag_codes
        or "ADMIN_TRUST_WITHOUT_MFA" in flag_codes
    ):
        actions.append(
            {
                "priority": "p1_immediate",
                "priority_label": "P1 · Immediate",
                "title": f"Harden AssumeRole trust policy on '{p.name}'",
                "rationale": (
                    "Restrict Principal to explicit ARNs and require aws:MultiFactorAuthPresent "
                    "(for humans) or sts:ExternalId (for third-party vendors)."
                ),
                "command": f"aws iam update-assume-role-policy --role-name {p.name} --policy-document file://hardened-trust.json",
                "can_auto_trim": False,
            }
        )

    # 6. Standing Human IAM User Admin
    if "STANDING_IAM_USER_ADMIN" in flag_codes:
        actions.append(
            {
                "priority": "p3_hardening",
                "priority_label": "P3 · Hardening",
                "title": f"Verify zero active access keys & hardware MFA on '{p.name}'",
                "rationale": (
                    "Prefer MFA-conditioned IAM Roles (like OrgAdminRole) over long-lived IAM users for "
                    "administrative access; keep break-glass credentials vaulted."
                ),
                "command": f"aws iam list-access-keys --user-name {p.name} && aws iam list-mfa-devices --user-name {p.name}",
                "can_auto_trim": False,
            }
        )

    # 7. Guardrail-neutralized latent statements
    if "CLIPPED_PRIVILEGED_ATTEMPT" in flag_codes:
        clipped_acts = ", ".join(dict.fromkeys(c["action"] for c in ledger["clipped"]))
        actions.append(
            {
                "priority": "p3_hardening",
                "priority_label": "P3 · Hardening",
                "title": f"Clean up guardrail-blocked statement ({clipped_acts}) on '{p.name}'",
                "rationale": (
                    "Although currently blocked by a PermissionsBoundary or Explicit Deny, removing redundant "
                    "Allow statements prevents accidental exposure if guardrails change."
                ),
                "command": None,
                "can_auto_trim": False,
            }
        )

    # 8. Credential & Dormancy Actions
    if "CONSOLE_WITHOUT_MFA" in flag_codes:
        actions.append(
            {
                "priority": "p1_immediate",
                "priority_label": "P1 · Credential Security",
                "title": f"Enforce virtual/hardware MFA for console user '{p.name}'",
                "rationale": "Interactive console login without MFA exposes all effective permissions to password stuffing or phishing.",
                "command": f"aws iam list-mfa-devices --user-name {p.name}",
                "can_auto_trim": False,
            }
        )

    for ak in p.credentials.access_keys if p.credentials.telemetry_present else []:
        if ak.status != "Active":
            continue
        if (ak.age_days or 0) >= 90 and (ak.last_used_days_ago is None or ak.last_used_days_ago >= 90):
            actions.append(
                {
                    "priority": "p1_immediate",
                    "priority_label": "P1 · Stale Key",
                    "title": f"Deactivate dormant access key {ak.key_id} ({ak.age_days}d old)",
                    "rationale": "Deactivate unused long-lived access keys before deletion so workloads fail safely if still referenced.",
                    "command": f"aws iam update-access-key --user-name {p.name} --access-key-id {ak.key_id} --status Inactive",
                    "can_auto_trim": False,
                }
            )
        elif (ak.age_days or 0) >= 90:
            actions.append(
                {
                    "priority": "p3_hardening",
                    "priority_label": "P3 · Key Rotation",
                    "title": f"Rotate {ak.age_days}-day-old access key {ak.key_id} or migrate to OIDC STS role",
                    "rationale": "Key is actively used but past the 90-day rotation threshold.",
                    "command": f"aws iam create-access-key --user-name {p.name}",
                    "can_auto_trim": False,
                }
            )

    if "DORMANT_PRIVILEGED_ROLE" in flag_codes:
        actions.append(
            {
                "priority": "p2_short_term",
                "priority_label": "P2 · Dormant Role",
                "title": f"Decommission or lock down dormant role '{p.name}' ({p.credentials.role_last_used_days_ago}d idle)",
                "rationale": "Unused privileged compute roles expand PassRole / AssumeRole blast radius with zero operational benefit.",
                "command": f"aws iam get-role --role-name {p.name}",
                "can_auto_trim": False,
            }
        )

    # 9. Clean / Aligned Identity Assurance
    if not actions:
        actions.append(
            {
                "priority": "aligned",
                "priority_label": "Aligned · Ready to Approve",
                "title": f"Approve '{p.name}' under {ARCHETYPES[archetype_id]['label']} baseline",
                "rationale": (
                    "Effective permissions, trust boundaries, and policy provenance match intended contract "
                    "with zero excess grants or peer anomalies."
                ),
                "command": None,
                "can_auto_trim": False,
            }
        )

    return actions


def build_principal_dossier(
    snap: Snapshot,
    p: Principal,
    admins: set[str],
    paths: list[dict[str, Any]],
    review_state: dict[str, Any] | None = None,
    include_trim: bool = True,
) -> dict[str, Any]:
    inferred_arch, inferred_reason = infer_archetype(snap, p)
    override_arch = (review_state or {}).get("archetype_override")
    effective_arch = override_arch if override_arch in ARCHETYPES else inferred_arch
    arch_spec = ARCHETYPES[effective_arch]

    affiliations = _build_affiliations(snap, p, admins, paths)
    ledger = _collect_entitlement_ledger(snap, p, effective_arch, admins)
    flags = _detect_unusual_flags(snap, p, effective_arch, ledger, affiliations, admins)
    posture = review_status_grade(flags, len(ledger["excess"]))
    trim_preview = (
        build_principal_trim_preview(snap, p, effective_arch, admins)
        if (ledger["excess"] or any(f["code"] == "DORMANT_ADMIN_POLICY_VERSION" for f in flags))
        else None
    )
    recommended_actions = _build_recommended_actions(
        snap, p, effective_arch, ledger, flags, affiliations, trim_preview
    )

    risk_score = min(
        100,
        sum({"critical": 38, "high": 24, "medium": 12, "low": 5}.get(f["severity"], 0) for f in flags)
        + len(ledger["excess"]) * 6,
    )

    out: dict[str, Any] = {
        "arn": p.arn,
        "name": p.name,
        "kind": p.kind,
        "path": p.path,
        "is_direct_admin": is_admin(snap, p),
        "posture": posture,
        "risk_score": risk_score,
        "archetype": {
            "id": effective_arch,
            "label": arch_spec["label"],
            "summary": arch_spec["summary"],
            "expected_summary": arch_spec["expected_summary"],
            "inferred_id": inferred_arch,
            "inference_reason": inferred_reason,
            "is_overridden": bool(override_arch and override_arch in ARCHETYPES),
        },
        "review": {
            "decision": (review_state or {}).get("decision", "unreviewed"),
            "notes": (review_state or {}).get("notes", ""),
            "updated_at": (review_state or {}).get("updated_at"),
        },
        "counts": {
            "expected": len(ledger["expected"]),
            "excess": len(ledger["excess"]),
            "clipped": len(ledger["clipped"]),
            "unusual_flags": len(flags),
            "related_paths": len(affiliations["related_paths"]),
        },
        "unusual_flags": flags,
        "recommended_actions": recommended_actions,
        "credentials": p.credentials.model_dump(),
        "affiliations": affiliations,
        "ledger": ledger,
    }
    if include_trim:
        out["trim_preview"] = trim_preview
    return out


def build_account_review_summary(
    snap: Snapshot,
    admins: set[str],
    paths: list[dict[str, Any]],
    review_map: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    dossiers = [
        build_principal_dossier(
            snap,
            p,
            admins,
            paths,
            review_state=review_map.get(p.arn),
            include_trim=False,
        )
        for p in snap.principals.values()
    ]
    posture_rank = {"critical_drift": 0, "excess_drift": 1, "hygiene_notice": 2, "aligned": 3}
    dossiers.sort(key=lambda d: (posture_rank.get(d["posture"], 9), -d["risk_score"], d["name"]))

    return {
        "summary": {
            "total_principals": len(dossiers),
            "critical_drift": sum(1 for d in dossiers if d["posture"] == "critical_drift"),
            "excess_drift": sum(1 for d in dossiers if d["posture"] == "excess_drift"),
            "aligned": sum(1 for d in dossiers if d["posture"] == "aligned"),
            "total_unusual_flags": sum(d["counts"]["unusual_flags"] for d in dossiers),
            "total_excess_grants": sum(d["counts"]["excess"] for d in dossiers),
            "reviewed_count": sum(1 for d in dossiers if d["review"]["decision"] != "unreviewed"),
            "stale_credential_count": sum(
                1
                for d in dossiers
                if any(
                    f["code"]
                    in {
                        "CONSOLE_WITHOUT_MFA",
                        "NEVER_USED_ACCESS_KEY",
                        "STALE_UNUSED_ACCESS_KEY",
                        "ACCESS_KEY_ROTATION_OVERDUE",
                        "DORMANT_PRIVILEGED_ROLE",
                    }
                    for f in d["unusual_flags"]
                )
            ),
        },
        "archetypes": [
            {"id": k, "label": v["label"], "summary": v["summary"]}
            for k, v in ARCHETYPES.items()
        ],
        "principals": dossiers,
    }


def simulate_principal_query(
    snap: Snapshot,
    p: Principal,
    action: str,
    resource: str,
    admins: set[str],
    review_state: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Evaluate an ad-hoc `(principal, action, resource)` request and grade contract compliance."""
    inferred_arch, _ = infer_archetype(snap, p)
    override_arch = (review_state or {}).get("archetype_override")
    effective_arch = override_arch if override_arch in ARCHETYPES else inferred_arch

    ev = evaluate(snap, p, action, resource)
    synthetic_stmt = Statement(
        effect="Allow",
        actions=[action],
        resources=[resource],
        conditions=ev["conditions"][0] if ev["conditions"] else {},
    )
    in_contract, contract_reason = _action_in_contract(
        snap, p, effective_arch, action, resource, synthetic_stmt, admins
    )

    return {
        "principal_arn": p.arn,
        "principal_name": p.name,
        "archetype_id": effective_arch,
        "archetype_label": ARCHETYPES[effective_arch]["label"],
        "action": action,
        "resource": resource,
        "status": ev["status"],
        "conditional": ev["conditional"],
        "conditions": ev["conditions"],
        "in_contract": in_contract,
        "contract_reason": contract_reason,
        "granting": [
            {**g, "label": _source_label(g)}
            for g in ev["granting"]
        ],
        "blocking": ev["blocking"],
        "note": ev["note"],
    }
