"""Deterministic AWS IAM effective-permission evaluator.

Modeled:   identity Allow (inline, managed, group), explicit Deny precedence, permissions boundaries,
           Action / NotAction wildcards, Resource wildcards, role trust policies.
Flagged:   any statement gated by a Condition block -> `conditional=True` (values are never evaluated).
Not modeled (reported in the UI): SCPs/RCPs, resource-based policies, session policies, NotResource.
"""

from fnmatch import fnmatchcase
from typing import Any

from app.snapshot import Principal, Snapshot, Statement


def action_matches(pattern: str, action: str) -> bool:
    return fnmatchcase(action.lower(), pattern.lower())


def resource_matches(pattern: str, resource: str) -> bool:
    return pattern == "*" or fnmatchcase(resource, pattern)


def statement_matches(stmt: Statement, action: str, resource: str) -> bool:
    if stmt.actions:
        act_ok = any(action_matches(p, action) for p in stmt.actions)
    elif stmt.not_actions:
        act_ok = not any(action_matches(p, action) for p in stmt.not_actions)
    else:
        act_ok = False
    return act_ok and any(resource_matches(p, resource) for p in stmt.resources)


def attached_policy_arns(snap: Snapshot, p: Principal) -> list[tuple[str, str | None]]:
    """(policy_arn, via_group) for every managed policy reaching the principal."""
    out: list[tuple[str, str | None]] = [(arn, None) for arn in p.attached_policy_arns]
    if p.kind == "user":
        for g in p.groups:
            grp = snap.groups.get(g)
            if grp:
                out.extend((arn, g) for arn in grp.attached_policy_arns)
    return out


def identity_statements(snap: Snapshot, p: Principal) -> list[tuple[dict[str, Any], Statement]]:
    out: list[tuple[dict[str, Any], Statement]] = []
    for name, doc in p.inline_policies.items():
        for i, s in enumerate(doc.statements):
            out.append(({"source": "inline", "owner": p.arn, "policy_name": name, "statement_index": i, "sid": s.sid}, s))
    for arn, via_group in attached_policy_arns(snap, p):
        pol = snap.policies.get(arn)
        if not pol:
            continue
        version = pol.default_version()
        for i, s in enumerate(pol.default_document().statements):
            out.append(
                (
                    {
                        "source": "managed",
                        "policy_arn": arn,
                        "policy_name": pol.name,
                        "version_id": version.version_id if version else None,
                        "statement_index": i,
                        "sid": s.sid,
                        "via_group": via_group,
                    },
                    s,
                )
            )
    if p.kind == "user":
        for g in p.groups:
            grp = snap.groups.get(g)
            if not grp:
                continue
            for name, doc in grp.inline_policies.items():
                for i, s in enumerate(doc.statements):
                    out.append(
                        ({"source": "group_inline", "owner": g, "policy_name": name, "statement_index": i, "sid": s.sid}, s)
                    )
    return out


def evaluate(snap: Snapshot, p: Principal, action: str, resource: str) -> dict[str, Any]:
    """Evaluate a single (action, resource) request for a principal.

    status: allowed | explicit_deny | boundary_block | implicit_deny
    """
    allows: list[tuple[dict, dict]] = []
    cond_allows: list[tuple[dict, dict]] = []
    denies: list[dict] = []
    cond_denies: list[dict] = []

    for ref, s in identity_statements(snap, p):
        if not statement_matches(s, action, resource):
            continue
        if s.effect == "Deny":
            (cond_denies if s.conditions else denies).append(ref)
        else:
            (cond_allows if s.conditions else allows).append((ref, s.conditions))

    identity_allowed = bool(allows or cond_allows)
    conditional = not allows and bool(cond_allows)
    conditions: list[dict] = [c for _, c in cond_allows] if conditional else []
    granting = [r for r, _ in allows] or [r for r, _ in cond_allows]
    blocking: list[dict] = []
    note: str | None = None

    if not identity_allowed:
        status = "implicit_deny"
    elif denies:
        status = "explicit_deny"
        blocking = denies
    else:
        status = "allowed"
        if p.permissions_boundary_arn:
            boundary = snap.policies.get(p.permissions_boundary_arn)
            if boundary is None:
                conditional = True
                note = "Permissions boundary is not in the snapshot; its effect could not be verified."
            else:
                b_allow, b_cond, b_deny = False, False, False
                for s in boundary.default_document().statements:
                    if statement_matches(s, action, resource):
                        if s.effect == "Deny":
                            b_deny = b_deny or not s.conditions
                        else:
                            b_allow = True
                            b_cond = b_cond or bool(s.conditions)
                if b_deny or not b_allow:
                    status = "boundary_block"
                    blocking = [{"source": "boundary", "policy_arn": boundary.arn, "policy_name": boundary.name}]
                elif b_cond:
                    conditional = True

    if status == "allowed" and cond_denies:
        conditional = True
        note = "A conditional Deny may apply; condition values are not evaluated."

    return {
        "action": action,
        "resource": resource,
        "status": status,
        "identity_allowed": identity_allowed,
        "conditional": conditional,
        "conditions": conditions,
        "granting": granting,
        "blocking": blocking,
        "note": note,
    }


ADMIN_PROBES = [
    ("iam:CreateUser", "*"),
    ("iam:AttachRolePolicy", "*"),
    ("s3:DeleteBucket", "*"),
    ("ec2:TerminateInstances", "*"),
    ("secretsmanager:GetSecretValue", "*"),
    ("kms:Decrypt", "*"),
]


def is_admin(snap: Snapshot, p: Principal) -> bool:
    for action, resource in ADMIN_PROBES:
        d = evaluate(snap, p, action, resource)
        if d["status"] != "allowed" or d["conditional"]:
            return False
    return True


def document_grants_admin(statements: list[Statement]) -> bool:
    return any(
        s.effect == "Allow" and not s.conditions and "*" in s.actions and "*" in s.resources for s in statements
    )


def _account(arn: str) -> str:
    parts = arn.split(":")
    return parts[4] if len(parts) > 4 else ""


def trust_allows_service(role: Principal, service: str) -> tuple[bool, bool]:
    """(allowed, conditional) for a service principal in the role's trust policy."""
    if not role.trust_policy:
        return False, False
    allowed, conditional = False, False
    for s in role.trust_policy.statements:
        if s.effect != "Allow" or service not in s.principals.get("Service", []):
            continue
        if not any(action_matches(a, "sts:AssumeRole") for a in s.actions):
            continue
        if s.conditions:
            conditional = True
        allowed = True
    return allowed, conditional and allowed


def trust_allows_principal(role: Principal, principal_arn: str) -> tuple[bool, bool, bool]:
    """(allowed, explicit_principal, conditional) for an IAM principal assuming the role."""
    if not role.trust_policy:
        return False, False, False
    acct = _account(principal_arn)
    allowed = explicit = conditional = False
    for s in role.trust_policy.statements:
        if s.effect != "Allow" or not any(action_matches(a, "sts:AssumeRole") for a in s.actions):
            continue
        entries = s.principals.get("AWS", [])
        if principal_arn in entries:
            allowed, explicit = True, True
        elif "*" in entries or f"arn:aws:iam::{acct}:root" in entries or acct in entries:
            allowed = True
        else:
            continue
        if s.conditions:
            conditional = True
    return allowed, explicit, conditional
