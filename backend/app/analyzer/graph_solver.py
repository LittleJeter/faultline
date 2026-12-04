"""Builds the directed privilege-escalation graph and enumerates multi-hop paths to admin."""

import hashlib
from typing import Any

from app.analyzer.policy_eval import (
    attached_policy_arns,
    document_grants_admin,
    evaluate,
    is_admin,
    trust_allows_principal,
    trust_allows_service,
)
from app.config import settings
from app.snapshot import Principal, Snapshot

ADMIN_NODE = "faultline:account-admin"
ADMIN_NODE_NAME = "Account Administrator (*:*)"

PASSROLE_SERVICES = [
    # (service principal, primitive, extra action, probe resource template, context service)
    ("lambda.amazonaws.com", "PE-003", ["lambda:CreateFunction", "lambda:InvokeFunction"],
     "arn:aws:lambda:us-east-1:{acct}:function:faultline-probe", "lambda"),
    ("ec2.amazonaws.com", "PE-005", ["ec2:RunInstances"], "arn:aws:ec2:us-east-1:{acct}:instance/i-0faultlineprobe", "ec2"),
    ("cloudformation.amazonaws.com", "PE-012", ["cloudformation:CreateStack"],
     "arn:aws:cloudformation:us-east-1:{acct}:stack/faultline-probe/0", "cloudformation"),
    ("glue.amazonaws.com", "PE-012", ["glue:CreateDevEndpoint"], "arn:aws:glue:us-east-1:{acct}:devEndpoint/faultline-probe",
     "glue"),
]


def node_name(snap: Snapshot, node_id: str) -> str:
    if node_id == ADMIN_NODE:
        return ADMIN_NODE_NAME
    p = snap.principals.get(node_id)
    return p.name if p else node_id


def node_kind(snap: Snapshot, node_id: str) -> str:
    if node_id == ADMIN_NODE:
        return "admin"
    p = snap.principals.get(node_id)
    return p.kind if p else "unknown"


def _edge(primitive_id: str, src: Principal, dst_id: str, decisions: list[dict], context: dict,
          extra_conditional: bool = False, allow_trust_grant: bool = False) -> dict[str, Any] | None:
    for d in decisions:
        if d["status"] == "implicit_deny":
            # A role trust policy naming the principal explicitly grants AssumeRole without identity policy.
            if allow_trust_grant and d["action"] == "sts:AssumeRole":
                d["note"] = "Granted directly by the role trust policy (explicit principal)."
                continue
            return None
    blocked = [d for d in decisions if d["status"] in ("explicit_deny", "boundary_block")]
    guardrail_reason = None
    if blocked:
        b = blocked[0]
        kind = "explicit Deny" if b["status"] == "explicit_deny" else "permissions boundary"
        names = ", ".join(sorted({x.get("policy_name") or "?" for x in b["blocking"]}))
        guardrail_reason = f"{b['action']} is allowed by identity policy but stopped by {kind} ({names})."
    conditional = extra_conditional or any(d["conditional"] for d in decisions)
    return {
        "primitive_id": primitive_id,
        "from_id": src.arn,
        "to_id": dst_id,
        "status": "blocked_by_guardrail" if blocked else "exploitable",
        "confidence": "conditional" if conditional else "confirmed",
        "required": decisions,
        "context": context,
        "guardrail_reason": guardrail_reason,
    }


def build_edges(snap: Snapshot, admins: set[str]) -> dict[str, list[dict[str, Any]]]:
    acct = snap.account_id
    edges: dict[str, list[dict[str, Any]]] = {}
    roles = [p for p in snap.principals.values() if p.kind == "role"]
    users = [p for p in snap.principals.values() if p.kind == "user"]

    for p in snap.principals.values():
        if p.arn in admins:
            continue
        out: list[dict[str, Any]] = []

        def add(e: dict[str, Any] | None, _out: list[dict[str, Any]] = out) -> None:
            if e:
                _out.append(e)

        # PE-001 / PE-002: customer-managed policies attached to self
        seen_policies: set[str] = set()
        for arn, _via in attached_policy_arns(snap, p):
            pol = snap.policies.get(arn)
            if not pol or pol.aws_managed or arn in seen_policies:
                continue
            seen_policies.add(arn)
            ctx = {"policy_arn": arn, "policy_name": pol.name}
            add(_edge("PE-001", p, ADMIN_NODE, [evaluate(snap, p, "iam:CreatePolicyVersion", arn)], ctx))
            privileged = [v for v in pol.versions if not v.is_default and document_grants_admin(v.document.statements)]
            if privileged:
                add(_edge("PE-002", p, ADMIN_NODE, [evaluate(snap, p, "iam:SetDefaultPolicyVersion", arn)],
                          {**ctx, "version_id": privileged[0].version_id}))

        # PE-006 / PE-007: modify own permissions
        put_action = "iam:PutUserPolicy" if p.kind == "user" else "iam:PutRolePolicy"
        attach_action = "iam:AttachUserPolicy" if p.kind == "user" else "iam:AttachRolePolicy"
        add(_edge("PE-006", p, ADMIN_NODE, [evaluate(snap, p, put_action, p.arn)], {"self_kind": p.kind}))
        add(_edge("PE-007", p, ADMIN_NODE, [evaluate(snap, p, attach_action, p.arn)], {"self_kind": p.kind}))

        for r in roles:
            if r.arn == p.arn:
                continue
            # PE-003 / PE-005 / PE-012: PassRole into a service
            for service, pid, extra, probe_tpl, svc_name in PASSROLE_SERVICES:
                trusted, trust_cond = trust_allows_service(r, service)
                if not trusted:
                    continue
                probe = probe_tpl.format(acct=acct)
                decisions = [evaluate(snap, p, "iam:PassRole", r.arn)] + [evaluate(snap, p, a, probe) for a in extra]
                add(_edge(pid, p, r.arn, decisions, {"role_arn": r.arn, "role_name": r.name, "service": svc_name},
                          extra_conditional=trust_cond))
            # PE-011: AssumeRole chaining
            allowed, explicit, trust_cond = trust_allows_principal(r, p.arn)
            if allowed:
                add(_edge("PE-011", p, r.arn, [evaluate(snap, p, "sts:AssumeRole", r.arn)],
                          {"role_arn": r.arn, "role_name": r.name, "trust_explicit": str(explicit).lower()},
                          extra_conditional=trust_cond, allow_trust_grant=explicit))
            else:
                # PE-010: rewrite trust policy, then assume
                add(_edge("PE-010", p, r.arn,
                          [evaluate(snap, p, "iam:UpdateAssumeRolePolicy", r.arn), evaluate(snap, p, "sts:AssumeRole", r.arn)],
                          {"role_arn": r.arn, "role_name": r.name}))

        # PE-004: modify code of a function running with another role
        for f in snap.functions:
            target = snap.principals.get(f.role_arn)
            if target and target.arn != p.arn:
                add(_edge("PE-004", p, target.arn, [evaluate(snap, p, "lambda:UpdateFunctionCode", f.arn)],
                          {"function_name": f.name, "function_arn": f.arn, "role_arn": target.arn, "role_name": target.name}))

        # PE-008 / PE-009: take over another user
        for u in users:
            if u.arn == p.arn:
                continue
            ctx = {"user_name": u.name, "user_arn": u.arn}
            add(_edge("PE-008", p, u.arn, [evaluate(snap, p, "iam:CreateAccessKey", u.arn)], ctx))
            login = [evaluate(snap, p, a, u.arn) for a in ("iam:CreateLoginProfile", "iam:UpdateLoginProfile")]
            ranked = sorted(login, key=lambda d: ["allowed", "explicit_deny", "boundary_block", "implicit_deny"].index(d["status"]))
            add(_edge("PE-009", p, u.arn, [ranked[0]], {**ctx, "login_action": ranked[0]["action"]}))

        edges[p.arn] = out
    return edges


def path_id(edges: list[dict[str, Any]]) -> str:
    key = "|".join(f"{e['primitive_id']}:{e['from_id']}>{e['to_id']}" for e in edges)
    return "FP-" + hashlib.sha256(key.encode()).hexdigest()[:10].upper()


def enumerate_paths(snap: Snapshot) -> tuple[list[list[dict[str, Any]]], set[str]]:
    """Return (raw paths as edge lists, admin principal set)."""
    admins = {arn for arn, p in snap.principals.items() if is_admin(snap, p)}
    edges = build_edges(snap, admins)
    paths: list[list[dict[str, Any]]] = []

    for start in sorted(a for a in snap.principals if a not in admins):
        found: list[list[dict[str, Any]]] = []

        def dfs(node: str, visited: set[str], trail: list[dict[str, Any]], _found: list = found) -> None:
            if len(_found) >= settings.max_paths_per_start:
                return
            for e in edges.get(node, []):
                nxt = e["to_id"]
                if nxt in visited:
                    continue
                new_trail = [*trail, e]
                if nxt == ADMIN_NODE or nxt in admins:
                    _found.append(new_trail)
                    continue
                if e["status"] == "blocked_by_guardrail":
                    continue
                if len(new_trail) < settings.max_hops:
                    dfs(nxt, visited | {nxt}, new_trail)

        dfs(start, {start}, [])
        paths.extend(found)
    return paths, admins
