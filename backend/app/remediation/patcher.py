"""Generates least-privilege IAM JSON + Terraform HCL patches and proves path elimination
by re-running the Faultline graph solver against the patched snapshot."""

import difflib
import json
from typing import Any

from app.analyzer.graph_solver import enumerate_paths, path_id
from app.analyzer.policy_eval import action_matches
from app.analyzer.privesc_catalog import PRIMITIVES
from app.detections.engine import DetectionRule, to_sigma
from app.snapshot import PolicyDocument, Snapshot, Statement, document_to_iam


def _locate_policy_doc(snap: Snapshot, grant_ref: dict[str, Any]) -> tuple[str, PolicyDocument | None]:
    src = grant_ref.get("source")
    if src == "inline":
        p = snap.principals.get(str(grant_ref.get("owner")))
        pname = str(grant_ref.get("policy_name"))
        if p and pname in p.inline_policies:
            return f"inline:{p.name}/{pname}", p.inline_policies[pname]
    elif src == "managed":
        pol = snap.policies.get(str(grant_ref.get("policy_arn")))
        if pol:
            ver = pol.default_version()
            if ver:
                return f"policy:{pol.name} ({ver.version_id})", ver.document
    elif src == "group_inline":
        grp = snap.groups.get(str(grant_ref.get("owner")))
        pname = str(grant_ref.get("policy_name"))
        if grp and pname in grp.inline_policies:
            return f"group:{grp.name}/{pname}", grp.inline_policies[pname]
    return "policy", None


def _render_terraform_hcl(policy_label: str, doc: PolicyDocument) -> str:
    safe_name = (
        policy_label.split(":")[-1]
        .split(" ")[0]
        .replace("/", "_")
        .replace("-", "_")
        .replace(".", "_")
        .lower()
    )
    iam_json = json.dumps(document_to_iam(doc), indent=2)
    return (
        f'resource "aws_iam_policy" "{safe_name}" {{\n'
        f'  name        = "{safe_name.replace("_", "-")}"\n'
        f'  description = "Least-privilege policy remediated by Faultline"\n'
        f"  policy      = jsonencode({iam_json})\n"
        f"}}"
    )


def apply_least_privilege_patch(snap: Snapshot, edges: list[dict[str, Any]]) -> dict[str, Any]:
    """Mutate a deep copy of `snap` to sever the terminal escalation edge with minimal blast impact."""
    patched = snap.model_copy(deep=True)
    target_edge = edges[-1]
    pid = target_edge["primitive_id"]
    pivot = PRIMITIVES[pid]["pivot"]
    ctx = target_edge.get("context") or {}

    # Pick the pivot decision (or first decision) that granted the escalation
    pivot_dec = next(
        (d for d in target_edge["required"] if action_matches(pivot, d["action"]) or d["action"] == pivot),
        target_edge["required"][0],
    )
    grant_refs = pivot_dec.get("granting") or []

    before_label = "inline-remediation"
    before_json = "{}"
    after_doc: PolicyDocument | None = None
    rationale = ""

    if grant_refs:
        ref = grant_refs[0]
        _, orig_doc = _locate_policy_doc(snap, ref)
        before_label, target_doc = _locate_policy_doc(patched, ref)
        if orig_doc and target_doc:
            before_json = json.dumps(document_to_iam(orig_doc), indent=2)
            idx = int(ref.get("statement_index", 0))
            if 0 <= idx < len(target_doc.statements):
                stmt = target_doc.statements[idx]
                if pivot == "iam:PassRole":
                    svc = ctx.get("service", "lambda")
                    scoped_arn = f"arn:aws:iam::{patched.account_id}:role/ScopedWorkloadExecutionRole"
                    stmt.resources = [scoped_arn]
                    stmt.conditions = {
                        **stmt.conditions,
                        "StringEquals": {"iam:PassedToService": f"{svc}.amazonaws.com"},
                    }
                    rationale = (
                        f"Scoped iam:PassRole from wildcard (*) to {scoped_arn} and enforced "
                        f"iam:PassedToService = {svc}.amazonaws.com."
                    )
                else:
                    remaining_actions = [
                        a for a in stmt.actions if not action_matches(a, pivot_dec["action"])
                    ]
                    if remaining_actions:
                        stmt.actions = remaining_actions
                        rationale = f"Removed {pivot_dec['action']} from statement actions while preserving read/operational permissions."
                    elif pivot_dec["action"] == "iam:CreateAccessKey":
                        stmt.resources = [
                            f"arn:aws:iam::{patched.account_id}:user/self/$${{aws:username}}"
                        ]
                        rationale = "Restricted iam:CreateAccessKey resource ARN from admin path wildcard to self-service user scope."
                    elif pivot_dec["action"] == "lambda:UpdateFunctionCode":
                        stmt.resources = [
                            f"arn:aws:lambda:us-east-1:{patched.account_id}:function:nonprod-*"
                        ]
                        rationale = f"Scoped lambda:UpdateFunctionCode away from privileged function {ctx.get('function_name')}."
                    else:
                        target_doc.statements.pop(idx)
                        rationale = f"Removed over-privileged statement granting {pivot_dec['action']}."

                # For PE-002, also prune non-default wildcard policy versions
                if pid == "PE-002" and ctx.get("policy_arn") in patched.policies:
                    mpol = patched.policies[ctx["policy_arn"]]
                    mpol.versions = [v for v in mpol.versions if v.is_default]
                    rationale += " Deleted stale non-default wildcard policy version."

                after_doc = target_doc

    # Fallback when escalation is granted solely via target role trust policy (e.g., explicit AssumeRole)
    if after_doc is None:
        src_p = patched.principals.get(target_edge["from_id"])
        if src_p:
            before_label = f"inline:{src_p.name}/faultline-guardrail"
            before_doc = src_p.inline_policies.get("faultline-guardrail", PolicyDocument())
            before_json = json.dumps(document_to_iam(before_doc), indent=2)
            new_doc = before_doc.model_copy(deep=True)
            new_doc.statements.append(
                Statement(
                    sid="FaultlineExplicitDenyGuardrail",
                    effect="Deny",
                    actions=[pivot_dec["action"]],
                    resources=[pivot_dec["resource"]],
                )
            )
            src_p.inline_policies["faultline-guardrail"] = new_doc
            after_doc = new_doc
            rationale = f"Added explicit Deny guardrail blocking {pivot_dec['action']} on {pivot_dec['resource']}."

    after_json = json.dumps(document_to_iam(after_doc or PolicyDocument()), indent=2)
    diff_lines = list(
        difflib.unified_diff(
            before_json.splitlines(),
            after_json.splitlines(),
            fromfile=f"a/{before_label}.json",
            tofile=f"b/{before_label}.json",
            lineterm="",
        )
    )
    return {
        "patched_snapshot": patched,
        "policy_label": before_label,
        "rationale": rationale,
        "iam_json_diff": "\n".join(diff_lines),
        "patched_iam_json": after_json,
        "terraform_hcl": _render_terraform_hcl(before_label, after_doc or PolicyDocument()),
    }


def build_remediation_bundle(
    snap: Snapshot,
    edges: list[dict[str, Any]],
    all_rules: list[DetectionRule],
) -> dict[str, Any]:
    if any(e["status"] == "blocked_by_guardrail" for e in edges):
        return {
            "policy_label": "Existing Guardrail Active",
            "rationale": edges[-1].get("guardrail_reason") or "Already blocked by guardrail.",
            "iam_json_diff": "",
            "patched_iam_json": "",
            "terraform_hcl": "",
            "recommended_rules": [],
        }

    patch = apply_least_privilege_patch(snap, edges)
    pids = {e["primitive_id"] for e in edges}
    rec_rules = [
        {
            "id": r.id,
            "name": r.name,
            "severity": r.severity,
            "sigma": to_sigma(r),
            "raw_yaml": r.raw_yaml,
        }
        for r in all_rules
        if pids & set(r.primitives)
    ]
    return {
        "policy_label": patch["policy_label"],
        "rationale": patch["rationale"],
        "iam_json_diff": patch["iam_json_diff"],
        "patched_iam_json": patch["patched_iam_json"],
        "terraform_hcl": patch["terraform_hcl"],
        "recommended_rules": rec_rules,
    }


def verify_patch_in_memory(
    snap: Snapshot, target_pid: str, edges: list[dict[str, Any]]
) -> dict[str, Any]:
    """Re-run the full graph solver against the patched snapshot to prove path elimination."""
    before_paths, _ = enumerate_paths(snap)
    exploitable_before = [p for p in before_paths if all(e["status"] == "exploitable" for e in p)]

    patch = apply_least_privilege_patch(snap, edges)
    patched_snap: Snapshot = patch["patched_snapshot"]
    after_paths, _ = enumerate_paths(patched_snap)
    exploitable_after = [
        p for p in after_paths if all(e["status"] == "exploitable" for e in p)
    ]
    remaining_ids = {path_id(p) for p in exploitable_after}
    eliminated = target_pid not in remaining_ids
    return {
        "path_id": target_pid,
        "eliminated": eliminated,
        "paths_eliminated_count": max(0, len(exploitable_before) - len(exploitable_after)),
        "remaining_exploitable_paths": len(exploitable_after),
        "rationale": patch["rationale"],
        "iam_json_diff": patch["iam_json_diff"],
        "patched_snapshot": patched_snap,
    }
