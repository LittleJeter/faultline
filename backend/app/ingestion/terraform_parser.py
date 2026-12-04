"""Parser for `terraform show -json` output (plan or state).

Values that are unknown until apply (e.g. an attachment's `policy_arn` pointing at a policy created
in the same plan) are resolved through the plan's `configuration` expression references.
"""

import re
from typing import Any

from app.ingestion.aws_managed import resolve_policy_references
from app.snapshot import LambdaFunction, ManagedPolicy, PolicyVersion, Principal, Snapshot, parse_policy_document

ACCOUNT_RE = re.compile(r"arn:aws:[a-z0-9-]+:[a-z0-9-]*:(\d{12}):")


def looks_like_terraform(data: Any) -> bool:
    return isinstance(data, dict) and (
        "planned_values" in data or "resource_changes" in data or ("values" in data and "format_version" in data)
    )


def _collect_resources(module: dict[str, Any] | None) -> list[dict[str, Any]]:
    if not module:
        return []
    out = list(module.get("resources", []) or [])
    for child in module.get("child_modules", []) or []:
        out.extend(_collect_resources(child))
    return out


def _collect_config(module: dict[str, Any] | None, out: dict[str, dict[str, Any]]) -> None:
    if not module:
        return
    for r in module.get("resources", []) or []:
        out[str(r.get("address"))] = r.get("expressions", {}) or {}
    for call in (module.get("module_calls", {}) or {}).values():
        _collect_config(call.get("module"), out)


def parse_terraform(data: dict[str, Any]) -> Snapshot:
    if not looks_like_terraform(data):
        raise ValueError("Not a `terraform show -json` document")

    root = (data.get("planned_values") or data.get("values") or {}).get("root_module")
    resources = _collect_resources(root)
    config_exprs: dict[str, dict[str, Any]] = {}
    _collect_config((data.get("configuration") or {}).get("root_module"), config_exprs)
    by_address = {str(r.get("address")): r for r in resources}

    # Discover the account ID from any ARN embedded in the plan.
    account_id = None
    match = ACCOUNT_RE.search(str(resources))
    if match:
        account_id = match.group(1)
    snap = Snapshot(account_id=account_id or "000000000000", source_kind="terraform_plan")
    if not account_id:
        snap.unresolved.append("Account ID not present in plan; using placeholder 000000000000.")

    def arn_for(resource: dict[str, Any]) -> str | None:
        vals = resource.get("values") or {}
        if vals.get("arn"):
            return str(vals["arn"])
        rtype, name, path = resource.get("type"), vals.get("name"), vals.get("path") or "/"
        if not name:
            return None
        if rtype == "aws_iam_user":
            return f"arn:aws:iam::{snap.account_id}:user{path}{name}"
        if rtype == "aws_iam_role":
            return f"arn:aws:iam::{snap.account_id}:role{path}{name}"
        if rtype == "aws_iam_policy":
            return f"arn:aws:iam::{snap.account_id}:policy{path}{name}"
        return None

    def resolve(resource: dict[str, Any], field: str, want: str) -> str | None:
        """Return a field's value, falling back to configuration references for unknown values."""
        vals = resource.get("values") or {}
        if vals.get(field):
            return str(vals[field])
        refs = (config_exprs.get(str(resource.get("address")), {}).get(field) or {}).get("references") or []
        for ref in refs:
            target_addr = ref if ref in by_address else ref.rsplit(".", 1)[0]
            target = by_address.get(target_addr)
            if not target:
                continue
            if want == "arn":
                return arn_for(target)
            return (target.get("values") or {}).get("name")
        return None

    # Pass 1: principals and managed policies.
    for r in resources:
        vals, rtype = r.get("values") or {}, r.get("type")
        if rtype in ("aws_iam_user", "aws_iam_role"):
            arn = arn_for(r)
            if not arn:
                continue
            snap.principals[arn] = Principal(
                arn=arn,
                name=str(vals["name"]),
                kind="user" if rtype == "aws_iam_user" else "role",
                path=str(vals.get("path") or "/"),
                permissions_boundary_arn=vals.get("permissions_boundary") or None,
                trust_policy=parse_policy_document(vals.get("assume_role_policy"))
                if rtype == "aws_iam_role"
                else None,
            )
        elif rtype == "aws_iam_policy":
            arn = arn_for(r)
            if not arn or not vals.get("policy"):
                continue
            snap.policies[arn] = ManagedPolicy(
                arn=arn,
                name=str(vals["name"]),
                versions=[PolicyVersion(version_id="v1", is_default=True, document=parse_policy_document(vals["policy"]))],
            )

    by_name = {(p.kind, p.name): p for p in snap.principals.values()}

    # Pass 2: inline policies, attachments, and Lambda functions.
    for r in resources:
        vals, rtype = r.get("values") or {}, r.get("type")
        if rtype in ("aws_iam_user_policy", "aws_iam_role_policy"):
            kind = "user" if rtype == "aws_iam_user_policy" else "role"
            owner = resolve(r, kind, "name")
            target = by_name.get((kind, owner or ""))
            if target and vals.get("policy"):
                target.inline_policies[str(vals.get("name") or r.get("name"))] = parse_policy_document(vals["policy"])
        elif rtype in ("aws_iam_user_policy_attachment", "aws_iam_role_policy_attachment"):
            kind = "user" if rtype == "aws_iam_user_policy_attachment" else "role"
            owner = resolve(r, kind, "name")
            policy_arn = resolve(r, "policy_arn", "arn")
            target = by_name.get((kind, owner or ""))
            if target and policy_arn:
                target.attached_policy_arns.append(policy_arn)
            elif not policy_arn:
                snap.unresolved.append(f"{r.get('address')}: policy_arn unknown at plan time and not resolvable.")
        elif rtype == "aws_lambda_function":
            role_arn = resolve(r, "role", "arn")
            name = vals.get("function_name")
            if role_arn and name:
                snap.functions.append(
                    LambdaFunction(
                        name=str(name),
                        arn=f"arn:aws:lambda:us-east-1:{snap.account_id}:function:{name}",
                        role_arn=role_arn,
                    )
                )

    resolve_policy_references(snap)
    return snap
