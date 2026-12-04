"""Parser for `aws iam get-account-authorization-details` JSON output.

Lambda function-to-role mappings are not part of that API; Faultline accepts an optional
top-level `Functions` list (the shape returned by `aws lambda list-functions`) merged in.
"""

from typing import Any

from app.ingestion.aws_managed import resolve_policy_references
from app.snapshot import (
    Group,
    LambdaFunction,
    ManagedPolicy,
    PolicyVersion,
    Principal,
    Snapshot,
    parse_policy_document,
)


def looks_like_aws_iam(data: Any) -> bool:
    return isinstance(data, dict) and any(
        k in data for k in ("UserDetailList", "RoleDetailList", "GroupDetailList", "Policies")
    )


def _account_from_arn(arn: str) -> str | None:
    parts = arn.split(":")
    if len(parts) > 4 and parts[4].isdigit():
        return parts[4]
    return None


def parse_aws_iam(data: dict[str, Any]) -> Snapshot:
    if not looks_like_aws_iam(data):
        raise ValueError("Not an AWS GetAccountAuthorizationDetails document")

    account_id = None
    for key in ("UserDetailList", "RoleDetailList", "GroupDetailList"):
        for item in data.get(key, []) or []:
            account_id = _account_from_arn(str(item.get("Arn", "")))
            if account_id:
                break
        if account_id:
            break

    snap = Snapshot(account_id=account_id or "000000000000", source_kind="aws_iam")
    if not account_id:
        snap.unresolved.append("Account ID could not be determined from ARNs; using placeholder 000000000000.")

    for pol in data.get("Policies", []) or []:
        versions = []
        for v in pol.get("PolicyVersionList", []) or []:
            versions.append(
                PolicyVersion(
                    version_id=str(v.get("VersionId", "v1")),
                    is_default=bool(v.get("IsDefaultVersion")),
                    document=parse_policy_document(v.get("Document")),
                )
            )
        arn = str(pol["Arn"])
        snap.policies[arn] = ManagedPolicy(
            arn=arn,
            name=str(pol.get("PolicyName", arn.rsplit("/", 1)[-1])),
            aws_managed=arn.startswith("arn:aws:iam::aws:policy/"),
            versions=versions,
        )

    for g in data.get("GroupDetailList", []) or []:
        name = str(g["GroupName"])
        snap.groups[name] = Group(
            name=name,
            arn=str(g.get("Arn", "")),
            inline_policies={
                str(p["PolicyName"]): parse_policy_document(p.get("PolicyDocument"))
                for p in g.get("GroupPolicyList", []) or []
            },
            attached_policy_arns=[str(a["PolicyArn"]) for a in g.get("AttachedManagedPolicies", []) or []],
        )

    for u in data.get("UserDetailList", []) or []:
        arn = str(u["Arn"])
        snap.principals[arn] = Principal(
            arn=arn,
            name=str(u["UserName"]),
            kind="user",
            path=str(u.get("Path", "/")),
            inline_policies={
                str(p["PolicyName"]): parse_policy_document(p.get("PolicyDocument"))
                for p in u.get("UserPolicyList", []) or []
            },
            attached_policy_arns=[str(a["PolicyArn"]) for a in u.get("AttachedManagedPolicies", []) or []],
            groups=[str(x) for x in u.get("GroupList", []) or []],
            permissions_boundary_arn=(u.get("PermissionsBoundary") or {}).get("PermissionsBoundaryArn"),
        )

    for r in data.get("RoleDetailList", []) or []:
        arn = str(r["Arn"])
        snap.principals[arn] = Principal(
            arn=arn,
            name=str(r["RoleName"]),
            kind="role",
            path=str(r.get("Path", "/")),
            inline_policies={
                str(p["PolicyName"]): parse_policy_document(p.get("PolicyDocument"))
                for p in r.get("RolePolicyList", []) or []
            },
            attached_policy_arns=[str(a["PolicyArn"]) for a in r.get("AttachedManagedPolicies", []) or []],
            permissions_boundary_arn=(r.get("PermissionsBoundary") or {}).get("PermissionsBoundaryArn"),
            trust_policy=parse_policy_document(r.get("AssumeRolePolicyDocument")),
        )

    for f in data.get("Functions", []) or []:
        if f.get("Role") and f.get("FunctionArn"):
            snap.functions.append(
                LambdaFunction(name=str(f["FunctionName"]), arn=str(f["FunctionArn"]), role_arn=str(f["Role"]))
            )

    resolve_policy_references(snap)
    return snap
