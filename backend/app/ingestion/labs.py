"""Seeded lab environments, authored in the *native* AWS and Terraform JSON formats so they
exercise the real parsers end-to-end.

Expected findings (asserted in tests):
  startup_prod_aws     -> 8 paths: 3 silent, 3 monitored, 2 blocked by guardrail
  terraform_pr_drift   -> 2 paths: 1 silent (PassRole->Glue), 1 monitored (CreateAccessKey)
  hardened_baseline    -> 0 paths
"""

import json
from typing import Any

# ---------------------------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------------------------


def _doc(*statements: dict[str, Any]) -> dict[str, Any]:
    return {"Version": "2012-10-17", "Statement": list(statements)}


def _allow(actions: str | list[str], resources: str | list[str] = "*", condition: dict | None = None) -> dict:
    s: dict[str, Any] = {"Effect": "Allow", "Action": actions, "Resource": resources}
    if condition:
        s["Condition"] = condition
    return s


def _deny(actions: str | list[str], resources: str | list[str] = "*") -> dict:
    return {"Effect": "Deny", "Action": actions, "Resource": resources}


def _trust_service(service: str) -> dict:
    return _doc({"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"})


def _trust_aws(principal: str, condition: dict | None = None) -> dict:
    s: dict[str, Any] = {"Effect": "Allow", "Principal": {"AWS": principal}, "Action": "sts:AssumeRole"}
    if condition:
        s["Condition"] = condition
    return _doc(s)


ADMIN = "arn:aws:iam::aws:policy/AdministratorAccess"
READONLY = "arn:aws:iam::aws:policy/ReadOnlyAccess"


def _user(acct: str, name: str, *, path: str = "/", inline: dict | None = None, attached: list[str] | None = None,
          groups: list[str] | None = None, boundary: str | None = None,
          creds: dict[str, Any] | None = None) -> dict:
    u: dict[str, Any] = {
        "UserName": name,
        "Path": path,
        "Arn": f"arn:aws:iam::{acct}:user{path}{name}",
        "UserPolicyList": [{"PolicyName": k, "PolicyDocument": v} for k, v in (inline or {}).items()],
        "AttachedManagedPolicies": [{"PolicyName": a.rsplit("/", 1)[-1], "PolicyArn": a} for a in attached or []],
        "GroupList": groups or [],
    }
    if boundary:
        u["PermissionsBoundary"] = {"PermissionsBoundaryType": "Policy", "PermissionsBoundaryArn": boundary}
    if creds is not None:
        u["CredentialTelemetry"] = creds
    return u


def _role(acct: str, name: str, trust: dict, *, inline: dict | None = None, attached: list[str] | None = None,
          creds: dict[str, Any] | None = None) -> dict:
    r: dict[str, Any] = {
        "RoleName": name,
        "Path": "/",
        "Arn": f"arn:aws:iam::{acct}:role/{name}",
        "AssumeRolePolicyDocument": trust,
        "RolePolicyList": [{"PolicyName": k, "PolicyDocument": v} for k, v in (inline or {}).items()],
        "AttachedManagedPolicies": [{"PolicyName": a.rsplit("/", 1)[-1], "PolicyArn": a} for a in attached or []],
    }
    if creds is not None:
        r["CredentialTelemetry"] = creds
    return r


def _policy(acct: str, name: str, versions: list[tuple[str, bool, dict]]) -> dict:
    return {
        "PolicyName": name,
        "Arn": f"arn:aws:iam::{acct}:policy/{name}",
        "DefaultVersionId": next(v for v, d, _ in versions if d),
        "PolicyVersionList": [{"VersionId": v, "IsDefaultVersion": d, "Document": doc} for v, d, doc in versions],
    }


# ---------------------------------------------------------------------------------------------
# Lab 1 — Startup production AWS account (GetAccountAuthorizationDetails format)
# ---------------------------------------------------------------------------------------------


def startup_prod_aws() -> dict[str, Any]:
    a = "111122223333"
    data_policy = f"arn:aws:iam::{a}:policy/DataAnalystPolicy"
    boundary = f"arn:aws:iam::{a}:policy/SandboxBoundary"
    deny_iam = f"arn:aws:iam::{a}:policy/DenyIAMWrites"
    billing_fn = f"arn:aws:lambda:us-east-1:{a}:function:prod-billing-sync"

    return {
        "UserDetailList": [
            _user(a, "dana.analyst", attached=[data_policy], creds={
                "has_console_password": True,
                "mfa_enabled": True,
                "password_last_used_days_ago": 1,
                "access_keys": [
                    {"key_id": "AKIAIOSFODNN7DANA01", "status": "Active", "age_days": 42, "last_used_days_ago": 0, "last_used_service": "athena"},
                ],
            }),
            _user(a, "dev.ci", groups=["Engineering"], inline={
                "ci-assume-deploy": _doc(_allow("sts:AssumeRole", f"arn:aws:iam::{a}:role/CIDeployRole")),
            }, creds={
                "has_console_password": True,
                "mfa_enabled": True,
                "password_last_used_days_ago": 3,
                "access_keys": [
                    {"key_id": "AKIAIOSFODNN7DEVCI9", "status": "Active", "age_days": 112, "last_used_days_ago": 2, "last_used_service": "sts"},
                ],
            }),
            _user(a, "ops.engineer", groups=["Engineering"], inline={
                "fleet-ops": _doc(_allow(["iam:PassRole", "ec2:RunInstances", "ec2:DescribeInstances"])),
            }, creds={
                "has_console_password": True,
                "mfa_enabled": False,
                "password_last_used_days_ago": 1,
                "access_keys": [],
            }),
            _user(a, "support.lead", inline={
                "support-key-rotation": _doc(
                    _allow(["iam:CreateAccessKey", "iam:ListAccessKeys"], f"arn:aws:iam::{a}:user/admins/*"),
                    _allow("iam:ListUsers"),
                ),
            }, creds={
                "has_console_password": True,
                "mfa_enabled": True,
                "password_last_used_days_ago": 5,
                "access_keys": [],
            }),
            _user(a, "break.glass.admin", path="/admins/", attached=[ADMIN], creds={
                "has_console_password": True,
                "mfa_enabled": True,
                "password_last_used_days_ago": 34,
                "access_keys": [],
            }),
            _user(a, "intern.sandbox", boundary=boundary, inline={
                "self-service": _doc(
                    _allow(["iam:AttachUserPolicy", "iam:ListAttachedUserPolicies"], f"arn:aws:iam::{a}:user/intern.sandbox"),
                    _allow("s3:*"),
                ),
            }, creds={
                "has_console_password": True,
                "mfa_enabled": True,
                "password_last_used_days_ago": 2,
                "access_keys": [],
            }),
            _user(a, "contractor.temp", attached=[deny_iam], inline={
                "self-policy": _doc(_allow("iam:PutUserPolicy", f"arn:aws:iam::{a}:user/contractor.temp")),
            }, creds={
                "has_console_password": False,
                "mfa_enabled": False,
                "password_last_used_days_ago": None,
                "access_keys": [
                    {"key_id": "AKIATEMP9981UNUSED", "status": "Active", "age_days": 126, "last_used_days_ago": None, "last_used_service": None},
                ],
            }),
            _user(a, "data.pipeline", inline={
                "pipeline-deploy": _doc(
                    _allow("iam:PassRole", "*", {"StringEquals": {"iam:PassedToService": "lambda.amazonaws.com"}}),
                    _allow(["lambda:CreateFunction", "lambda:InvokeFunction", "lambda:GetFunction"]),
                ),
            }, creds={
                "has_console_password": False,
                "mfa_enabled": False,
                "access_keys": [
                    {"key_id": "AKIAPIPELINE4410OLD", "status": "Active", "age_days": 194, "last_used_days_ago": 148, "last_used_service": "lambda"},
                ],
            }),
        ],
        "GroupDetailList": [
            {
                "GroupName": "Engineering",
                "Arn": f"arn:aws:iam::{a}:group/Engineering",
                "GroupPolicyList": [],
                "AttachedManagedPolicies": [{"PolicyName": "ReadOnlyAccess", "PolicyArn": READONLY}],
            }
        ],
        "RoleDetailList": [
            _role(a, "CIDeployRole", _trust_aws(f"arn:aws:iam::{a}:user/dev.ci"), inline={
                "deploy-billing-sync": _doc(_allow(["lambda:UpdateFunctionCode", "lambda:GetFunction"], billing_fn)),
            }, creds={"role_last_used_days_ago": 2}),
            _role(a, "ProdAdminRole", _trust_service("lambda.amazonaws.com"), attached=[ADMIN],
                  creds={"role_last_used_days_ago": 0}),
            _role(a, "EC2FleetAdminRole", _trust_service("ec2.amazonaws.com"), attached=[ADMIN],
                  creds={"role_last_used_days_ago": 172}),
            _role(a, "ReportingRole", _trust_service("lambda.amazonaws.com"), inline={
                "reporting": _doc(_allow(["s3:GetObject", "logs:PutLogEvents"])),
            }, creds={"role_last_used_days_ago": 1}),
        ],
        "Policies": [
            _policy(a, "DataAnalystPolicy", [
                ("v1", False, _doc(_allow("*", "*"))),  # forgotten admin-era version
                ("v2", True, _doc(
                    _allow(["s3:GetObject", "s3:ListBucket", "athena:StartQueryExecution"]),
                    _allow(["iam:GetPolicyVersion", "iam:ListPolicyVersions", "iam:SetDefaultPolicyVersion"], data_policy),
                )),
            ]),
            _policy(a, "SandboxBoundary", [("v1", True, _doc(_allow(["s3:*", "lambda:*", "logs:*"])))]),
            _policy(a, "DenyIAMWrites", [("v1", True, _doc(_deny(["iam:Put*", "iam:Attach*", "iam:Create*", "iam:Update*"])))]),
        ],
        "Functions": [
            {"FunctionName": "prod-billing-sync", "FunctionArn": billing_fn, "Role": f"arn:aws:iam::{a}:role/ProdAdminRole"},
            {
                "FunctionName": "reporting-export",
                "FunctionArn": f"arn:aws:lambda:us-east-1:{a}:function:reporting-export",
                "Role": f"arn:aws:iam::{a}:role/ReportingRole",
            },
        ],
    }


# ---------------------------------------------------------------------------------------------
# Lab 2 — Unreviewed Terraform PR (terraform show -json format)
# ---------------------------------------------------------------------------------------------


def terraform_pr_drift() -> dict[str, Any]:
    a = "444455556666"
    pipeline_policy = _doc(
        _allow(["glue:CreateDevEndpoint", "glue:GetDevEndpoint"]),
        _allow("iam:PassRole"),
        _allow("iam:CreateAccessKey"),
        _allow(["s3:GetObject", "s3:PutObject"], "arn:aws:s3:::acme-datalake/*"),
        _allow("logs:*", f"arn:aws:logs:us-east-1:{a}:*"),
    )

    def res(rtype: str, name: str, values: dict[str, Any]) -> dict[str, Any]:
        return {"address": f"{rtype}.{name}", "mode": "managed", "type": rtype, "name": name,
                "provider_name": "registry.terraform.io/hashicorp/aws", "values": values}

    return {
        "format_version": "1.2",
        "terraform_version": "1.9.5",
        "planned_values": {
            "root_module": {
                "resources": [
                    res("aws_iam_role", "pipeline_worker", {
                        "name": "pipeline-worker", "path": "/",
                        "assume_role_policy": json.dumps(_trust_service("ecs-tasks.amazonaws.com")),
                        "permissions_boundary": None,
                    }),
                    res("aws_iam_policy", "pipeline_worker", {
                        "name": "pipeline-worker-policy", "path": "/", "policy": json.dumps(pipeline_policy),
                    }),
                    # policy_arn is unknown until apply -> resolved via configuration references
                    res("aws_iam_role_policy_attachment", "pipeline_worker", {"role": "pipeline-worker"}),
                    res("aws_iam_role", "glue_admin", {
                        "name": "glue-admin", "path": "/",
                        "assume_role_policy": json.dumps(_trust_service("glue.amazonaws.com")),
                    }),
                    res("aws_iam_role_policy_attachment", "glue_admin", {"role": "glue-admin", "policy_arn": ADMIN}),
                    res("aws_iam_role", "etl_reader", {
                        "name": "etl-reader", "path": "/",
                        "assume_role_policy": json.dumps(_trust_service("glue.amazonaws.com")),
                    }),
                    res("aws_iam_role_policy", "etl_reader", {
                        "name": "etl-read", "role": "etl-reader",
                        "policy": json.dumps(_doc(_allow(["s3:GetObject", "s3:ListBucket"], "arn:aws:s3:::acme-datalake*"))),
                    }),
                    res("aws_iam_user", "release_bot", {"name": "release-bot", "path": "/"}),
                    res("aws_iam_user_policy_attachment", "release_bot", {"user": "release-bot", "policy_arn": ADMIN}),
                ]
            }
        },
        "configuration": {
            "root_module": {
                "resources": [
                    {
                        "address": "aws_iam_role_policy_attachment.pipeline_worker",
                        "mode": "managed",
                        "type": "aws_iam_role_policy_attachment",
                        "name": "pipeline_worker",
                        "expressions": {
                            "policy_arn": {"references": ["aws_iam_policy.pipeline_worker.arn", "aws_iam_policy.pipeline_worker"]},
                            "role": {"references": ["aws_iam_role.pipeline_worker.name", "aws_iam_role.pipeline_worker"]},
                        },
                    }
                ]
            }
        },
    }


# ---------------------------------------------------------------------------------------------
# Lab 3 — Hardened least-privilege baseline (zero-false-positive check)
# ---------------------------------------------------------------------------------------------


def hardened_baseline() -> dict[str, Any]:
    a = "777788889999"
    return {
        "UserDetailList": [
            _user(a, "dev.reader", inline={
                "assume-audit": _doc(_allow("sts:AssumeRole", f"arn:aws:iam::{a}:role/ReadOnlyAuditRole")),
            }, creds={
                "has_console_password": True,
                "mfa_enabled": True,
                "password_last_used_days_ago": 2,
                "access_keys": [],
            }),
            _user(a, "deploy.bot", inline={
                "scoped-deploy": _doc(
                    _allow("iam:PassRole", f"arn:aws:iam::{a}:role/LambdaExecRole",
                           {"StringEquals": {"iam:PassedToService": "lambda.amazonaws.com"}}),
                    _allow(["lambda:CreateFunction", "lambda:InvokeFunction", "lambda:UpdateFunctionCode"],
                           f"arn:aws:lambda:us-east-1:{a}:function:app-*"),
                ),
            }, creds={
                "has_console_password": False,
                "mfa_enabled": False,
                "access_keys": [
                    {"key_id": "AKIAHARDENEDBOT001", "status": "Active", "age_days": 18, "last_used_days_ago": 1, "last_used_service": "lambda"},
                ],
            }),
            _user(a, "break.glass.admin", path="/admins/", attached=[ADMIN], creds={
                "has_console_password": True,
                "mfa_enabled": True,
                "password_last_used_days_ago": 28,
                "access_keys": [],
            }),
        ],
        "GroupDetailList": [],
        "RoleDetailList": [
            _role(a, "ReadOnlyAuditRole", _trust_aws(f"arn:aws:iam::{a}:user/dev.reader"), attached=[READONLY],
                  creds={"role_last_used_days_ago": 2}),
            _role(a, "LambdaExecRole", _trust_service("lambda.amazonaws.com"), inline={
                "logs": _doc(_allow(["logs:CreateLogStream", "logs:PutLogEvents"])),
            }, creds={"role_last_used_days_ago": 0}),
            _role(a, "OrgAdminRole",
                  _trust_aws(f"arn:aws:iam::{a}:root", {"Bool": {"aws:MultiFactorAuthPresent": "true"}}),
                  attached=[ADMIN], creds={"role_last_used_days_ago": 14}),
        ],
        "Policies": [],
        "Functions": [
            {
                "FunctionName": "app-api",
                "FunctionArn": f"arn:aws:lambda:us-east-1:{a}:function:app-api",
                "Role": f"arn:aws:iam::{a}:role/LambdaExecRole",
            }
        ],
    }


LABS: dict[str, dict[str, Any]] = {
    "startup_prod_aws": {
        "name": "Startup Prod AWS",
        "kind": "aws_iam",
        "description": "Production account export with forgotten policy versions, a CI deploy chain, "
        "EC2 PassRole, and two escalations stopped by guardrails.",
        "builder": startup_prod_aws,
    },
    "terraform_pr_drift": {
        "name": "Terraform PR Drift",
        "kind": "terraform_plan",
        "description": "Unreviewed `terraform plan` for a data pipeline that grants iam:PassRole and "
        "iam:CreateAccessKey on *.",
        "builder": terraform_pr_drift,
    },
    "hardened_baseline": {
        "name": "Hardened Baseline",
        "kind": "aws_iam",
        "description": "Least-privilege account with scoped ARNs, iam:PassedToService conditions, and MFA-gated "
        "admin trust. Expected: zero exploitable paths.",
        "builder": hardened_baseline,
    },
}
