"""Canonical, source-agnostic model of an AWS IAM environment.

Both the AWS `GetAccountAuthorizationDetails` parser and the Terraform plan parser emit this
structure, so every downstream stage (evaluator, graph solver, replay, patcher) is input-agnostic.
"""

import json
from typing import Any, Literal
from urllib.parse import unquote

from pydantic import BaseModel, Field


class Statement(BaseModel):
    sid: str | None = None
    effect: Literal["Allow", "Deny"] = "Allow"
    actions: list[str] = Field(default_factory=list)
    not_actions: list[str] = Field(default_factory=list)
    resources: list[str] = Field(default_factory=list)
    principals: dict[str, list[str]] = Field(default_factory=dict)
    conditions: dict[str, Any] = Field(default_factory=dict)


class PolicyDocument(BaseModel):
    statements: list[Statement] = Field(default_factory=list)


class PolicyVersion(BaseModel):
    version_id: str
    is_default: bool
    document: PolicyDocument


class AccessKeyInfo(BaseModel):
    key_id: str
    status: Literal["Active", "Inactive"] = "Active"
    age_days: int | None = None
    last_used_days_ago: int | None = None
    last_used_service: str | None = None


class CredentialHygiene(BaseModel):
    telemetry_present: bool = False
    has_console_password: bool | None = None
    mfa_enabled: bool | None = None
    password_last_used_days_ago: int | None = None
    role_last_used_days_ago: int | None = None
    access_keys: list[AccessKeyInfo] = Field(default_factory=list)


class ManagedPolicy(BaseModel):
    arn: str
    name: str
    aws_managed: bool = False
    versions: list[PolicyVersion] = Field(default_factory=list)

    def default_version(self) -> PolicyVersion | None:
        for v in self.versions:
            if v.is_default:
                return v
        return self.versions[0] if self.versions else None

    def default_document(self) -> PolicyDocument:
        v = self.default_version()
        return v.document if v else PolicyDocument()


class Principal(BaseModel):
    arn: str
    name: str
    kind: Literal["user", "role"]
    path: str = "/"
    inline_policies: dict[str, PolicyDocument] = Field(default_factory=dict)
    attached_policy_arns: list[str] = Field(default_factory=list)
    groups: list[str] = Field(default_factory=list)
    permissions_boundary_arn: str | None = None
    trust_policy: PolicyDocument | None = None
    credentials: CredentialHygiene = Field(default_factory=CredentialHygiene)


class Group(BaseModel):
    name: str
    arn: str
    inline_policies: dict[str, PolicyDocument] = Field(default_factory=dict)
    attached_policy_arns: list[str] = Field(default_factory=list)


class LambdaFunction(BaseModel):
    name: str
    arn: str
    role_arn: str


class Snapshot(BaseModel):
    account_id: str
    source_kind: Literal["aws_iam", "terraform_plan"]
    principals: dict[str, Principal] = Field(default_factory=dict)
    groups: dict[str, Group] = Field(default_factory=dict)
    policies: dict[str, ManagedPolicy] = Field(default_factory=dict)
    functions: list[LambdaFunction] = Field(default_factory=list)
    unresolved: list[str] = Field(default_factory=list)


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def parse_policy_document(doc: Any) -> PolicyDocument:
    """Parse an IAM policy document (dict, JSON string, or URL-encoded JSON string)."""
    if doc is None:
        return PolicyDocument()
    if isinstance(doc, str):
        try:
            doc = json.loads(doc)
        except json.JSONDecodeError:
            doc = json.loads(unquote(doc))
    if not isinstance(doc, dict):
        raise ValueError("Policy document must be a JSON object")

    raw_statements = doc.get("Statement", [])
    if isinstance(raw_statements, dict):
        raw_statements = [raw_statements]

    statements: list[Statement] = []
    for s in raw_statements:
        if not isinstance(s, dict):
            continue
        principals: dict[str, list[str]] = {}
        p = s.get("Principal")
        if p == "*":
            principals = {"AWS": ["*"]}
        elif isinstance(p, dict):
            principals = {str(k): [str(x) for x in _as_list(v)] for k, v in p.items()}
        resources = [str(r) for r in _as_list(s.get("Resource"))]
        if not resources and not principals:
            resources = ["*"]
        statements.append(
            Statement(
                sid=s.get("Sid"),
                effect="Deny" if s.get("Effect") == "Deny" else "Allow",
                actions=[str(a) for a in _as_list(s.get("Action"))],
                not_actions=[str(a) for a in _as_list(s.get("NotAction"))],
                resources=resources,
                principals=principals,
                conditions=s.get("Condition") or {},
            )
        )
    return PolicyDocument(statements=statements)


def _single_or_list(values: list[str]) -> str | list[str]:
    return values[0] if len(values) == 1 else list(values)


def document_to_iam(doc: PolicyDocument) -> dict[str, Any]:
    """Serialize a PolicyDocument back to canonical IAM JSON (stable ordering for clean diffs)."""
    out: list[dict[str, Any]] = []
    for s in doc.statements:
        d: dict[str, Any] = {}
        if s.sid:
            d["Sid"] = s.sid
        d["Effect"] = s.effect
        if s.principals:
            d["Principal"] = {k: _single_or_list(v) for k, v in s.principals.items()}
        if s.actions:
            d["Action"] = _single_or_list(s.actions)
        if s.not_actions:
            d["NotAction"] = _single_or_list(s.not_actions)
        if s.resources and not s.principals:
            d["Resource"] = _single_or_list(s.resources)
        if s.conditions:
            d["Condition"] = s.conditions
        out.append(d)
    return {"Version": "2012-10-17", "Statement": out}
