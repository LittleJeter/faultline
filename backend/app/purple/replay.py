"""Synthesizes deterministic Stratus-style CloudTrail events for each privilege-escalation hop
and grades path coverage against active Detection-as-Code rules."""

from datetime import UTC, datetime, timedelta
from typing import Any

from app.detections.engine import DetectionRule, matches_event


def _base_ct_event(
    *,
    seq: int,
    actor_arn: str,
    event_source: str,
    event_name: str,
    request_parameters: dict[str, Any],
    response_elements: dict[str, Any] | None = None,
) -> dict[str, Any]:
    ts = (datetime(2026, 12, 4, 15, 0, 0, tzinfo=UTC) + timedelta(seconds=seq * 18)).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )
    is_role = ":role/" in actor_arn or ":assumed-role/" in actor_arn
    return {
        "eventVersion": "1.09",
        "eventID": f"faultline-replay-{seq:02d}",
        "eventTime": ts,
        "awsRegion": "us-east-1",
        "eventSource": event_source,
        "eventName": event_name,
        "sourceIPAddress": "198.51.100.77",
        "userAgent": "stratus-red-team/2.18.0 aws-sdk-go-v2",
        "userIdentity": {
            "type": "AssumedRole" if is_role else "IAMUser",
            "arn": actor_arn,
        },
        "requestParameters": request_parameters,
        "responseElements": response_elements or {},
    }


def synthesize_hop_events(edge: dict[str, Any], seq_start: int = 1) -> list[dict[str, Any]]:
    pid = edge["primitive_id"]
    actor = edge["from_id"]
    ctx = edge.get("context") or {}

    if pid == "PE-001":
        return [
            _base_ct_event(
                seq=seq_start,
                actor_arn=actor,
                event_source="iam.amazonaws.com",
                event_name="CreatePolicyVersion",
                request_parameters={
                    "policyArn": ctx.get("policy_arn"),
                    "setAsDefault": True,
                    "policyDocument": '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}',
                },
            )
        ]
    if pid == "PE-002":
        return [
            _base_ct_event(
                seq=seq_start,
                actor_arn=actor,
                event_source="iam.amazonaws.com",
                event_name="SetDefaultPolicyVersion",
                request_parameters={
                    "policyArn": ctx.get("policy_arn"),
                    "versionId": ctx.get("version_id", "v1"),
                },
            )
        ]
    if pid == "PE-003":
        return [
            _base_ct_event(
                seq=seq_start,
                actor_arn=actor,
                event_source="lambda.amazonaws.com",
                event_name="CreateFunction20150331",
                request_parameters={
                    "functionName": "privesc-runner",
                    "runtime": "python3.12",
                    "role": ctx.get("role_arn"),
                },
            ),
            _base_ct_event(
                seq=seq_start + 1,
                actor_arn=actor,
                event_source="lambda.amazonaws.com",
                event_name="Invoke",
                request_parameters={"functionName": "privesc-runner"},
            ),
        ]
    if pid == "PE-004":
        return [
            _base_ct_event(
                seq=seq_start,
                actor_arn=actor,
                event_source="lambda.amazonaws.com",
                event_name="UpdateFunctionCode20150331v2",
                request_parameters={
                    "functionName": ctx.get("function_name", "prod-fn"),
                    "zipFile": "<base64-payload>",
                },
            )
        ]
    if pid == "PE-005":
        return [
            _base_ct_event(
                seq=seq_start,
                actor_arn=actor,
                event_source="ec2.amazonaws.com",
                event_name="RunInstances",
                request_parameters={
                    "iamInstanceProfile": {"arn": ctx.get("role_arn")},
                    "imageId": "ami-0abcdef1234567890",
                    "instanceType": "t3.micro",
                },
            )
        ]
    if pid == "PE-006":
        is_user = ctx.get("self_kind") == "user"
        return [
            _base_ct_event(
                seq=seq_start,
                actor_arn=actor,
                event_source="iam.amazonaws.com",
                event_name="PutUserPolicy" if is_user else "PutRolePolicy",
                request_parameters={
                    "policyName": "inline-escalation",
                    "policyDocument": '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}',
                },
            )
        ]
    if pid == "PE-007":
        is_user = ctx.get("self_kind") == "user"
        return [
            _base_ct_event(
                seq=seq_start,
                actor_arn=actor,
                event_source="iam.amazonaws.com",
                event_name="AttachUserPolicy" if is_user else "AttachRolePolicy",
                request_parameters={"policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"},
            )
        ]
    if pid == "PE-008":
        return [
            _base_ct_event(
                seq=seq_start,
                actor_arn=actor,
                event_source="iam.amazonaws.com",
                event_name="CreateAccessKey",
                request_parameters={"userName": ctx.get("user_name")},
            )
        ]
    if pid == "PE-009":
        return [
            _base_ct_event(
                seq=seq_start,
                actor_arn=actor,
                event_source="iam.amazonaws.com",
                event_name=(ctx.get("login_action") or "CreateLoginProfile").split(":")[-1],
                request_parameters={"userName": ctx.get("user_name")},
            )
        ]
    if pid == "PE-010":
        return [
            _base_ct_event(
                seq=seq_start,
                actor_arn=actor,
                event_source="iam.amazonaws.com",
                event_name="UpdateAssumeRolePolicy",
                request_parameters={
                    "roleName": ctx.get("role_name"),
                    "policyDocument": f'{{"Statement":[{{"Effect":"Allow","Principal":{{"AWS":"{actor}"}},"Action":"sts:AssumeRole"}}]}}',
                },
            ),
            _base_ct_event(
                seq=seq_start + 1,
                actor_arn=actor,
                event_source="sts.amazonaws.com",
                event_name="AssumeRole",
                request_parameters={"roleArn": ctx.get("role_arn")},
            ),
        ]
    if pid == "PE-011":
        return [
            _base_ct_event(
                seq=seq_start,
                actor_arn=actor,
                event_source="sts.amazonaws.com",
                event_name="AssumeRole",
                request_parameters={"roleArn": ctx.get("role_arn")},
            )
        ]
    # PE-012: CloudFormation or Glue PassRole
    is_glue = ctx.get("service") == "glue"
    return [
        _base_ct_event(
            seq=seq_start,
            actor_arn=actor,
            event_source="glue.amazonaws.com" if is_glue else "cloudformation.amazonaws.com",
            event_name="CreateDevEndpoint" if is_glue else "CreateStack",
            request_parameters={
                "roleArn": ctx.get("role_arn"),
                "endpointName" if is_glue else "stackName": "faultline-privesc",
            },
        )
    ]


def grade_path_coverage(
    edges: list[dict[str, Any]], active_rules: list[DetectionRule]
) -> dict[str, Any]:
    """Replay synthetic CloudTrail telemetry for each hop and classify coverage."""
    if any(e["status"] == "blocked_by_guardrail" for e in edges):
        return {
            "coverage_state": "blocked_by_guardrail",
            "detected_hops": 0,
            "silent_hops": 0,
            "hops": [
                {
                    "hop_index": idx,
                    "primitive_id": e["primitive_id"],
                    "events": [],
                    "matched_rules": [],
                    "detected": False,
                }
                for idx, e in enumerate(edges)
            ],
        }

    seq = 1
    hop_results: list[dict[str, Any]] = []
    detected_hops = 0
    silent_hops = 0

    for idx, edge in enumerate(edges):
        evs = synthesize_hop_events(edge, seq_start=seq)
        seq += len(evs)
        matched = [
            {"id": r.id, "name": r.name, "severity": r.severity}
            for r in active_rules
            if any(matches_event(r, ev) for ev in evs)
        ]
        is_detected = len(matched) > 0
        if is_detected:
            detected_hops += 1
        else:
            silent_hops += 1
        hop_results.append(
            {
                "hop_index": idx,
                "primitive_id": edge["primitive_id"],
                "events": evs,
                "matched_rules": matched,
                "detected": is_detected,
            }
        )

    if detected_hops == 0:
        state = "silent_blind_spot"
    elif silent_hops == 0:
        state = "monitored"
    else:
        state = "partial_coverage"

    return {
        "coverage_state": state,
        "detected_hops": detected_hops,
        "silent_hops": silent_hops,
        "hops": hop_results,
    }
