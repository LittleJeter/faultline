import json

from fastapi.testclient import TestClient


def test_startup_prod_aws_exact_findings(client: TestClient):
    ov = client.get("/api/v1/overview").json()
    kpis = ov["kpis"]
    assert ov["environment"]["slug"] == "startup_prod_aws"
    assert kpis["exploitable_paths"] == 6
    assert kpis["silent_blind_spots"] == 3
    assert kpis["monitored_paths"] == 3
    assert kpis["blocked_by_guardrail"] == 2
    assert kpis["conditional_paths"] == 1

    paths = client.get("/api/v1/paths").json()
    assert len(paths) == 8

    # Verify explicit Deny and Permissions Boundary guardrails are distinguished
    blocked = [p for p in paths if p["coverage_state"] == "blocked_by_guardrail"]
    reasons = " ".join(p["guardrail_reason"] or "" for p in blocked)
    assert "permissions boundary" in reasons
    assert "explicit Deny" in reasons


def test_terraform_pr_drift_and_hardened_baseline(client: TestClient):
    # Activate Terraform PR Drift lab
    tf_ov = client.post("/api/v1/environments/terraform_pr_drift/activate").json()
    assert tf_ov["environment"]["source_kind"] == "terraform_plan"
    assert tf_ov["kpis"]["exploitable_paths"] == 2
    assert tf_ov["kpis"]["silent_blind_spots"] == 1
    assert tf_ov["kpis"]["monitored_paths"] == 1

    # Activate Hardened Baseline -> zero false positives
    hard_ov = client.post("/api/v1/environments/hardened_baseline/activate").json()
    assert hard_ov["kpis"]["exploitable_paths"] == 0
    assert hard_ov["kpis"]["silent_blind_spots"] == 0
    assert client.get("/api/v1/paths").json() == []


def test_toggling_detection_rule_regrades_silent_blind_spot(client: TestClient):
    before = client.get("/api/v1/overview").json()["kpis"]
    assert before["silent_blind_spots"] == 3

    # Enable FL-DET-002 (SetDefaultPolicyVersion) -> dana.analyst becomes monitored
    resp = client.patch("/api/v1/rules/FL-DET-002/toggle", json={"enabled": True})
    assert resp.status_code == 200
    after = resp.json()["overview"]["kpis"]
    assert after["silent_blind_spots"] == 2
    assert after["monitored_paths"] == 4


def test_every_exploitable_path_patch_proves_elimination(client: TestClient):
    paths = client.get("/api/v1/paths").json()
    exploitable = [p for p in paths if p["coverage_state"] != "blocked_by_guardrail"]
    assert len(exploitable) == 6

    # Dry-run verify every exploitable path proves elimination in memory
    for p in exploitable:
        detail = client.get(f"/api/v1/paths/{p['id']}").json()
        assert detail["remediation"]["iam_json_diff"] != ""
        assert 'resource "aws_iam_policy"' in detail["remediation"]["terraform_hcl"]

        ver = client.post(f"/api/v1/paths/{p['id']}/verify-patch", json={"apply": False}).json()
        assert ver["eliminated"] is True, f"Patch did not eliminate {p['id']} ({p['subtitle']})"
        assert ver["applied"] is False

    # Apply patch on CIDeployRole -> ProdAdminRole: severs BOTH CIDeployRole->Admin and dev.ci->CIDeployRole->Admin (6 -> 4)!
    first_id = exploitable[0]["id"]
    applied = client.post(f"/api/v1/paths/{first_id}/verify-patch", json={"apply": True}).json()
    assert applied["eliminated"] is True
    assert applied["applied"] is True
    assert applied["paths_eliminated_count"] == 2
    assert client.get("/api/v1/overview").json()["kpis"]["exploitable_paths"] == 4

    # Reset environment restores original 6 exploitable paths
    reset_ov = client.post("/api/v1/environments/startup_prod_aws/reset").json()
    assert reset_ov["kpis"]["exploitable_paths"] == 6


def test_replay_and_custom_snapshot_upload(client: TestClient):
    paths = client.get("/api/v1/paths").json()
    pid = paths[0]["id"]
    replay = client.post(f"/api/v1/paths/{pid}/replay")
    assert replay.status_code == 200
    assert len(replay.json()["hops"][0]["replay_events"]) >= 1

    minimal_iam = json.dumps(
        {
            "UserDetailList": [
                {
                    "UserName": "ci-user",
                    "Arn": "arn:aws:iam::999988887777:user/ci-user",
                    "UserPolicyList": [
                        {
                            "PolicyName": "allow-attach",
                            "PolicyDocument": {
                                "Statement": [
                                    {"Effect": "Allow", "Action": "iam:AttachUserPolicy", "Resource": "*"}
                                ]
                            },
                        }
                    ],
                }
            ],
            "RoleDetailList": [],
            "GroupDetailList": [],
            "Policies": [],
        }
    ).encode("utf-8")

    up = client.post(
        "/api/v1/environments/upload?name=CI+Audit",
        files={"file": ("iam.json", minimal_iam, "application/json")},
    )
    assert up.status_code == 200
    assert up.json()["environment"]["account_id"] == "999988887777"
    assert up.json()["kpis"]["exploitable_paths"] == 1
