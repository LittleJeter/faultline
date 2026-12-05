from fastapi.testclient import TestClient


def test_account_review_affiliations_ledger_and_unusual_flags(client: TestClient):
    payload = client.get("/api/v1/principals").json()
    assert payload["summary"]["total_principals"] == 12
    assert payload["summary"]["critical_drift"] >= 4
    assert payload["summary"]["total_unusual_flags"] >= 10

    by_name = {p["name"]: p for p in payload["principals"]}

    # 1. dev.ci -> Engineering group peer outlier + inline policy on group user + outbound role CIDeployRole
    dev_ci = by_name["dev.ci"]
    codes_dev = {f["code"] for f in dev_ci["unusual_flags"]}
    assert "UNUSUAL_INLINE_ON_GROUP_USER" in codes_dev
    assert "PEER_GROUP_OUTLIER" in codes_dev
    assert "SHADOW_ADMIN_REACHABLE" in codes_dev
    assert len(dev_ci["recommended_actions"]) >= 2
    assert any("ci-assume-deploy" in a["title"] for a in dev_ci["recommended_actions"])
    assert dev_ci["affiliations"]["groups"][0]["name"] == "Engineering"
    assert "ops.engineer" in dev_ci["affiliations"]["peer_principals"]
    assert dev_ci["affiliations"]["outbound_roles"][0]["role_name"] == "CIDeployRole"

    # 2. dana.analyst -> dormant *:* policy version v1 + excess iam:SetDefaultPolicyVersion
    dana = by_name["dana.analyst"]
    codes_dana = {f["code"] for f in dana["unusual_flags"]}
    assert "DORMANT_ADMIN_POLICY_VERSION" in codes_dana
    excess_actions_dana = {e["action"] for e in dana["ledger"]["excess"]}
    expected_actions_dana = {e["action"] for e in dana["ledger"]["expected"]}
    assert "iam:SetDefaultPolicyVersion" in excess_actions_dana
    assert "s3:GetObject" in expected_actions_dana

    # 3. intern.sandbox -> iam:AttachUserPolicy neutralized by SandboxBoundary (clipped, NOT excess)
    intern = by_name["intern.sandbox"]
    assert intern["affiliations"]["permissions_boundary"]["name"] == "SandboxBoundary"
    clipped_intern = {c["action"] for c in intern["ledger"]["clipped"]}
    assert "iam:AttachUserPolicy" in clipped_intern
    assert intern["counts"]["excess"] == 0

    # 4. ProdAdminRole -> compute service role holding AdministratorAccess + bound Lambda prod-billing-sync
    prod_admin = by_name["ProdAdminRole"]
    assert "OVERPRIVILEGED_SERVICE_ROLE" in {f["code"] for f in prod_admin["unusual_flags"]}
    assert prod_admin["affiliations"]["bound_functions"][0]["name"] == "prod-billing-sync"


def test_hardened_baseline_zero_excess_entitlement_drift(client: TestClient):
    client.post("/api/v1/environments/hardened_baseline/activate")
    payload = client.get("/api/v1/principals").json()
    assert payload["summary"]["critical_drift"] == 0
    assert payload["summary"]["excess_drift"] == 0
    assert payload["summary"]["total_excess_grants"] == 0


def test_principal_review_override_decision_and_in_memory_trim(client: TestClient):
    support_arn = "arn:aws:iam::111122223333:user/support.lead"
    dossier = client.get("/api/v1/principals/dossier", params={"arn": support_arn}).json()
    assert dossier["archetype"]["id"] == "support_readonly"
    assert dossier["counts"]["excess"] == 1
    assert dossier["ledger"]["excess"][0]["action"] == "iam:CreateAccessKey"
    assert dossier["trim_preview"] is not None

    # Save reviewer disposition & notes
    updated = client.patch(
        "/api/v1/principals/review",
        json={
            "arn": support_arn,
            "decision": "needs_trim",
            "notes": "Remove admin key-rotation grant; route via break-glass workflow.",
        },
    ).json()
    assert updated["review"]["decision"] == "needs_trim"
    assert "key-rotation" in updated["review"]["notes"]

    # Dry-run verify trim in memory proves excess drops 1 -> 0 and eliminates escalation path
    dry = client.post("/api/v1/principals/trim", json={"arn": support_arn, "apply": False}).json()
    assert dry["applied"] is False
    assert dry["before_excess"] == 1
    assert dry["after_excess"] == 0
    assert dry["paths_eliminated_count"] == 1

    # Apply trim and confirm live dossier is now aligned
    applied = client.post("/api/v1/principals/trim", json={"arn": support_arn, "apply": True}).json()
    assert applied["applied"] is True
    assert applied["dossier"]["counts"]["excess"] == 0
    assert applied["dossier"]["posture"] == "aligned"
