# Faultline

[![CI](https://github.com/LittleJeter/faultline/actions/workflows/ci.yml/badge.svg)](https://github.com/LittleJeter/faultline/actions/workflows/ci.yml)

**Cloud IAM privilege-escalation analyzer and purple-team detection lab — parses AWS IAM exports and Terraform plans, solves multi-hop escalation chains, replays CloudTrail telemetry to find silent blind spots, and proves least-privilege patches by re-running the solver.**

Preventive IAM scanners list over-permissive policies without telling you whether the SOC would notice if someone used them; SIEM rule packs ship detections without checking which privilege-escalation paths actually exist in your IAM graph. **Faultline** joins the two:

- **Parses real cloud configuration inputs.** Native `aws iam get-account-authorization-details` JSON and `terraform show -json` plans (including unknown plan-time references resolved via `configuration` expressions).
- **Evaluates effective permissions and guardrails.** Models `Allow`, explicit `Deny` precedence, IAM `PermissionsBoundary` intersections, `NotAction`, ARN wildcards, and role trust policies—surfacing paths stopped by guardrails alongside exploitable ones.
- **Solves 12 multi-hop escalation primitives.** Finds 1- to 4-hop chains (`iam:PassRole` + Lambda/EC2/Glue/CloudFormation, `CreatePolicyVersion`, `SetDefaultPolicyVersion`, `UpdateFunctionCode`, inline/managed policy attachment, cross-user access keys, login profile resets, trust tampering, and `sts:AssumeRole` chaining).
- **Replays synthetic CloudTrail telemetry to expose silent blind spots.** Synthesizes Stratus-style CloudTrail events for every hop, evaluates them against 10 Detection-as-Code YAML rules, and highlights **Silent Blind Spots** (paths that are *both* exploitable in IAM *and* uncaught in CloudTrail).
- **Audits every account & principal against intended baselines.** Maps affiliations (groups, peer cohort, inbound/outbound `sts:AssumeRole` trusts, bound Lambda workloads, and policy provenance), compares **Expected (In-Contract)** vs. **Excess / Unapproved Additions** vs. **Guardrail-Clipped** permissions across 7 role archetypes, flags structural and credential anomalies (inline policies on group users, peer-group outliers, dormant `*:*` policy versions, compute service roles holding `AdministratorAccess`, console accounts without MFA, and 90+ day stale/unused access keys), includes a live **"Can They Do X?"** `(Principal, Action, Resource)` simulator, and exports one-click Markdown/JSON sign-off reports.
- **Proves least-privilege fixes in memory.** Generates unified IAM JSON diffs and Terraform HCL snippets—and clicking **Verify Patch** or **Verify Trim in Memory** mutates an ephemeral copy of the snapshot and re-runs the solver to prove excess grants and escalation paths disappear.

---

## Invariants enforced in code

| Invariant | How it's enforced |
|---|---|
| **Deterministic static + replay engine** | Policy evaluation, multi-hop DFS pathfinding, CloudTrail event synthesis, and diff generation run deterministically with zero LLM dependency. |
| **Conditions are never guessed** | IAM statements gated by `Condition` blocks (e.g., `iam:PassedToService`, `aws:MultiFactorAuthPresent`) are marked `conditional` rather than silently assumed safe or exploitable. |
| **Patches prove elimination** | `verify_patch_in_memory` applies the diff to a deep-copied `Snapshot` and re-executes `enumerate_paths` rather than trusting a static string template. |
| **Unmodeled boundaries are named** | Unknown AWS-managed/external policy ARNs grant nothing and are recorded in `snapshot.unresolved`; static plans without credential telemetry report `telemetry_present=False` instead of assuming MFA or key freshness; SCPs and resource policies are listed under **Unmodeled Boundaries**. |

---

## Architecture

```mermaid
flowchart LR
    IAM["AWS IAM JSON\n(GetAccountAuthorizationDetails)"] --> PARSE["Snapshot Parser"]
    TF["Terraform Plan JSON\n(terraform show -json)"] --> PARSE
    PARSE --> EVAL["Effective IAM Evaluator\n(Allow · Deny · Boundaries · Conditions)"]
    EVAL --> GRAPH["12-Primitive Multi-Hop\nGraph Solver"]
    EVAL --> REVIEW["Account Review & Drift\n(Affiliations · Contract · Anomalies)"]
    GRAPH --> REPLAY["Stratus-Style CloudTrail\nReplay Synthesizer"]
    REPLAY --> DAC["Detection-as-Code\nYAML Rule Engine"]
    GRAPH & REVIEW --> PATCH["IAM Diff + Terraform HCL\n& In-Memory Solver Verifier"]
    DAC & PATCH & REVIEW <--> UI["Freeform + Xcode Workbench\n(React + TypeScript + ⌘K)"]
```

---

## Quickstart (Docker Compose — Isolated)

```bash
docker compose up --build
```

- **Faultline Console:** http://localhost:3010
- **OpenAPI Docs:** http://localhost:8010/docs

### Local Development & Verification

```bash
cd backend
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
python -m app.detections.validate_rules
pytest -v
ruff check app tests
```

---

## What has not been exercised

- **AWS Organizations SCPs & RCPs:** Account-level snapshots do not include parent OU Service Control Policies unless merged externally.
- **Resource-based policies outside IAM/Lambda:** S3 bucket policies, KMS key policies, and SNS/SQS policies are not evaluated in v0.1.
- **Runtime `Condition` context evaluation:** Condition blocks are preserved and flagged `conditional` rather than evaluated against simulated VPC/IP/tag contexts.
