export type CoverageState =
  | 'silent_blind_spot'
  | 'partial_coverage'
  | 'monitored'
  | 'blocked_by_guardrail';

export interface EnvironmentItem {
  slug: string;
  name: string;
  source_kind: 'aws_iam' | 'terraform_plan';
  description: string;
  is_active: boolean;
  is_builtin: boolean;
  patches_applied_count: number;
}

export interface PathNode {
  id: string;
  name: string;
  kind: string;
}

export interface PathHop {
  hop_index: number;
  primitive_id: string;
  primitive_name: string;
  summary: string;
  mitre_id: string;
  tactic: string;
  from_id: string;
  from_name: string;
  to_id: string;
  to_name: string;
  status: string;
  confidence: 'confirmed' | 'conditional';
  guardrail_reason: string | null;
  required_permissions: Array<{
    action: string;
    resource: string;
    status: string;
    conditional: boolean;
    conditions: Array<Record<string, unknown>>;
    granting: Array<Record<string, unknown>>;
  }>;
  detected: boolean;
  matched_rules: Array<{ id: string; name: string; severity: string }>;
  replay_events: Array<Record<string, unknown>>;
}

export interface AttackPath {
  id: string;
  start_principal: string;
  start_arn: string;
  target_principal: string;
  target_arn: string;
  hop_count: number;
  title: string;
  subtitle: string;
  coverage_state: CoverageState;
  confidence: 'confirmed' | 'conditional';
  detected_hops: number;
  silent_hops: number;
  primitives: string[];
  mitre_techniques: string[];
  guardrail_reason: string | null;
  nodes: PathNode[];
  hops: PathHop[];
  remediation?: {
    policy_label: string;
    rationale: string;
    iam_json_diff: string;
    patched_iam_json: string;
    terraform_hcl: string;
    recommended_rules: Array<{
      id: string;
      name: string;
      severity: string;
      sigma: string;
      raw_yaml: string;
    }>;
  };
}

export interface RuleItem {
  id: string;
  name: string;
  description: string;
  severity: string;
  enabled: boolean;
  enabled_by_default: boolean;
  primitives: string[];
  mitre_attack: {
    tactic: string;
    technique_id: string;
    technique_name: string;
  };
  false_positives: string[];
  rationale: string;
  source_file: string;
  raw_yaml: string;
  sigma_yaml: string;
  matching_path_ids: string[];
}

export interface OverviewPayload {
  environment: {
    slug: string;
    name: string;
    source_kind: 'aws_iam' | 'terraform_plan';
    description: string;
    account_id: string;
    principal_count: number;
    admin_count: number;
    policy_count: number;
    function_count: number;
    patches_applied: Array<{ path_id: string; rationale: string; applied_at: string }>;
    unresolved: string[];
  };
  kpis: {
    exploitable_paths: number;
    silent_blind_spots: number;
    partial_coverage: number;
    monitored_paths: number;
    blocked_by_guardrail: number;
    conditional_paths: number;
    coverage_percent: number;
    active_rules: number;
    total_rules: number;
    flagged_principals?: number;
    total_unusual_flags?: number;
  };
  priority_paths: AttackPath[];
  topology_nodes: Array<{
    id: string;
    name: string;
    kind: 'user' | 'role' | 'admin';
    has_boundary: boolean;
    unusual_flags?: number;
    posture?: PrincipalPosture;
  }>;
  primitive_matrix: Array<{
    tactic: string;
    items: Array<{
      primitive_id: string;
      primitive_name: string;
      mitre_id: string;
      active_rule_ids: string[];
      exploitable_occurrences: number;
      silent_occurrences: number;
    }>;
  }>;
  unmodeled_boundaries: Array<{ area: string; detail: string }>;
  invariants: Array<{ name: string; detail: string }>;
}

export type PrincipalPosture =
  | 'critical_drift'
  | 'excess_drift'
  | 'hygiene_notice'
  | 'aligned';

export type ReviewDecision = 'unreviewed' | 'approved' | 'needs_trim' | 'revoke';

export interface UnusualFlag {
  code: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  title: string;
  detail: string;
  evidence: string;
}

export interface RecommendedAction {
  priority: 'p1_immediate' | 'p2_short_term' | 'p3_hardening' | 'aligned';
  priority_label: string;
  title: string;
  rationale: string;
  command: string | null;
  can_auto_trim: boolean;
  jump_path_id?: string;
}

export interface LedgerEntry {
  action: string;
  resource: string;
  source: string;
  conditional: boolean;
  conditions: Record<string, unknown>;
  status: string;
  reason: string;
}

export interface TrimPreview {
  target_kind: string;
  policy_label: string;
  policy_id: string;
  before_json: string;
  after_json: string;
  unified_diff: string;
  rationale: string;
}

export interface AccessKeyTelemetry {
  key_id: string;
  status: 'Active' | 'Inactive';
  age_days: number | null;
  last_used_days_ago: number | null;
  last_used_service: string | null;
}

export interface CredentialHygiene {
  telemetry_present: boolean;
  has_console_password: boolean | null;
  mfa_enabled: boolean | null;
  password_last_used_days_ago: number | null;
  role_last_used_days_ago: number | null;
  access_keys: AccessKeyTelemetry[];
}

export interface SimulationResult {
  principal_arn: string;
  principal_name: string;
  archetype_id: string;
  archetype_label: string;
  action: string;
  resource: string;
  status: 'allowed' | 'explicit_deny' | 'boundary_block' | 'implicit_deny';
  conditional: boolean;
  conditions: Array<Record<string, unknown>>;
  in_contract: boolean;
  contract_reason: string;
  granting: Array<Record<string, unknown> & { label: string }>;
  blocking: Array<Record<string, unknown>>;
  note: string | null;
}

export interface AuditReportPayload {
  filename_base: string;
  generated_at: string;
  markdown: string;
  json_report: Record<string, unknown>;
}

export interface PrincipalDossier {
  arn: string;
  name: string;
  kind: 'user' | 'role';
  path: string;
  is_direct_admin: boolean;
  posture: PrincipalPosture;
  risk_score: number;
  archetype: {
    id: string;
    label: string;
    summary: string;
    expected_summary: string[];
    inferred_id: string;
    inference_reason: string;
    is_overridden: boolean;
  };
  review: {
    decision: ReviewDecision;
    notes: string;
    updated_at: string | null;
  };
  counts: {
    expected: number;
    excess: number;
    clipped: number;
    unusual_flags: number;
    related_paths: number;
  };
  unusual_flags: UnusualFlag[];
  recommended_actions: RecommendedAction[];
  credentials: CredentialHygiene;
  affiliations: {
    groups: Array<{
      name: string;
      arn: string;
      attached_policies: string[];
      peer_members: string[];
    }>;
    peer_principals: string[];
    outbound_roles: Array<{
      role_name: string;
      role_arn: string;
      is_admin: boolean;
      explicit_in_trust: boolean;
      conditional: boolean;
    }>;
    inbound_trust: Array<{
      principal: string;
      principal_arn?: string;
      kind: string;
      is_external: boolean;
      is_wildcard: boolean;
      conditions: Record<string, unknown>;
    }>;
    bound_functions: Array<{ name: string; arn: string }>;
    policies: Array<{
      name: string;
      kind: 'inline' | 'aws_managed' | 'customer_managed';
      arn: string | null;
      via_group: string | null;
      statement_count: number;
      non_default_versions: number;
    }>;
    permissions_boundary: { arn: string; name: string } | null;
    related_paths: Array<{
      id: string;
      title: string;
      subtitle: string;
      coverage_state: CoverageState;
      hop_count: number;
      role_in_path: 'entry' | 'intermediate';
    }>;
  };
  ledger: {
    expected: LedgerEntry[];
    excess: LedgerEntry[];
    clipped: LedgerEntry[];
  };
  trim_preview?: TrimPreview | null;
}

export interface AccountReviewPayload {
  summary: {
    total_principals: number;
    critical_drift: number;
    excess_drift: number;
    aligned: number;
    total_unusual_flags: number;
    total_excess_grants: number;
    reviewed_count: number;
    stale_credential_count?: number;
  };
  archetypes: Array<{ id: string; label: string; summary: string }>;
  principals: PrincipalDossier[];
}
