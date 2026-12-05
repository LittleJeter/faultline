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
  };
  priority_paths: AttackPath[];
  topology_nodes: Array<{
    id: string;
    name: string;
    kind: 'user' | 'role' | 'admin';
    has_boundary: boolean;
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
