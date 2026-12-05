import type {
  AccountReviewPayload,
  AttackPath,
  AuditReportPayload,
  EnvironmentItem,
  OverviewPayload,
  PrincipalDossier,
  ReviewDecision,
  RuleItem,
  SimulationResult,
} from '../types/faultline';

const API = '/api/v1';

async function req<T>(path: string, init?: RequestInit): Promise<T> {
  const resp = await fetch(`${API}${path}`, {
    headers: {
      ...(init?.body instanceof FormData ? {} : { 'Content-Type': 'application/json' }),
      ...init?.headers,
    },
    ...init,
  });
  if (!resp.ok) {
    let msg = `Request failed (${resp.status})`;
    try {
      const body = await resp.json();
      if (body?.detail) msg = typeof body.detail === 'string' ? body.detail : JSON.stringify(body.detail);
    } catch {
      // ignore
    }
    throw new Error(msg);
  }
  return resp.json() as Promise<T>;
}

export const api = {
  getOverview: () => req<OverviewPayload>('/overview'),
  getEnvironments: () => req<EnvironmentItem[]>('/environments'),
  activateEnvironment: (slug: string) =>
    req<OverviewPayload>(`/environments/${slug}/activate`, { method: 'POST' }),
  resetEnvironment: (slug: string) =>
    req<OverviewPayload>(`/environments/${slug}/reset`, { method: 'POST' }),
  uploadSnapshot: (name: string, file: File) => {
    const fd = new FormData();
    fd.append('file', file);
    return req<OverviewPayload>(
      `/environments/upload?name=${encodeURIComponent(name)}`,
      { method: 'POST', body: fd },
    );
  },
  importJson: (name: string, document: Record<string, unknown>, description = '') =>
    req<OverviewPayload>('/environments/import-json', {
      method: 'POST',
      body: JSON.stringify({ name, description, document }),
    }),
  getPaths: (coverageState?: string) =>
    req<AttackPath[]>(
      `/paths${coverageState ? `?coverage_state=${encodeURIComponent(coverageState)}` : ''}`,
    ),
  getPathDetail: (id: string) => req<AttackPath>(`/paths/${id}`),
  replayPath: (id: string) => req<AttackPath>(`/paths/${id}/replay`, { method: 'POST' }),
  verifyPatch: (id: string, apply = false) =>
    req<{
      path_id: string;
      eliminated: boolean;
      paths_eliminated_count: number;
      remaining_exploitable_paths: number;
      rationale: string;
      iam_json_diff: string;
      applied: boolean;
    }>(`/paths/${id}/verify-patch`, {
      method: 'POST',
      body: JSON.stringify({ apply }),
    }),
  getRules: () => req<RuleItem[]>('/rules'),
  toggleRule: (ruleId: string, enabled: boolean) =>
    req<{ rule_id: string; enabled: boolean; overview: OverviewPayload }>(
      `/rules/${ruleId}/toggle`,
      {
        method: 'PATCH',
        body: JSON.stringify({ enabled }),
      },
    ),
  getAccountReview: () => req<AccountReviewPayload>('/principals'),
  getPrincipalDossier: (arn: string) =>
    req<PrincipalDossier>(`/principals/dossier?arn=${encodeURIComponent(arn)}`),
  updatePrincipalReview: (payload: {
    arn: string;
    decision?: ReviewDecision;
    archetype_override?: string | null;
    notes?: string;
  }) =>
    req<PrincipalDossier>('/principals/review', {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),
  trimPrincipal: (arn: string, apply = false) =>
    req<{
      principal_arn: string;
      principal_name: string;
      archetype_id: string;
      rationale: string;
      before_excess: number;
      after_excess: number;
      before_flags: number;
      after_flags: number;
      paths_eliminated_count: number;
      applied: boolean;
      dossier: PrincipalDossier;
    }>('/principals/trim', {
      method: 'POST',
      body: JSON.stringify({ arn, apply }),
    }),
  simulatePrincipal: (arn: string, action: string, resource = '*') =>
    req<SimulationResult>('/principals/simulate', {
      method: 'POST',
      body: JSON.stringify({ arn, action, resource }),
    }),
  getAuditReport: () => req<AuditReportPayload>('/export/report'),
};
