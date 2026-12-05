import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  ArrowUpRight,
  CheckCircle2,
  ClipboardList,
  Copy,
  FileCode2,
  GitBranch,
  KeyRound,
  Layers,
  Play,
  RotateCcw,
  Scissors,
  Search,
  Shield,
  ShieldAlert,
  Sparkles,
  Terminal,
  UserCheck,
  Users,
} from 'lucide-react';
import { api } from '../api/client';
import { CoverageBadge } from '../components/CoverageBadge';
import type {
  AccountReviewPayload,
  PrincipalDossier,
  PrincipalPosture,
  ReviewDecision,
  SimulationResult,
} from '../types/faultline';

interface AccountReviewPageProps {
  reviewData: AccountReviewPayload | null;
  selectedPrincipalArn: string | null;
  onSelectPrincipal: (arn: string) => void;
  onJumpToPath: (pathId: string) => void;
  onRefreshGlobal: () => void;
  onNotify: (msg: string) => void;
}

const POSTURE_META: Record<
  PrincipalPosture,
  { label: string; chipClass: string; dotColor: string }
> = {
  critical_drift: {
    label: 'Critical Drift',
    chipClass: 'chip-silent',
    dotColor: 'var(--silent)',
  },
  excess_drift: {
    label: 'Excess Drift',
    chipClass: 'chip-warn',
    dotColor: 'var(--warn)',
  },
  hygiene_notice: {
    label: 'Hygiene Notice',
    chipClass: 'chip-guard',
    dotColor: 'var(--guard)',
  },
  aligned: {
    label: 'Aligned',
    chipClass: 'chip-monitored',
    dotColor: 'var(--accent)',
  },
};

const DECISIONS: Array<{ id: ReviewDecision; label: string }> = [
  { id: 'unreviewed', label: 'Unreviewed' },
  { id: 'approved', label: 'Approved' },
  { id: 'needs_trim', label: 'Needs Trim' },
  { id: 'revoke', label: 'Revoke' },
];

const SIM_PROBES: Array<{ label: string; action: string; resource: string }> = [
  { label: 's3:GetObject', action: 's3:GetObject', resource: 'arn:aws:s3:::acme-datalake/report.parquet' },
  { label: 's3:DeleteBucket', action: 's3:DeleteBucket', resource: 'arn:aws:s3:::acme-datalake' },
  { label: 'iam:CreateAccessKey', action: 'iam:CreateAccessKey', resource: '*' },
  { label: 'iam:AttachUserPolicy', action: 'iam:AttachUserPolicy', resource: '*' },
  { label: 'kms:Decrypt', action: 'kms:Decrypt', resource: '*' },
];

export function AccountReviewPage({
  reviewData,
  selectedPrincipalArn,
  onSelectPrincipal,
  onJumpToPath,
  onRefreshGlobal,
  onNotify,
}: AccountReviewPageProps) {
  const [query, setQuery] = useState('');
  const [filter, setFilter] = useState<'all' | 'unusual' | 'user' | 'role' | 'aligned'>('all');
  const [dossier, setDossier] = useState<PrincipalDossier | null>(null);
  const [noteDraft, setNoteDraft] = useState('');
  const [busy, setBusy] = useState(false);
  const [trimProof, setTrimProof] = useState<{
    before_excess: number;
    after_excess: number;
    paths_eliminated_count: number;
    rationale: string;
    applied: boolean;
  } | null>(null);
  const [simAction, setSimAction] = useState('s3:GetObject');
  const [simResource, setSimResource] = useState('*');
  const [simResult, setSimResult] = useState<SimulationResult | null>(null);

  const principals = reviewData?.principals ?? [];
  const archetypes = reviewData?.archetypes ?? [];
  const summary = reviewData?.summary;

  const filteredPrincipals = useMemo(() => {
    const q = query.trim().toLowerCase();
    return principals.filter((p) => {
      if (filter === 'unusual' && p.counts.unusual_flags === 0 && p.counts.excess === 0) {
        return false;
      }
      if (filter === 'user' && p.kind !== 'user') return false;
      if (filter === 'role' && p.kind !== 'role') return false;
      if (filter === 'aligned' && p.posture !== 'aligned') return false;
      if (!q) return true;
      const hay = [
        p.name,
        p.arn,
        p.archetype.label,
        ...p.affiliations.groups.map((g) => g.name),
        ...p.affiliations.policies.map((pol) => pol.name),
        ...p.unusual_flags.map((f) => `${f.code} ${f.title}`),
      ]
        .join(' ')
        .toLowerCase();
      return hay.includes(q);
    });
  }, [principals, filter, query]);

  const activeArn = useMemo(() => {
    if (selectedPrincipalArn && principals.some((p) => p.arn === selectedPrincipalArn)) {
      return selectedPrincipalArn;
    }
    return filteredPrincipals[0]?.arn ?? principals[0]?.arn ?? null;
  }, [selectedPrincipalArn, principals, filteredPrincipals]);

  const loadDossier = useCallback(async (arn: string) => {
    const detail = await api.getPrincipalDossier(arn);
    setDossier(detail);
    setNoteDraft(detail.review.notes || '');
    setTrimProof(null);
    setSimResult(null);
  }, []);

  useEffect(() => {
    if (!activeArn) {
      setDossier(null);
      return;
    }
    void loadDossier(activeArn);
  }, [activeArn, reviewData, loadDossier]);

  const handleDecisionChange = async (decision: ReviewDecision) => {
    if (!dossier) return;
    setBusy(true);
    try {
      const updated = await api.updatePrincipalReview({
        arn: dossier.arn,
        decision,
        notes: noteDraft,
      });
      setDossier(updated);
      onRefreshGlobal();
      onNotify(`Marked ${dossier.name} as ${decision.replace('_', ' ')}`);
    } finally {
      setBusy(false);
    }
  };

  const handleSaveNotes = async () => {
    if (!dossier) return;
    setBusy(true);
    try {
      const updated = await api.updatePrincipalReview({
        arn: dossier.arn,
        notes: noteDraft,
      });
      setDossier(updated);
      onRefreshGlobal();
      onNotify('Saved review note');
    } finally {
      setBusy(false);
    }
  };

  const handleArchetypeChange = async (nextArchetype: string | null) => {
    if (!dossier) return;
    setBusy(true);
    try {
      const updated = await api.updatePrincipalReview({
        arn: dossier.arn,
        archetype_override: nextArchetype,
      });
      setDossier(updated);
      setTrimProof(null);
      onRefreshGlobal();
      onNotify(
        nextArchetype
          ? `Re-graded ${dossier.name} against ${updated.archetype.label}`
          : `Restored inferred baseline (${updated.archetype.label})`,
      );
    } finally {
      setBusy(false);
    }
  };

  const handleTrim = async (apply: boolean) => {
    if (!dossier) return;
    setBusy(true);
    try {
      const res = await api.trimPrincipal(dossier.arn, apply);
      setTrimProof({
        before_excess: res.before_excess,
        after_excess: res.after_excess,
        paths_eliminated_count: res.paths_eliminated_count,
        rationale: res.rationale,
        applied: res.applied,
      });
      if (apply) {
        setDossier(res.dossier);
        onRefreshGlobal();
        onNotify(`Applied least-privilege trim to ${dossier.name}`);
      } else {
        onNotify(
          `Verified in memory: excess grants ${res.before_excess} → ${res.after_excess}`,
        );
      }
    } finally {
      setBusy(false);
    }
  };

  const selectByName = (name: string) => {
    const found = principals.find((p) => p.name === name);
    if (found) onSelectPrincipal(found.arn);
  };

  const runSimulation = async (overrideAct?: string, overrideRes?: string) => {
    if (!dossier) return;
    const act = (overrideAct ?? simAction).trim();
    const res = (overrideRes ?? simResource).trim() || '*';
    if (!act) return;
    if (overrideAct !== undefined) setSimAction(overrideAct);
    if (overrideRes !== undefined) setSimResource(overrideRes);
    setBusy(true);
    try {
      const out = await api.simulatePrincipal(dossier.arn, act, res);
      setSimResult(out);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="workbench">
      {/* Left Identity Directory & Search Rail */}
      <aside className="fracture-rail review-rail" aria-label="Account identity directory">
        <div className="rail-header">
          <div className="hud-strip">
            <div className="hud-metric">
              <div
                className="hud-metric-val tabular"
                style={{
                  color:
                    (summary?.critical_drift ?? 0) + (summary?.excess_drift ?? 0) > 0
                      ? 'var(--silent)'
                      : undefined,
                }}
              >
                {(summary?.critical_drift ?? 0) + (summary?.excess_drift ?? 0)}
              </div>
              <div className="hud-metric-lbl">Drifted</div>
            </div>
            <div className="hud-metric">
              <div
                className="hud-metric-val tabular"
                style={{ color: (summary?.total_unusual_flags ?? 0) > 0 ? 'var(--warn)' : undefined }}
              >
                {summary?.total_unusual_flags ?? 0}
              </div>
              <div className="hud-metric-lbl">Unusual Flags</div>
            </div>
            <div className="hud-metric">
              <div className="hud-metric-val tabular" style={{ color: 'var(--accent)' }}>
                {summary?.reviewed_count ?? 0}/{summary?.total_principals ?? 0}
              </div>
              <div className="hud-metric-lbl">Reviewed</div>
            </div>
          </div>

          <div style={{ position: 'relative', display: 'flex', alignItems: 'center' }}>
            <Search
              size={14}
              color="var(--ink-faint)"
              style={{ position: 'absolute', insetInlineStart: 10, pointerEvents: 'none' }}
            />
            <input
              type="search"
              className="input"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search user, role, group, policy, flag…"
              aria-label="Search accounts and principals"
              style={{ width: '100%', paddingInlineStart: 31, fontSize: '0.8rem' }}
            />
          </div>

          <div className="mode-tabs" style={{ width: '100%' }}>
            {(
              [
                ['all', 'All'],
                ['unusual', 'Flagged'],
                ['user', 'Users'],
                ['role', 'Roles'],
                ['aligned', 'Aligned'],
              ] as const
            ).map(([val, lbl]) => (
              <button
                key={val}
                type="button"
                className="mode-tab"
                style={{ flex: 1, justifyContent: 'center', padding: '4px 5px', fontSize: '0.72rem' }}
                aria-pressed={filter === val}
                onClick={() => setFilter(val)}
              >
                {lbl}
              </button>
            ))}
          </div>
        </div>

        <div className="rail-scroll">
          {filteredPrincipals.length === 0 ? (
            <div
              style={{
                padding: 22,
                fontSize: '0.82rem',
                color: 'var(--ink-muted)',
                textAlign: 'center',
              }}
            >
              No accounts match this filter.
            </div>
          ) : (
            filteredPrincipals.map((p) => {
              const meta = POSTURE_META[p.posture];
              return (
                <button
                  key={p.arn}
                  type="button"
                  className={`rail-item ${activeArn === p.arn ? 'active' : ''}`}
                  onClick={() => onSelectPrincipal(p.arn)}
                >
                  <div
                    style={{
                      display: 'flex',
                      justifyContent: 'space-between',
                      alignItems: 'center',
                      gap: 6,
                      marginBottom: 4,
                    }}
                  >
                    <span className={`chip ${meta.chipClass}`}>{meta.label}</span>
                    <span className="mono" style={{ fontSize: '0.69rem', color: 'var(--ink-faint)' }}>
                      {p.kind}
                      {p.review.decision !== 'unreviewed' ? ` · ${p.review.decision.replace('_', ' ')}` : ''}
                    </span>
                  </div>
                  <div style={{ fontWeight: 620, fontSize: '0.85rem', marginBottom: 2 }}>
                    {p.name}
                  </div>
                  <div
                    style={{
                      display: 'flex',
                      justifyContent: 'space-between',
                      alignItems: 'center',
                      fontSize: '0.74rem',
                      color: 'var(--ink-muted)',
                    }}
                  >
                    <span
                      style={{
                        minWidth: 0,
                        overflow: 'hidden',
                        textOverflow: 'ellipsis',
                        whiteSpace: 'nowrap',
                      }}
                    >
                      {p.archetype.label}
                    </span>
                    <span className="tabular mono" style={{ fontSize: '0.7rem', flexShrink: 0 }}>
                      {p.counts.excess > 0 ? `+${p.counts.excess} excess` : '0 excess'}
                    </span>
                  </div>
                </button>
              );
            })
          )}
        </div>
      </aside>

      {/* Right Principal Dossier & Entitlement Comparison Stage */}
      <section className="stage review-stage">
        {!dossier ? (
          <div style={{ padding: 40, color: 'var(--ink-muted)' }}>
            Select an IAM user or role to inspect affiliations, baseline expectations, and unusual grants.
          </div>
        ) : (
          <div className="review-container">
            {/* Dossier Header & Reviewer Verdict */}
            <div className="surface-box" style={{ padding: '18px 22px' }}>
              <div
                style={{
                  display: 'flex',
                  justifyContent: 'space-between',
                  alignItems: 'flex-start',
                  gap: 16,
                  flexWrap: 'wrap',
                }}
              >
                <div>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                    <h1 style={{ margin: 0, fontSize: '1.22rem', fontWeight: 680, letterSpacing: '-0.02em' }}>
                      {dossier.name}
                    </h1>
                    <span className={`chip ${POSTURE_META[dossier.posture].chipClass}`}>
                      {POSTURE_META[dossier.posture].label}
                    </span>
                    <span className="chip mono">{dossier.kind}</span>
                    {dossier.is_direct_admin && (
                      <span className="chip chip-silent">Direct Tier-0 Admin (*:*)</span>
                    )}
                    {dossier.affiliations.permissions_boundary && (
                      <span className="chip chip-guard">
                        Boundary: {dossier.affiliations.permissions_boundary.name}
                      </span>
                    )}
                  </div>
                  <div
                    className="mono"
                    style={{ fontSize: '0.75rem', color: 'var(--ink-muted)', marginTop: 5 }}
                  >
                    {dossier.arn}
                  </div>
                </div>

                {/* Reviewer Disposition Control */}
                <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'flex-end', gap: 6 }}>
                  <div style={{ fontSize: '0.72rem', fontWeight: 600, color: 'var(--ink-muted)' }}>
                    Access Review Verdict
                  </div>
                  <div className="mode-tabs" role="group" aria-label="Access review verdict">
                    {DECISIONS.map((d) => (
                      <button
                        key={d.id}
                        type="button"
                        className="mode-tab"
                        disabled={busy}
                        aria-pressed={dossier.review.decision === d.id}
                        onClick={() => void handleDecisionChange(d.id)}
                      >
                        {d.label}
                      </button>
                    ))}
                  </div>
                </div>
              </div>

              {/* Credential & Access Key Hygiene Bar */}
              <div
                style={{
                  marginTop: 12,
                  paddingTop: 12,
                  borderTop: '1px solid var(--line)',
                  display: 'flex',
                  alignItems: 'center',
                  gap: 8,
                  flexWrap: 'wrap',
                }}
              >
                <span
                  style={{
                    display: 'inline-flex',
                    alignItems: 'center',
                    gap: 5,
                    fontSize: '0.74rem',
                    fontWeight: 620,
                    color: 'var(--ink-muted)',
                  }}
                >
                  <KeyRound size={13} color="var(--accent)" /> Credential Hygiene:
                </span>

                {!dossier.credentials?.telemetry_present ? (
                  <span className="chip">
                    Telemetry Not in Snapshot (Static Plan — credential age &amp; MFA not assumed)
                  </span>
                ) : dossier.kind === 'role' ? (
                  <span
                    className={`chip tabular ${
                      (dossier.credentials.role_last_used_days_ago ?? 0) >= 90
                        ? 'chip-silent'
                        : 'chip-monitored'
                    }`}
                  >
                    RoleLastUsed:{' '}
                    {dossier.credentials.role_last_used_days_ago === null
                      ? 'Never assumed'
                      : `${dossier.credentials.role_last_used_days_ago}d ago`}
                  </span>
                ) : (
                  <>
                    <span
                      className={`chip ${
                        dossier.credentials.has_console_password
                          ? dossier.credentials.mfa_enabled
                            ? 'chip-monitored'
                            : 'chip-silent'
                          : ''
                      }`}
                    >
                      {dossier.credentials.has_console_password
                        ? dossier.credentials.mfa_enabled
                          ? `Console + MFA (used ${dossier.credentials.password_last_used_days_ago ?? 0}d ago)`
                          : 'Console Active · NO MFA'
                        : 'Console Sign-In Disabled'}
                    </span>

                    {dossier.credentials.access_keys.length === 0 ? (
                      <span className="chip chip-monitored">0 Active Access Keys</span>
                    ) : (
                      dossier.credentials.access_keys.map((ak) => {
                        const isDormant =
                          (ak.age_days ?? 0) >= 90 &&
                          (ak.last_used_days_ago === null || ak.last_used_days_ago >= 90);
                        const isOverdue = !isDormant && (ak.age_days ?? 0) >= 90;
                        return (
                          <span
                            key={ak.key_id}
                            className={`chip mono tabular ${
                              isDormant ? 'chip-silent' : isOverdue ? 'chip-warn' : 'chip-monitored'
                            }`}
                          >
                            {ak.key_id} · {ak.age_days ?? '?'}d old ·{' '}
                            {ak.last_used_days_ago === null
                              ? 'never used'
                              : `used ${ak.last_used_days_ago}d ago`}
                          </span>
                        );
                      })
                    )}
                  </>
                )}
              </div>

              {/* Reviewer Notes Inline Bar */}
              <div
                style={{
                  marginTop: 14,
                  paddingTop: 12,
                  borderTop: '1px solid var(--line)',
                  display: 'flex',
                  gap: 8,
                  alignItems: 'center',
                }}
              >
                <UserCheck size={15} color="var(--ink-faint)" style={{ flexShrink: 0 }} />
                <input
                  type="text"
                  className="input"
                  value={noteDraft}
                  onChange={(e) => setNoteDraft(e.target.value)}
                  placeholder="Add access review note (e.g., ticket ref, justification, or trim owner)…"
                  aria-label="Reviewer notes"
                  style={{ flex: 1, padding: '6px 10px', fontSize: '0.8rem' }}
                />
                <button
                  type="button"
                  className="btn"
                  disabled={busy || noteDraft === dossier.review.notes}
                  onClick={() => void handleSaveNotes()}
                >
                  Save Note
                </button>
              </div>
            </div>

            {/* Intended Role Contract ("What This Account Is Supposed to Have") */}
            <div className="surface-box" style={{ padding: '16px 22px' }}>
              <div
                style={{
                  display: 'flex',
                  justifyContent: 'space-between',
                  alignItems: 'center',
                  gap: 12,
                  flexWrap: 'wrap',
                  marginBottom: 10,
                }}
              >
                <div>
                  <div
                    style={{
                      fontSize: '0.72rem',
                      fontWeight: 650,
                      textTransform: 'uppercase',
                      letterSpacing: '0.05em',
                      color: 'var(--ink-faint)',
                    }}
                  >
                    Intended Role Contract · What {dossier.name} Is Supposed to Have
                  </div>
                  <div style={{ fontSize: '0.92rem', fontWeight: 630, marginTop: 2 }}>
                    {dossier.archetype.label}{' '}
                    <span style={{ fontWeight: 450, fontSize: '0.8rem', color: 'var(--ink-muted)' }}>
                      — {dossier.archetype.summary}
                    </span>
                  </div>
                  <div style={{ fontSize: '0.75rem', color: 'var(--ink-faint)', marginTop: 2 }}>
                    {dossier.archetype.is_overridden
                      ? `Manually pinned contract (inferred: ${dossier.archetype.inferred_id})`
                      : `Auto-inferred: ${dossier.archetype.inference_reason}`}
                  </div>
                </div>

                <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                  <label
                    htmlFor="archetype-select"
                    style={{ fontSize: '0.75rem', color: 'var(--ink-muted)', fontWeight: 500 }}
                  >
                    Baseline Contract:
                  </label>
                  <select
                    id="archetype-select"
                    className="input"
                    value={dossier.archetype.id}
                    disabled={busy}
                    onChange={(e) => void handleArchetypeChange(e.target.value)}
                    style={{ padding: '5px 10px', fontSize: '0.8rem' }}
                  >
                    {archetypes.map((a) => (
                      <option key={a.id} value={a.id}>
                        {a.label}
                      </option>
                    ))}
                  </select>
                  {dossier.archetype.is_overridden && (
                    <button
                      type="button"
                      className="btn"
                      disabled={busy}
                      onClick={() => void handleArchetypeChange(null)}
                      title="Restore auto-inferred contract"
                    >
                      <RotateCcw size={13} /> Reset
                    </button>
                  )}
                </div>
              </div>

              <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8 }}>
                {dossier.archetype.expected_summary.map((item) => (
                  <span
                    key={item}
                    className="chip"
                    style={{ padding: '4px 10px', fontSize: '0.76rem', whiteSpace: 'normal' }}
                  >
                    <CheckCircle2 size={12} color="var(--accent)" style={{ flexShrink: 0 }} /> {item}
                  </span>
                ))}
              </div>
            </div>

            {/* Section 1: Unusual Additions & Structural Anomaly Flags */}
            <div className="surface-box" style={{ padding: '18px 22px' }}>
              <div
                style={{
                  display: 'flex',
                  justifyContent: 'space-between',
                  alignItems: 'center',
                  marginBottom: 12,
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', gap: 8, fontWeight: 650, fontSize: '0.92rem' }}>
                  <ShieldAlert size={16} color={dossier.unusual_flags.length ? 'var(--silent)' : 'var(--accent)'} />
                  <span>Unusual Additions &amp; Structural Flags</span>
                  <span className="chip tabular">{dossier.unusual_flags.length}</span>
                </div>
                <span style={{ fontSize: '0.75rem', color: 'var(--ink-faint)' }}>
                  Deterministic peer, provenance, version, and trust checks
                </span>
              </div>

              {dossier.unusual_flags.length === 0 ? (
                <div className="assurance-banner">
                  <Sparkles size={15} color="var(--accent)" />
                  <span>
                    Zero unusual policy additions, peer outliers, or trust anomalies detected on{' '}
                    <strong>{dossier.name}</strong>.
                  </span>
                </div>
              ) : (
                <div style={{ display: 'grid', gap: 10 }}>
                  {dossier.unusual_flags.map((f, idx) => (
                    <div key={`${f.code}-${idx}`} className={`anomaly-card sev-${f.severity}`}>
                      <div
                        style={{
                          display: 'flex',
                          justifyContent: 'space-between',
                          alignItems: 'center',
                          gap: 8,
                          flexWrap: 'wrap',
                          marginBottom: 4,
                        }}
                      >
                        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                          <AlertTriangle
                            size={14}
                            color={
                              f.severity === 'critical'
                                ? 'var(--silent)'
                                : f.severity === 'high'
                                  ? 'var(--warn)'
                                  : 'var(--guard)'
                            }
                          />
                          <strong style={{ fontSize: '0.85rem' }}>{f.title}</strong>
                        </div>
                        <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                          <span className="chip mono" style={{ fontSize: '0.68rem' }}>
                            {f.code}
                          </span>
                          <span
                            className={`chip ${
                              f.severity === 'critical'
                                ? 'chip-silent'
                                : f.severity === 'high'
                                  ? 'chip-warn'
                                  : 'chip-guard'
                            }`}
                          >
                            {f.severity}
                          </span>
                        </div>
                      </div>
                      <div style={{ fontSize: '0.8rem', color: 'var(--ink-muted)', marginBottom: 6 }}>
                        {f.detail}
                      </div>
                      <div className="mono" style={{ fontSize: '0.73rem', color: 'var(--ink-faint)' }}>
                        Evidence: {f.evidence}
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>

            {/* Section 1.5: Recommended Actions for This Account */}
            <div className="surface-box" style={{ padding: '18px 22px' }}>
              <div
                style={{
                  display: 'flex',
                  justifyContent: 'space-between',
                  alignItems: 'center',
                  gap: 8,
                  flexWrap: 'wrap',
                  marginBottom: 12,
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', gap: 8, fontWeight: 650, fontSize: '0.92rem' }}>
                  <ClipboardList size={16} color="var(--accent)" />
                  <span>Recommended Actions</span>
                  <span className="chip tabular">{dossier.recommended_actions.length}</span>
                </div>
                <span style={{ fontSize: '0.75rem', color: 'var(--ink-faint)' }}>
                  Prioritized least-privilege &amp; detection playbook for {dossier.name}
                </span>
              </div>

              <div style={{ display: 'grid', gap: 10 }}>
                {dossier.recommended_actions.map((act, idx) => {
                  const pChip =
                    act.priority === 'p1_immediate'
                      ? 'chip-silent'
                      : act.priority === 'p2_short_term'
                        ? 'chip-warn'
                        : act.priority === 'aligned'
                          ? 'chip-monitored'
                          : 'chip-guard';
                  return (
                    <div key={`${act.title}-${idx}`} className="rec-action-card">
                      <div
                        style={{
                          display: 'flex',
                          justifyContent: 'space-between',
                          alignItems: 'flex-start',
                          gap: 10,
                          flexWrap: 'wrap',
                          marginBottom: 4,
                        }}
                      >
                        <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap', minWidth: 0 }}>
                          <span className={`chip ${pChip}`}>{act.priority_label}</span>
                          <strong style={{ fontSize: '0.85rem', minWidth: 0 }}>{act.title}</strong>
                        </div>

                        <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                          {act.can_auto_trim && (
                            <button
                              type="button"
                              className="btn"
                              style={{ padding: '4px 10px', fontSize: '0.74rem' }}
                              disabled={busy}
                              onClick={() => void handleTrim(false)}
                            >
                              <Scissors size={12} /> Verify Trim
                            </button>
                          )}
                          {act.jump_path_id && (
                            <button
                              type="button"
                              className="btn"
                              style={{ padding: '4px 10px', fontSize: '0.74rem' }}
                              onClick={() => onJumpToPath(act.jump_path_id!)}
                            >
                              Inspect Path <ArrowUpRight size={12} />
                            </button>
                          )}
                          {act.priority === 'aligned' && dossier.review.decision !== 'approved' && (
                            <button
                              type="button"
                              className="btn btn-accent"
                              style={{ padding: '4px 10px', fontSize: '0.74rem' }}
                              disabled={busy}
                              onClick={() => void handleDecisionChange('approved')}
                            >
                              <CheckCircle2 size={12} /> Approve Account
                            </button>
                          )}
                        </div>
                      </div>

                      <div style={{ fontSize: '0.8rem', color: 'var(--ink-muted)' }}>{act.rationale}</div>

                      {act.command && (
                        <div className="rec-cmd">
                          <code className="mono">{act.command}</code>
                          <button
                            type="button"
                            className="btn"
                            style={{ padding: '3px 9px', fontSize: '0.72rem', flexShrink: 0 }}
                            onClick={() => {
                              void navigator.clipboard.writeText(act.command!);
                              onNotify('Copied remediation CLI command');
                            }}
                          >
                            <Copy size={12} /> Copy
                          </button>
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            </div>

            {/* Section 2: Affiliations, Peer Cohort, Trust & Bound Workloads */}
            <div className="affiliation-grid">
              {/* Card A: Groups & Peer Cohort */}
              <div className="surface-box" style={{ padding: '16px 18px' }}>
                <div className="aff-card-title">
                  <Users size={14} color="var(--accent)" /> Groups &amp; Peer Cohort
                </div>
                {dossier.affiliations.groups.length === 0 ? (
                  <div className="aff-empty">
                    {dossier.kind === 'role'
                      ? 'IAM roles do not belong to IAM groups.'
                      : 'No IAM group memberships — permissions attached directly to user.'}
                  </div>
                ) : (
                  <div style={{ display: 'grid', gap: 8 }}>
                    {dossier.affiliations.groups.map((g) => (
                      <div key={g.arn} className="aff-row">
                        <div style={{ fontWeight: 600, fontSize: '0.82rem' }}>Group: {g.name}</div>
                        <div style={{ fontSize: '0.75rem', color: 'var(--ink-muted)' }}>
                          Inherited policies:{' '}
                          {g.attached_policies.length ? g.attached_policies.join(', ') : 'None'}
                        </div>
                        {g.peer_members.length > 0 && (
                          <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', marginTop: 5 }}>
                            <span style={{ fontSize: '0.73rem', color: 'var(--ink-faint)' }}>Peers:</span>
                            {g.peer_members.map((peer) => (
                              <button
                                key={peer}
                                type="button"
                                className="chip chip-link mono"
                                onClick={() => selectByName(peer)}
                              >
                                {peer} <ArrowUpRight size={11} />
                              </button>
                            ))}
                          </div>
                        )}
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {/* Card B: Role Assumptions & Inbound Trust */}
              <div className="surface-box" style={{ padding: '16px 18px' }}>
                <div className="aff-card-title">
                  <GitBranch size={14} color="var(--warn)" /> Assumable Roles &amp; Trust
                </div>
                <div style={{ display: 'grid', gap: 8 }}>
                  {dossier.affiliations.outbound_roles.length > 0 && (
                    <div>
                      <div style={{ fontSize: '0.73rem', color: 'var(--ink-faint)', marginBottom: 4 }}>
                        Can sts:AssumeRole into:
                      </div>
                      <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                        {dossier.affiliations.outbound_roles.map((r) => (
                          <button
                            key={r.role_arn}
                            type="button"
                            className={`chip chip-link mono ${r.is_admin ? 'chip-silent' : ''}`}
                            onClick={() => onSelectPrincipal(r.role_arn)}
                          >
                            {r.role_name}
                            {r.conditional ? ' (MFA/Cond)' : ''} <ArrowUpRight size={11} />
                          </button>
                        ))}
                      </div>
                    </div>
                  )}

                  {dossier.affiliations.inbound_trust.length > 0 && (
                    <div>
                      <div style={{ fontSize: '0.73rem', color: 'var(--ink-faint)', marginBottom: 4 }}>
                        Trusted callers (AssumeRolePolicy):
                      </div>
                      <div style={{ display: 'grid', gap: 5 }}>
                        {dossier.affiliations.inbound_trust.map((t, idx) => (
                          <div key={`${t.principal}-${idx}`} className="aff-row">
                            <div style={{ display: 'flex', justifyContent: 'space-between', gap: 6, flexWrap: 'wrap' }}>
                              <span className="mono" style={{ fontSize: '0.77rem', fontWeight: 600, minWidth: 0 }}>
                                {t.principal}
                              </span>
                              <span className="chip" style={{ fontSize: '0.68rem' }}>
                                {t.kind}
                              </span>
                            </div>
                            {Object.keys(t.conditions).length > 0 && (
                              <div className="mono" style={{ fontSize: '0.7rem', color: 'var(--accent)', marginTop: 2 }}>
                                Condition: {JSON.stringify(t.conditions, null, 1)}
                              </div>
                            )}
                          </div>
                        ))}
                      </div>
                    </div>
                  )}

                  {dossier.affiliations.outbound_roles.length === 0 &&
                    dossier.affiliations.inbound_trust.length === 0 && (
                      <div className="aff-empty">No inbound or outbound role assumption links.</div>
                    )}
                </div>
              </div>

              {/* Card C: Policy Provenance & Guardrails */}
              <div className="surface-box" style={{ padding: '16px 18px' }}>
                <div className="aff-card-title">
                  <FileCode2 size={14} color="var(--guard)" /> Policy Provenance
                </div>
                {dossier.affiliations.policies.length === 0 ? (
                  <div className="aff-empty">No identity policies attached.</div>
                ) : (
                  <div style={{ display: 'grid', gap: 6 }}>
                    {dossier.affiliations.policies.map((pol, idx) => (
                      <div key={`${pol.name}-${idx}`} className="aff-row">
                        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                          <span className="mono" style={{ fontSize: '0.78rem', fontWeight: 600, minWidth: 0 }}>
                            {pol.name}
                          </span>
                          <span
                            className={`chip ${pol.kind === 'inline' ? 'chip-warn' : ''}`}
                            style={{ fontSize: '0.68rem' }}
                          >
                            {pol.kind.replace('_', ' ')}
                            {pol.via_group ? ` (${pol.via_group})` : ''}
                          </span>
                        </div>
                        {pol.non_default_versions > 0 && (
                          <div style={{ fontSize: '0.72rem', color: 'var(--silent)', marginTop: 2 }}>
                            +{pol.non_default_versions} dormant non-default policy version(s) retained
                          </div>
                        )}
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {/* Card D: Bound Workloads & Escalation Fractures */}
              <div className="surface-box" style={{ padding: '16px 18px' }}>
                <div className="aff-card-title">
                  <Layers size={14} color="var(--silent)" /> Workloads &amp; Escalation Paths
                </div>
                <div style={{ display: 'grid', gap: 8 }}>
                  {dossier.affiliations.bound_functions.length > 0 && (
                    <div>
                      <div style={{ fontSize: '0.73rem', color: 'var(--ink-faint)', marginBottom: 4 }}>
                        Lambda functions executing as this role:
                      </div>
                      <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                        {dossier.affiliations.bound_functions.map((fn) => (
                          <span key={fn.arn} className="chip mono">
                            λ {fn.name}
                          </span>
                        ))}
                      </div>
                    </div>
                  )}

                  {dossier.affiliations.related_paths.length > 0 ? (
                    <div style={{ display: 'grid', gap: 5 }}>
                      {dossier.affiliations.related_paths.map((rp) => (
                        <button
                          key={rp.id}
                          type="button"
                          className="aff-row aff-path-btn"
                          onClick={() => onJumpToPath(rp.id)}
                        >
                          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                            <CoverageBadge state={rp.coverage_state} />
                            <span style={{ fontSize: '0.71rem', color: 'var(--accent)', fontWeight: 600 }}>
                              Open in Studio <ArrowUpRight size={11} />
                            </span>
                          </div>
                          <div style={{ fontSize: '0.78rem', fontWeight: 600, marginTop: 3 }}>
                            {rp.title}
                          </div>
                          <div style={{ fontSize: '0.72rem', color: 'var(--ink-muted)' }}>{rp.subtitle}</div>
                        </button>
                      ))}
                    </div>
                  ) : (
                    dossier.affiliations.bound_functions.length === 0 && (
                      <div className="aff-empty">No bound Lambda workloads or Admin escalation chains.</div>
                    )
                  )}
                </div>
              </div>
            </div>

            {/* Section 3: 3-Column Entitlement Ledger (Expected vs. Excess vs. Guardrail-Clipped) */}
            <div className="surface-box" style={{ padding: '18px 22px' }}>
              <div
                style={{
                  display: 'flex',
                  justifyContent: 'space-between',
                  alignItems: 'center',
                  marginBottom: 14,
                  flexWrap: 'wrap',
                  gap: 8,
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', gap: 8, fontWeight: 650, fontSize: '0.92rem' }}>
                  <Shield size={16} color="var(--accent)" />
                  <span>Expected vs. Current Effective Permissions</span>
                </div>
                <span style={{ fontSize: '0.75rem', color: 'var(--ink-muted)' }}>
                  Evaluated against <strong>{dossier.archetype.label}</strong> contract + IAM guardrails
                </span>
              </div>

              <div className="ledger-grid">
                {/* Col 1: Expected / In-Contract */}
                <div className="ledger-col">
                  <div className="ledger-col-head head-expected">
                    <span>In-Contract (Expected)</span>
                    <span className="chip chip-monitored tabular">{dossier.ledger.expected.length}</span>
                  </div>
                  <div className="ledger-col-body">
                    {dossier.ledger.expected.length === 0 ? (
                      <div className="aff-empty">No in-contract grants found.</div>
                    ) : (
                      dossier.ledger.expected.map((e, i) => (
                        <div key={`exp-${i}`} className="ledger-item">
                          <div className="mono" style={{ fontSize: '0.78rem', fontWeight: 600 }}>
                            {e.action}
                          </div>
                          <div className="mono ledger-res">{e.resource}</div>
                          <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', marginTop: 4 }}>
                            <span className="chip" style={{ fontSize: '0.68rem' }}>
                              {e.source}
                            </span>
                            {e.conditional && (
                              <span className="chip chip-guard" style={{ fontSize: '0.68rem' }}>
                                Conditional
                              </span>
                            )}
                          </div>
                        </div>
                      ))
                    )}
                  </div>
                </div>

                {/* Col 2: Excess / Unapproved Additions */}
                <div className="ledger-col">
                  <div className="ledger-col-head head-excess">
                    <span>Excess / Unapproved Additions</span>
                    <span className="chip chip-silent tabular">{dossier.ledger.excess.length}</span>
                  </div>
                  <div className="ledger-col-body">
                    {dossier.ledger.excess.length === 0 ? (
                      <div className="aff-empty">Zero permissions exceed intended role contract.</div>
                    ) : (
                      dossier.ledger.excess.map((e, i) => (
                        <div key={`exc-${i}`} className="ledger-item ledger-item-excess">
                          <div
                            className="mono"
                            style={{ fontSize: '0.78rem', fontWeight: 650, color: 'var(--silent)' }}
                          >
                            {e.action}
                          </div>
                          <div className="mono ledger-res">{e.resource}</div>
                          <div style={{ fontSize: '0.73rem', color: 'var(--ink-muted)', marginTop: 3 }}>
                            {e.reason}
                          </div>
                          <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', marginTop: 4 }}>
                            <span className="chip" style={{ fontSize: '0.68rem' }}>
                              {e.source}
                            </span>
                            {e.conditional && (
                              <span className="chip chip-guard" style={{ fontSize: '0.68rem' }}>
                                Conditional
                              </span>
                            )}
                          </div>
                        </div>
                      ))
                    )}
                  </div>
                </div>

                {/* Col 3: Neutralized by Guardrail */}
                <div className="ledger-col">
                  <div className="ledger-col-head head-clipped">
                    <span>Clipped by Guardrail</span>
                    <span className="chip chip-guard tabular">{dossier.ledger.clipped.length}</span>
                  </div>
                  <div className="ledger-col-body">
                    {dossier.ledger.clipped.length === 0 ? (
                      <div className="aff-empty">
                        No grants blocked by PermissionsBoundary or Explicit Deny.
                      </div>
                    ) : (
                      dossier.ledger.clipped.map((e, i) => (
                        <div key={`clip-${i}`} className="ledger-item">
                          <div
                            className="mono"
                            style={{
                              fontSize: '0.78rem',
                              fontWeight: 600,
                              textDecoration: 'line-through',
                              color: 'var(--ink-muted)',
                            }}
                          >
                            {e.action}
                          </div>
                          <div className="mono ledger-res">{e.resource}</div>
                          <div style={{ fontSize: '0.73rem', color: 'var(--guard)', marginTop: 3 }}>
                            {e.reason}
                          </div>
                          <div style={{ marginTop: 4 }}>
                            <span className="chip" style={{ fontSize: '0.68rem' }}>
                              {e.source}
                            </span>
                          </div>
                        </div>
                      ))
                    )}
                  </div>
                </div>
              </div>
            </div>

            {/* Section 3.5: Interactive "Can They Do X?" Policy Simulator */}
            <div className="surface-box" style={{ padding: '18px 22px' }}>
              <div
                style={{
                  display: 'flex',
                  justifyContent: 'space-between',
                  alignItems: 'center',
                  gap: 8,
                  flexWrap: 'wrap',
                  marginBottom: 10,
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', gap: 8, fontWeight: 650, fontSize: '0.92rem' }}>
                  <Terminal size={16} color="var(--accent)" />
                  <span>&ldquo;Can {dossier.name} Do X?&rdquo; — Live Policy Simulator</span>
                </div>
                <span style={{ fontSize: '0.75rem', color: 'var(--ink-faint)' }}>
                  Evaluates Allow, Explicit Deny, PermissionsBoundary &amp; {dossier.archetype.label} contract
                </span>
              </div>

              <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', marginBottom: 10 }}>
                <span style={{ fontSize: '0.74rem', color: 'var(--ink-muted)', alignSelf: 'center' }}>
                  Quick probes:
                </span>
                {SIM_PROBES.map((pr) => (
                  <button
                    key={pr.label}
                    type="button"
                    className="chip chip-link mono"
                    disabled={busy}
                    onClick={() => {
                      const targetRes =
                        pr.action === 'iam:AttachUserPolicy' ? dossier.arn : pr.resource;
                      void runSimulation(pr.action, targetRes);
                    }}
                  >
                    {pr.label}
                  </button>
                ))}
              </div>

              <form
                className="sim-form"
                onSubmit={(e) => {
                  e.preventDefault();
                  void runSimulation();
                }}
              >
                <input
                  type="text"
                  className="input mono"
                  value={simAction}
                  onChange={(e) => setSimAction(e.target.value)}
                  placeholder="IAM Action (e.g., s3:DeleteBucket)"
                  aria-label="Simulated IAM action"
                />
                <input
                  type="text"
                  className="input mono"
                  value={simResource}
                  onChange={(e) => setSimResource(e.target.value)}
                  placeholder="Resource ARN (default *)"
                  aria-label="Simulated resource ARN"
                />
                <button type="submit" className="btn btn-accent" disabled={busy}>
                  <Play size={13} /> Simulate
                </button>
              </form>

              {simResult && (
                <div className="sim-result-box">
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap', marginBottom: 6 }}>
                    <span
                      className={`chip ${
                        simResult.status === 'allowed'
                          ? simResult.in_contract
                            ? 'chip-monitored'
                            : 'chip-silent'
                          : simResult.status === 'implicit_deny'
                            ? ''
                            : 'chip-guard'
                      }`}
                    >
                      {simResult.status === 'allowed'
                        ? simResult.in_contract
                          ? 'ALLOWED (In-Contract)'
                          : 'ALLOWED (Out-of-Contract Drift)'
                        : simResult.status === 'boundary_block'
                          ? 'BLOCKED BY PERMISSIONS BOUNDARY'
                          : simResult.status === 'explicit_deny'
                            ? 'BLOCKED BY EXPLICIT DENY'
                            : 'IMPLICIT DENY'}
                    </span>
                    <span className="mono" style={{ fontSize: '0.78rem', fontWeight: 600 }}>
                      {simResult.action} → {simResult.resource}
                    </span>
                    {simResult.conditional && (
                      <span className="chip chip-guard">Conditional Context Required</span>
                    )}
                  </div>

                  <div style={{ fontSize: '0.8rem', color: 'var(--ink-muted)' }}>
                    <strong>Contract Check:</strong> {simResult.contract_reason}
                  </div>

                  {simResult.granting.length > 0 && (
                    <div style={{ fontSize: '0.76rem', color: 'var(--ink-muted)', marginTop: 4 }}>
                      <strong>Matched Allow:</strong>{' '}
                      {simResult.granting.map((g) => g.label).join(', ')}
                    </div>
                  )}

                  {simResult.blocking.length > 0 && (
                    <div style={{ fontSize: '0.76rem', color: 'var(--guard)', marginTop: 4 }}>
                      <strong>Guardrail Blocker:</strong>{' '}
                      {simResult.blocking
                        .map((b) => String(b.policy_name ?? b.source ?? 'Policy'))
                        .join(', ')}
                    </div>
                  )}
                </div>
              )}
            </div>

            {/* Section 4: Side-by-Side Least-Privilege Trim Preview & In-Memory Verifier */}
            {dossier.trim_preview && (
              <div className="surface-box" style={{ padding: '18px 22px' }}>
                <div
                  style={{
                    display: 'flex',
                    justifyContent: 'space-between',
                    alignItems: 'center',
                    gap: 12,
                    flexWrap: 'wrap',
                    marginBottom: 12,
                  }}
                >
                  <div>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 8, fontWeight: 650, fontSize: '0.92rem' }}>
                      <Scissors size={15} color="var(--accent)" />
                      <span>Least-Privilege Contract Trim · {dossier.trim_preview.policy_label}</span>
                    </div>
                    <div style={{ fontSize: '0.79rem', color: 'var(--ink-muted)', marginTop: 2 }}>
                      {dossier.trim_preview.rationale}
                    </div>
                  </div>

                  <div style={{ display: 'flex', gap: 8 }}>
                    <button
                      type="button"
                      className="btn"
                      disabled={busy}
                      onClick={() => void handleTrim(false)}
                    >
                      Verify Trim in Memory
                    </button>
                    <button
                      type="button"
                      className="btn btn-accent"
                      disabled={busy}
                      onClick={() => void handleTrim(true)}
                    >
                      Apply Trim to Lab
                    </button>
                  </div>
                </div>

                {trimProof && (
                  <div className="assurance-banner" style={{ marginBottom: 12 }}>
                    <CheckCircle2 size={15} color="var(--accent)" />
                    <span>
                      <strong>{trimProof.applied ? 'Trim Applied:' : 'In-Memory Solver Proof:'}</strong>{' '}
                      Excess grants dropped{' '}
                      <strong className="tabular">
                        {trimProof.before_excess} → {trimProof.after_excess}
                      </strong>
                      {trimProof.paths_eliminated_count > 0 && (
                        <>
                          {' '}
                          and eliminated{' '}
                          <strong className="tabular">{trimProof.paths_eliminated_count}</strong>{' '}
                          exploitable Admin escalation path(s).
                        </>
                      )}
                    </span>
                  </div>
                )}

                <div className="sbs-diff">
                  <div className="sbs-pane">
                    <div className="sbs-header">
                      <span>Current Policy (With Excess Additions)</span>
                      <span className="mono">BEFORE</span>
                    </div>
                    <pre className="sbs-code">{dossier.trim_preview.before_json}</pre>
                  </div>
                  <div className="sbs-pane">
                    <div className="sbs-header">
                      <span>Contract-Aligned Policy ({dossier.archetype.label})</span>
                      <span className="mono" style={{ color: 'var(--accent)' }}>
                        TRIMMED
                      </span>
                    </div>
                    <pre className="sbs-code">{dossier.trim_preview.after_json}</pre>
                  </div>
                </div>
              </div>
            )}
          </div>
        )}
      </section>
    </div>
  );
}
