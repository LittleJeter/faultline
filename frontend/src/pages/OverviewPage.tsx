import { CheckCircle2, ChevronRight, EyeOff, RotateCcw } from 'lucide-react';
import type { OverviewPayload } from '../types/faultline';
import { CoverageBadge } from '../components/CoverageBadge';

interface OverviewPageProps {
  overview: OverviewPayload | null;
  onSelectPath: (id: string) => void;
  onNavigate: (tab: string) => void;
  onResetEnv: () => void;
}

export function OverviewPage({
  overview,
  onSelectPath,
  onNavigate,
  onResetEnv,
}: OverviewPageProps) {
  if (!overview) {
    return (
      <div className="card" style={{ color: 'var(--text-secondary)' }}>
        Analyzing IAM snapshot…
      </div>
    );
  }

  const { environment, kpis, priority_paths, primitive_matrix } = overview;

  return (
    <div>
      <div className="page-header">
        <div>
          <h1>{environment.name}</h1>
          <p className="page-subtitle">{environment.description}</p>
        </div>
        <div style={{ display: 'flex', gap: 8 }}>
          {environment.patches_applied.length > 0 && (
            <button type="button" className="btn" onClick={onResetEnv}>
              <RotateCcw size={14} /> Reset Lab ({environment.patches_applied.length} patched)
            </button>
          )}
          <button type="button" className="btn btn-primary" onClick={() => onNavigate('paths')}>
            Inspect Attack Paths
          </button>
        </div>
      </div>

      <div className="kpi-grid">
        <div className="kpi-card">
          <div className="kpi-label">Silent Blind Spots</div>
          <div
            className="kpi-value tabular"
            style={{ color: kpis.silent_blind_spots > 0 ? 'var(--sev-critical)' : undefined }}
          >
            {kpis.silent_blind_spots}
          </div>
          <div className="kpi-meta">Exploitable in IAM · 0 detections fire</div>
        </div>

        <div className="kpi-card">
          <div className="kpi-label">Exploitable Paths</div>
          <div className="kpi-value tabular">{kpis.exploitable_paths}</div>
          <div className="kpi-meta">
            {kpis.conditional_paths > 0
              ? `${kpis.conditional_paths} gated by unverified Condition`
              : `${environment.principal_count} principals · ${environment.admin_count} admins`}
          </div>
        </div>

        <div className="kpi-card">
          <div className="kpi-label">Stopped by Guardrails</div>
          <div className="kpi-value tabular" style={{ color: 'var(--accent)' }}>
            {kpis.blocked_by_guardrail}
          </div>
          <div className="kpi-meta">Explicit Deny &amp; Permissions Boundaries</div>
        </div>

        <div className="kpi-card">
          <div className="kpi-label">Detection Coverage</div>
          <div className="kpi-value tabular">{kpis.coverage_percent}%</div>
          <div className="kpi-meta">
            {kpis.active_rules}/{kpis.total_rules} CloudTrail rules enabled
          </div>
        </div>
      </div>

      {/* Priority Escalation Fractures */}
      <div style={{ marginBottom: 26 }}>
        <h2 className="section-title">
          <span>Escalation Fractures &amp; Guardrail Proofs</span>
          <button type="button" className="btn btn-sm" onClick={() => onNavigate('paths')}>
            View All
          </button>
        </h2>
        <div className="card-flush">
          {priority_paths.length === 0 ? (
            <div style={{ padding: 28, color: 'var(--text-secondary)', fontSize: '0.9rem' }}>
              Zero privilege-escalation paths discovered in this snapshot.
            </div>
          ) : (
            <div className="inset-list">
              {priority_paths.map((p) => (
                <button
                  key={p.id}
                  type="button"
                  className="list-row interactive"
                  onClick={() => onSelectPath(p.id)}
                >
                  <div style={{ minWidth: 0 }}>
                    <div
                      style={{
                        display: 'flex',
                        alignItems: 'center',
                        gap: 8,
                        marginBottom: 4,
                        flexWrap: 'wrap',
                      }}
                    >
                      <CoverageBadge state={p.coverage_state} />
                      {p.confidence === 'conditional' && (
                        <span className="tag-subtle">Conditional</span>
                      )}
                      <span className="mono" style={{ fontSize: '0.75rem', color: 'var(--text-tertiary)' }}>
                        {p.hop_count} {p.hop_count === 1 ? 'hop' : 'hops'} · {p.primitives.join(' → ')}
                      </span>
                    </div>
                    <div style={{ fontWeight: 600, fontSize: '0.93rem' }}>{p.title}</div>
                    <div style={{ fontSize: '0.8rem', color: 'var(--text-secondary)' }}>
                      {p.guardrail_reason ?? p.subtitle}
                    </div>
                  </div>
                  <ChevronRight size={17} color="var(--text-tertiary)" style={{ flexShrink: 0 }} />
                </button>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* 12-Primitive Purple-Team Matrix */}
      <div style={{ marginBottom: 26 }}>
        <h2 className="section-title">
          <span>12-Primitive Purple-Team Coverage Matrix</span>
          <button type="button" className="btn btn-sm" onClick={() => onNavigate('rules')}>
            Configure Rules
          </button>
        </h2>
        <div className="card">
          <div className="mitre-grid">
            {primitive_matrix.map((col) => (
              <div key={col.tactic} className="mitre-col">
                <div className="mitre-col-header">{col.tactic}</div>
                {col.items.map((it) => {
                  const hasRule = it.active_rule_ids.length > 0;
                  return (
                    <div
                      key={it.primitive_id}
                      className={`mitre-cell ${it.silent_occurrences > 0 ? 'silent' : ''}`}
                    >
                      <div
                        style={{
                          display: 'flex',
                          justifyContent: 'space-between',
                          alignItems: 'center',
                          marginBottom: 3,
                        }}
                      >
                        <span
                          className="mono"
                          style={{ fontSize: '0.73rem', color: 'var(--text-secondary)' }}
                        >
                          {it.primitive_id} · {it.mitre_id}
                        </span>
                        {it.silent_occurrences > 0 ? (
                          <span className="status-pill">
                            <span className="status-dot dot-silent" />
                            {it.silent_occurrences} silent
                          </span>
                        ) : hasRule ? (
                          <CheckCircle2 size={14} color="var(--ok)" />
                        ) : (
                          <EyeOff size={14} color="var(--text-tertiary)" />
                        )}
                      </div>
                      <div style={{ fontWeight: 500, fontSize: '0.81rem' }}>{it.primitive_name}</div>
                    </div>
                  );
                })}
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Honest Boundaries & System Invariants */}
      <div className="grid-2">
        <div>
          <h2 className="section-title">
            <span>Unmodeled Boundaries</span>
            <span style={{ fontSize: '0.76rem', color: 'var(--text-tertiary)', fontWeight: 400 }}>
              What static analysis cannot claim
            </span>
          </h2>
          <div className="card-flush">
            <div className="inset-list">
              {overview.unmodeled_boundaries.map((b, i) => (
                <div key={i} className="list-row" style={{ alignItems: 'flex-start' }}>
                  <div>
                    <div style={{ fontWeight: 600, fontSize: '0.86rem', marginBottom: 2 }}>
                      {b.area}
                    </div>
                    <div style={{ fontSize: '0.8rem', color: 'var(--text-secondary)' }}>
                      {b.detail}
                    </div>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>

        <div>
          <h2 className="section-title">
            <span>System Invariants</span>
            <span style={{ fontSize: '0.76rem', color: 'var(--text-tertiary)', fontWeight: 400 }}>
              Enforced in tests
            </span>
          </h2>
          <div className="card-flush">
            <div className="inset-list">
              {overview.invariants.map((inv, i) => (
                <div key={i} className="list-row" style={{ alignItems: 'flex-start' }}>
                  <div>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 7, marginBottom: 2 }}>
                      <span className="status-dot dot-monitored" />
                      <strong style={{ fontSize: '0.86rem' }}>{inv.name}</strong>
                    </div>
                    <div style={{ fontSize: '0.8rem', color: 'var(--text-secondary)' }}>
                      {inv.detail}
                    </div>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
