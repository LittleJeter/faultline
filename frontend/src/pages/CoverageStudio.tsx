import { useEffect, useState } from 'react';
import { CheckCircle2, Copy, EyeOff } from 'lucide-react';
import { api } from '../api/client';
import type { OverviewPayload, RuleItem } from '../types/faultline';

interface CoverageStudioProps {
  overview: OverviewPayload | null;
  rules: RuleItem[];
  onRefresh: () => void;
  onNotify: (msg: string) => void;
}

export function CoverageStudio({
  overview,
  rules,
  onRefresh,
  onNotify,
}: CoverageStudioProps) {
  const [selected, setSelected] = useState<RuleItem | null>(null);
  const [fmt, setFmt] = useState<'yaml' | 'sigma'>('yaml');

  useEffect(() => {
    if (!selected && rules.length > 0) setSelected(rules[0]);
    else if (selected) {
      const u = rules.find((r) => r.id === selected.id);
      if (u) setSelected(u);
    }
  }, [rules, selected]);

  const toggle = async (r: RuleItem) => {
    await api.toggleRule(r.id, !r.enabled);
    onNotify(`${r.id} ${!r.enabled ? 'enabled' : 'disabled'} — paths re-graded`);
    onRefresh();
  };

  return (
    <div className="studio-page">
      {/* 12-Primitive Purple-Team Matrix */}
      {overview && (
        <div style={{ marginBottom: 28 }}>
          <div
            style={{
              display: 'flex',
              justifyContent: 'space-between',
              alignItems: 'baseline',
              marginBottom: 12,
            }}
          >
            <h2 style={{ margin: 0, fontSize: '1.1rem', fontWeight: 650 }}>
              12-Primitive MITRE ATT&amp;CK Cloud Matrix
            </h2>
            <span style={{ fontSize: '0.8rem', color: 'var(--ink-muted)' }}>
              {overview.kpis.active_rules}/{overview.kpis.total_rules} CloudTrail rules enabled ·{' '}
              {overview.kpis.coverage_percent}% exploitable-path coverage
            </span>
          </div>

          <div
            style={{
              display: 'grid',
              gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))',
              gap: 12,
            }}
          >
            {overview.primitive_matrix.map((col) => (
              <div
                key={col.tactic}
                style={{
                  background: 'var(--pane)',
                  border: '1px solid var(--line)',
                  borderRadius: 12,
                  padding: 13,
                }}
              >
                <div
                  style={{
                    fontSize: '0.73rem',
                    fontWeight: 650,
                    color: 'var(--ink-faint)',
                    textTransform: 'uppercase',
                    letterSpacing: '0.05em',
                    marginBottom: 9,
                  }}
                >
                  {col.tactic}
                </div>
                <div style={{ display: 'flex', flexDirection: 'column', gap: 7 }}>
                  {col.items.map((it) => (
                    <div
                      key={it.primitive_id}
                      style={{
                        padding: '8px 10px',
                        borderRadius: 9,
                        background: 'var(--pane-subtle)',
                        border: `1px solid ${
                          it.silent_occurrences > 0 ? 'var(--silent)' : 'var(--line)'
                        }`,
                        fontSize: '0.79rem',
                      }}
                    >
                      <div
                        style={{
                          display: 'flex',
                          justifyContent: 'space-between',
                          alignItems: 'center',
                          marginBottom: 2,
                        }}
                      >
                        <span className="mono" style={{ fontSize: '0.72rem', color: 'var(--ink-muted)' }}>
                          {it.primitive_id} · {it.mitre_id}
                        </span>
                        {it.silent_occurrences > 0 ? (
                          <span className="chip chip-silent">{it.silent_occurrences} silent</span>
                        ) : it.active_rule_ids.length > 0 ? (
                          <CheckCircle2 size={13} color="var(--accent)" />
                        ) : (
                          <EyeOff size={13} color="var(--ink-faint)" />
                        )}
                      </div>
                      <div style={{ fontWeight: 550 }}>{it.primitive_name}</div>
                    </div>
                  ))}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Detection-as-Code Rule Studio */}
      <h2 style={{ margin: '0 0 12px', fontSize: '1.1rem', fontWeight: 650 }}>
        CloudTrail Detection-as-Code Pack
      </h2>
      <div
        style={{
          display: 'grid',
          gridTemplateColumns: 'minmax(0, 1.1fr) minmax(340px, 1fr)',
          gap: 18,
          alignItems: 'start',
        }}
      >
        <div
          style={{
            background: 'var(--pane)',
            border: '1px solid var(--line)',
            borderRadius: 14,
            overflow: 'hidden',
          }}
        >
          {rules.map((r, i) => (
            <div
              key={r.id}
              onClick={() => setSelected(r)}
              style={{
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                gap: 14,
                padding: '12px 16px',
                cursor: 'pointer',
                borderBottom: i + 1 < rules.length ? '1px solid var(--line)' : undefined,
                background:
                  selected?.id === r.id
                    ? 'color-mix(in srgb, var(--accent) 10%, transparent)'
                    : 'transparent',
              }}
            >
              <div style={{ minWidth: 0 }}>
                <div style={{ display: 'flex', gap: 7, alignItems: 'center', marginBottom: 2 }}>
                  <span className="mono" style={{ fontSize: '0.74rem', color: 'var(--ink-muted)' }}>
                    {r.id}
                  </span>
                  <span className="chip mono">{r.primitives.join(', ')}</span>
                  {!r.enabled && r.matching_path_ids.length > 0 && (
                    <span className="chip chip-silent">
                      {r.matching_path_ids.length} blind spot(s)
                    </span>
                  )}
                </div>
                <div style={{ fontWeight: 600, fontSize: '0.87rem' }}>{r.name}</div>
              </div>
              <div onClick={(e) => e.stopPropagation()}>
                <input
                  type="checkbox"
                  role="switch"
                  className="apple-switch"
                  checked={r.enabled}
                  aria-label={`Enable ${r.name}`}
                  onChange={() => void toggle(r)}
                />
              </div>
            </div>
          ))}
        </div>

        <div className="surface-box" style={{ position: 'sticky', insetBlockStart: 74 }}>
          {selected && (
            <>
              <div className="mono" style={{ fontSize: '0.74rem', color: 'var(--ink-faint)' }}>
                {selected.id} · {selected.mitre_attack.technique_id}
              </div>
              <h3 style={{ margin: '4px 0 8px', fontSize: '1rem' }}>{selected.name}</h3>
              <p style={{ marginTop: 0, fontSize: '0.83rem', color: 'var(--ink-muted)' }}>
                {selected.description}
              </p>
              <div
                style={{
                  display: 'flex',
                  justifyContent: 'space-between',
                  alignItems: 'center',
                  marginBottom: 10,
                }}
              >
                <div className="mode-tabs">
                  <button
                    type="button"
                    className="mode-tab"
                    aria-pressed={fmt === 'yaml'}
                    onClick={() => setFmt('yaml')}
                  >
                    Faultline YAML
                  </button>
                  <button
                    type="button"
                    className="mode-tab"
                    aria-pressed={fmt === 'sigma'}
                    onClick={() => setFmt('sigma')}
                  >
                    Sigma
                  </button>
                </div>
                <button
                  type="button"
                  className="btn"
                  onClick={() => {
                    void navigator.clipboard.writeText(
                      fmt === 'yaml' ? selected.raw_yaml : selected.sigma_yaml,
                    );
                    onNotify('Copied rule');
                  }}
                >
                  <Copy size={13} /> Copy
                </button>
              </div>
              <pre
                className="sbs-code mono"
                style={{ border: '1px solid var(--line)', borderRadius: 10 }}
              >
                {fmt === 'yaml' ? selected.raw_yaml : selected.sigma_yaml}
              </pre>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
