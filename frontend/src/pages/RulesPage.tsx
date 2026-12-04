import { useEffect, useState } from 'react';
import { Copy } from 'lucide-react';
import { api } from '../api/client';
import type { RuleItem } from '../types/faultline';

interface RulesPageProps {
  rules: RuleItem[];
  onRefresh: () => void;
  onNotify: (msg: string) => void;
}

export function RulesPage({ rules, onRefresh, onNotify }: RulesPageProps) {
  const [selected, setSelected] = useState<RuleItem | null>(null);
  const [fmt, setFmt] = useState<'yaml' | 'sigma'>('yaml');

  useEffect(() => {
    if (!selected && rules.length > 0) {
      setSelected(rules[0]);
    } else if (selected) {
      const updated = rules.find((r) => r.id === selected.id);
      if (updated) setSelected(updated);
    }
  }, [rules, selected]);

  const handleToggle = async (rule: RuleItem) => {
    await api.toggleRule(rule.id, !rule.enabled);
    onNotify(`${rule.id} ${!rule.enabled ? 'enabled' : 'disabled'} — paths re-graded`);
    onRefresh();
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h1>Detection Coverage</h1>
          <p className="page-subtitle">
            Toggle CloudTrail rules to see which IAM attack paths shift between Silent and Monitored
          </p>
        </div>
      </div>

      <div className="grid-split">
        <div className="card-flush">
          <div className="inset-list">
            {rules.map((r) => {
              const isSelected = selected?.id === r.id;
              return (
                <div
                  key={r.id}
                  className={`list-row interactive ${isSelected ? 'selected' : ''}`}
                  onClick={() => setSelected(r)}
                >
                  <div style={{ minWidth: 0 }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 3 }}>
                      <span
                        className="mono"
                        style={{ fontSize: '0.76rem', color: 'var(--text-secondary)' }}
                      >
                        {r.id}
                      </span>
                      <span className="tag-subtle mono">{r.primitives.join(', ')}</span>
                      {!r.enabled && r.matching_path_ids.length > 0 && (
                        <span className="status-pill">
                          <span className="status-dot dot-silent" />
                          {r.matching_path_ids.length} silent path(s)
                        </span>
                      )}
                    </div>
                    <div style={{ fontWeight: 600, fontSize: '0.9rem' }}>{r.name}</div>
                  </div>

                  <div onClick={(e) => e.stopPropagation()}>
                    <input
                      type="checkbox"
                      role="switch"
                      className="apple-switch"
                      checked={r.enabled}
                      aria-label={`Enable ${r.name}`}
                      onChange={() => void handleToggle(r)}
                    />
                  </div>
                </div>
              );
            })}
          </div>
        </div>

        <div className="card" style={{ position: 'sticky', insetBlockStart: 24 }}>
          {selected ? (
            <div>
              <div className="mono" style={{ fontSize: '0.76rem', color: 'var(--text-tertiary)' }}>
                {selected.id} · {selected.mitre_attack.technique_id} ({selected.mitre_attack.tactic})
              </div>
              <h2 style={{ margin: '4px 0 8px', fontSize: '1.1rem', fontWeight: 600 }}>
                {selected.name}
              </h2>
              <p style={{ marginTop: 0, fontSize: '0.85rem', color: 'var(--text-secondary)' }}>
                {selected.description}
              </p>
              {selected.rationale && (
                <div
                  style={{
                    padding: '10px 12px',
                    borderRadius: 10,
                    background: 'var(--bg-window)',
                    border: '1px solid var(--border-hairline)',
                    fontSize: '0.8rem',
                    color: 'var(--text-secondary)',
                    marginBottom: 14,
                  }}
                >
                  <strong>Coverage Note:</strong> {selected.rationale}
                </div>
              )}

              <div
                style={{
                  display: 'flex',
                  justifyContent: 'space-between',
                  alignItems: 'center',
                  marginBottom: 8,
                }}
              >
                <div className="segmented" role="group" aria-label="Rule format">
                  <button
                    type="button"
                    className="segment-btn"
                    aria-pressed={fmt === 'yaml'}
                    onClick={() => setFmt('yaml')}
                  >
                    Faultline YAML
                  </button>
                  <button
                    type="button"
                    className="segment-btn"
                    aria-pressed={fmt === 'sigma'}
                    onClick={() => setFmt('sigma')}
                  >
                    Sigma
                  </button>
                </div>
                <button
                  type="button"
                  className="btn btn-sm"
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

              <pre className="code-block">
                {fmt === 'yaml' ? selected.raw_yaml : selected.sigma_yaml}
              </pre>
            </div>
          ) : (
            <div style={{ color: 'var(--text-secondary)' }}>Select a rule to inspect.</div>
          )}
        </div>
      </div>
    </div>
  );
}
