import { useState } from 'react';
import { ChevronRight } from 'lucide-react';
import type { AttackPath } from '../types/faultline';
import { CoverageBadge } from '../components/CoverageBadge';

interface PathsPageProps {
  paths: AttackPath[];
  onSelectPath: (id: string) => void;
}

const SEGMENTS = [
  { value: '', label: 'All' },
  { value: 'silent_blind_spot', label: 'Silent Blind Spots' },
  { value: 'partial_coverage', label: 'Partial' },
  { value: 'monitored', label: 'Monitored' },
  { value: 'blocked_by_guardrail', label: 'Stopped by Guardrail' },
];

export function PathsPage({ paths, onSelectPath }: PathsPageProps) {
  const [filter, setFilter] = useState('');

  const filtered = paths.filter((p) => !filter || p.coverage_state === filter);

  return (
    <div>
      <div className="page-header">
        <div>
          <h1>Attack Paths</h1>
          <p className="page-subtitle">
            Multi-hop IAM privilege-escalation paths graded against CloudTrail detections
          </p>
        </div>
      </div>

      <div style={{ marginBottom: 16 }}>
        <div className="segmented" role="group" aria-label="Filter paths by coverage">
          {SEGMENTS.map((s) => (
            <button
              key={s.value}
              type="button"
              className="segment-btn"
              aria-pressed={filter === s.value}
              onClick={() => setFilter(s.value)}
            >
              {s.label}
            </button>
          ))}
        </div>
      </div>

      <div className="card-flush">
        {filtered.length === 0 ? (
          <div style={{ padding: 40, textAlign: 'center', color: 'var(--text-secondary)' }}>
            No paths match the selected filter.
          </div>
        ) : (
          <div className="inset-list">
            {filtered.map((p) => (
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
                    <span className="tag-subtle mono">{p.id}</span>
                  </div>
                  <div style={{ fontWeight: 600, fontSize: '0.95rem', marginBottom: 3 }}>
                    {p.title}
                  </div>
                  <div style={{ fontSize: '0.82rem', color: 'var(--text-secondary)' }}>
                    {p.guardrail_reason ?? p.subtitle}
                  </div>
                </div>
                <div style={{ display: 'flex', alignItems: 'center', gap: 14, flexShrink: 0 }}>
                  <span className="mono tabular" style={{ fontSize: '0.78rem', color: 'var(--text-secondary)' }}>
                    {p.hop_count} {p.hop_count === 1 ? 'hop' : 'hops'}
                  </span>
                  <ChevronRight size={17} color="var(--text-tertiary)" />
                </div>
              </button>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
