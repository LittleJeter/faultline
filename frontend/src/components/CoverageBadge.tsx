import type { CoverageState } from '../types/faultline';

export function CoverageBadge({ state }: { state: CoverageState | string }) {
  const map: Record<string, { label: string; dot: string }> = {
    silent_blind_spot: { label: 'Silent Blind Spot', dot: 'dot-silent' },
    partial_coverage: { label: 'Partial Coverage', dot: 'dot-partial' },
    monitored: { label: 'Monitored', dot: 'dot-monitored' },
    blocked_by_guardrail: { label: 'Stopped by Guardrail', dot: 'dot-blocked' },
  };
  const item = map[state] ?? { label: state, dot: 'dot-neutral' };
  return (
    <span className="status-pill">
      <span className={`status-dot ${item.dot}`} />
      {item.label}
    </span>
  );
}
