import type { CoverageState } from '../types/faultline';

export function CoverageBadge({ state }: { state: CoverageState | string }) {
  if (state === 'silent_blind_spot') {
    return <span className="chip chip-silent">Silent Blind Spot</span>;
  }
  if (state === 'monitored') {
    return <span className="chip chip-monitored">Monitored</span>;
  }
  if (state === 'blocked_by_guardrail') {
    return <span className="chip chip-guard">Guardrail Stopped</span>;
  }
  return <span className="chip">{state}</span>;
}
