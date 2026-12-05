import { useEffect, useState } from 'react';
import { CheckCircle2, Copy, Play, ShieldCheck } from 'lucide-react';
import { api } from '../api/client';
import type { AttackPath, OverviewPayload } from '../types/faultline';
import { CoverageBadge } from './CoverageBadge';

interface WorkbenchInspectorProps {
  selectedPathId: string | null;
  overview: OverviewPayload | null;
  onRefreshGlobal: () => void;
  onNotify: (msg: string) => void;
}

type InspectorTab = 'sbs' | 'terraform' | 'replay' | 'sigma';

function parseUnifiedToSideBySide(diffText: string): { before: string; after: string } {
  if (!diffText) return { before: '', after: '' };
  const beforeLines: string[] = [];
  const afterLines: string[] = [];
  for (const line of diffText.split('\n')) {
    if (line.startsWith('---') || line.startsWith('+++') || line.startsWith('@@')) continue;
    if (line.startsWith('-')) {
      beforeLines.push(line.slice(1));
    } else if (line.startsWith('+')) {
      afterLines.push(line.slice(1));
    } else {
      const clean = line.startsWith(' ') ? line.slice(1) : line;
      beforeLines.push(clean);
      afterLines.push(clean);
    }
  }
  return { before: beforeLines.join('\n'), after: afterLines.join('\n') };
}

export function WorkbenchInspector({
  selectedPathId,
  overview,
  onRefreshGlobal,
  onNotify,
}: WorkbenchInspectorProps) {
  const [detail, setDetail] = useState<AttackPath | null>(null);
  const [tab, setTab] = useState<InspectorTab>('sbs');
  const [proof, setProof] = useState<{
    eliminated: boolean;
    paths_eliminated_count: number;
    remaining_exploitable_paths: number;
  } | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    setProof(null);
    if (!selectedPathId) {
      setDetail(null);
      return;
    }
    api.getPathDetail(selectedPathId).then(setDetail).catch(() => setDetail(null));
  }, [selectedPathId]);

  if (!selectedPathId || !detail) {
    return (
      <div className="inspector-deck">
        <div className="inspector-bar">
          <strong style={{ fontSize: '0.86rem' }}>
            {overview && overview.kpis.exploitable_paths === 0
              ? 'Zero Escalation Fractures Found — Hardened Snapshot'
              : 'Select a fracture on the left rail or topology canvas'}
          </strong>
        </div>
        {overview && (
          <div className="inspector-body">
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(280px, 1fr))', gap: 16 }}>
              <div className="surface-box">
                <div style={{ fontWeight: 650, fontSize: '0.88rem', marginBottom: 10 }}>
                  System Invariants
                </div>
                {overview.invariants.map((inv, idx) => (
                  <div key={idx} style={{ marginBottom: 10, fontSize: '0.81rem' }}>
                    <div style={{ fontWeight: 600 }}>{inv.name}</div>
                    <div style={{ color: 'var(--ink-muted)' }}>{inv.detail}</div>
                  </div>
                ))}
              </div>

              <div className="surface-box">
                <div style={{ fontWeight: 650, fontSize: '0.88rem', marginBottom: 10 }}>
                  Unmodeled Boundaries
                </div>
                {overview.unmodeled_boundaries.map((b, idx) => (
                  <div key={idx} style={{ marginBottom: 10, fontSize: '0.81rem' }}>
                    <div style={{ fontWeight: 600 }}>{b.area}</div>
                    <div style={{ color: 'var(--ink-muted)' }}>{b.detail}</div>
                  </div>
                ))}
              </div>
            </div>
          </div>
        )}
      </div>
    );
  }

  const isBlocked = detail.coverage_state === 'blocked_by_guardrail';
  const rem = detail.remediation;
  const sbs = parseUnifiedToSideBySide(rem?.iam_json_diff ?? '');
  const replayJson = JSON.stringify(
    detail.hops.flatMap((h) => h.replay_events),
    null,
    2,
  );
  const sigmaText =
    rem?.recommended_rules.map((r) => r.sigma).join('\n---\n') ??
    '# No rule mapped to this primitive';

  const runVerify = async (apply: boolean) => {
    setBusy(true);
    try {
      const res = await api.verifyPatch(detail.id, apply);
      setProof(res);
      if (apply && res.eliminated) {
        onNotify(`Applied fix — severed ${res.paths_eliminated_count} escalation path(s)`);
        onRefreshGlobal();
      } else {
        onNotify(`Solver verified: eliminates ${res.paths_eliminated_count} path(s)`);
      }
    } finally {
      setBusy(false);
    }
  };

  const runReplay = async () => {
    setBusy(true);
    try {
      const res = await api.replayPath(detail.id);
      setDetail(res);
      setTab('replay');
      onNotify(`Stratus replay: ${res.detected_hops} detected, ${res.silent_hops} silent`);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="inspector-deck">
      <div className="inspector-bar">
        <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
          <CoverageBadge state={detail.coverage_state} />
          <strong style={{ fontSize: '0.9rem' }}>{detail.title}</strong>
          <span className="mono" style={{ fontSize: '0.76rem', color: 'var(--ink-muted)' }}>
            {detail.primitives.join(' → ')} · {detail.mitre_techniques.join(', ')}
          </span>
          {detail.confidence === 'conditional' && (
            <span className="chip">Conditional Statement</span>
          )}
        </div>

        {!isBlocked && (
          <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
            <button type="button" className="btn" disabled={busy} onClick={() => void runReplay()}>
              <Play size={13} /> Replay CloudTrail
            </button>
            <button
              type="button"
              className="btn"
              disabled={busy}
              onClick={() => void runVerify(false)}
            >
              <ShieldCheck size={14} /> Verify in Solver
            </button>
            <button
              type="button"
              className="btn btn-accent"
              disabled={busy}
              onClick={() => void runVerify(true)}
            >
              Apply Patch
            </button>
          </div>
        )}
      </div>

      <div className="inspector-body">
        {proof && (
          <div
            style={{
              marginBottom: 16,
              padding: '10px 14px',
              borderRadius: 10,
              background: 'color-mix(in srgb, var(--accent) 11%, transparent)',
              border: '1px solid color-mix(in srgb, var(--accent) 32%, transparent)',
              display: 'flex',
              alignItems: 'center',
              gap: 9,
              fontSize: '0.84rem',
            }}
          >
            <CheckCircle2 size={16} color="var(--accent)" />
            <span>
              <strong>Solver Verification Passed:</strong> Patching{' '}
              <code className="mono">{rem?.policy_label}</code> eliminates{' '}
              <strong>{proof.paths_eliminated_count}</strong> attack path(s) (
              {proof.remaining_exploitable_paths} remaining).
            </span>
          </div>
        )}

        {/* Hop Breakdown Strip */}
        <div
          style={{
            display: 'grid',
            gridTemplateColumns: 'repeat(auto-fit, minmax(260px, 1fr))',
            gap: 10,
            marginBottom: 18,
          }}
        >
          {detail.hops.map((h) => (
            <div
              key={h.hop_index}
              style={{
                padding: '11px 14px',
                borderRadius: 10,
                background: 'var(--pane-subtle)',
                border: '1px solid var(--line)',
                fontSize: '0.8rem',
              }}
            >
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 8, flexWrap: 'wrap', marginBottom: 4 }}>
                <strong style={{ minWidth: 0 }}>
                  Hop {h.hop_index + 1}: {h.primitive_name}
                </strong>
                <span
                  className="mono"
                  style={{
                    fontSize: '0.73rem',
                    color:
                      h.status === 'blocked_by_guardrail'
                        ? 'var(--guard)'
                        : h.detected
                          ? 'var(--accent)'
                          : 'var(--silent)',
                    fontWeight: 600,
                  }}
                >
                  {h.status === 'blocked_by_guardrail'
                    ? 'Guardrail Blocked'
                    : h.detected
                      ? h.matched_rules.map((r) => r.id).join(', ')
                      : '0 Detections'}
                </span>
              </div>
              <div style={{ color: 'var(--ink-muted)', marginBottom: 6 }}>
                {h.guardrail_reason ?? h.summary}
              </div>
              <div style={{ display: 'flex', gap: 5, flexWrap: 'wrap' }}>
                {h.required_permissions.map((perm, idx) => (
                  <span key={idx} className="chip mono">
                    {perm.action}
                  </span>
                ))}
              </div>
            </div>
          ))}
        </div>

        {!isBlocked && rem && (
          <>
            <div
              style={{
                display: 'flex',
                justifyContent: 'space-between',
                alignItems: 'center',
                gap: 10,
                marginBottom: 10,
                flexWrap: 'wrap',
              }}
            >
              <div className="mode-tabs" role="group" aria-label="Inspector code tabs">
                <button
                  type="button"
                  className="mode-tab"
                  aria-pressed={tab === 'sbs'}
                  onClick={() => setTab('sbs')}
                >
                  Side-by-Side IAM Diff
                </button>
                <button
                  type="button"
                  className="mode-tab"
                  aria-pressed={tab === 'terraform'}
                  onClick={() => setTab('terraform')}
                >
                  Terraform HCL
                </button>
                <button
                  type="button"
                  className="mode-tab"
                  aria-pressed={tab === 'replay'}
                  onClick={() => setTab('replay')}
                >
                  Stratus CloudTrail Replay
                </button>
                <button
                  type="button"
                  className="mode-tab"
                  aria-pressed={tab === 'sigma'}
                  onClick={() => setTab('sigma')}
                >
                  Sigma Detection
                </button>
              </div>

              <button
                type="button"
                className="btn"
                onClick={() => {
                  const text =
                    tab === 'sbs'
                      ? rem.patched_iam_json
                      : tab === 'terraform'
                        ? rem.terraform_hcl
                        : tab === 'replay'
                          ? replayJson
                          : sigmaText;
                  void navigator.clipboard.writeText(text);
                  onNotify('Copied to clipboard');
                }}
              >
                <Copy size={13} /> Copy
              </button>
            </div>

            {tab === 'sbs' && (
              <div className="sbs-diff">
                <div className="sbs-pane">
                  <div className="sbs-header">
                    <span>Current Policy ({rem.policy_label})</span>
                    <span style={{ color: 'var(--silent)' }}>Over-Privileged</span>
                  </div>
                  <pre className="sbs-code mono">{sbs.before}</pre>
                </div>
                <div className="sbs-pane">
                  <div className="sbs-header">
                    <span>Remediated Policy</span>
                    <span style={{ color: 'var(--accent)' }}>Least-Privilege</span>
                  </div>
                  <pre className="sbs-code mono">{sbs.after}</pre>
                </div>
              </div>
            )}

            {tab === 'terraform' && <pre className="sbs-code mono" style={{ border: '1px solid var(--line)', borderRadius: 12 }}>{rem.terraform_hcl}</pre>}
            {tab === 'replay' && <pre className="sbs-code mono" style={{ border: '1px solid var(--line)', borderRadius: 12 }}>{replayJson}</pre>}
            {tab === 'sigma' && <pre className="sbs-code mono" style={{ border: '1px solid var(--line)', borderRadius: 12 }}>{sigmaText}</pre>}
          </>
        )}
      </div>
    </div>
  );
}
