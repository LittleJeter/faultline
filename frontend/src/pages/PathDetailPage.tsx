import { useEffect, useState } from 'react';
import { CheckCircle2, ChevronLeft, Copy, Play, ShieldCheck } from 'lucide-react';
import { api } from '../api/client';
import type { AttackPath } from '../types/faultline';
import { CoverageBadge } from '../components/CoverageBadge';
import { FractureGraph } from '../components/FractureGraph';

interface PathDetailPageProps {
  pathId: string;
  onBack: () => void;
  onRefreshGlobal: () => void;
  onNotify: (msg: string) => void;
}

type RemTab = 'diff' | 'terraform' | 'replay' | 'sigma';

export function PathDetailPage({
  pathId,
  onBack,
  onRefreshGlobal,
  onNotify,
}: PathDetailPageProps) {
  const [detail, setDetail] = useState<AttackPath | null>(null);
  const [remTab, setRemTab] = useState<RemTab>('diff');
  const [verifyState, setVerifyState] = useState<{
    eliminated: boolean;
    paths_eliminated_count: number;
    remaining_exploitable_paths: number;
    applied: boolean;
  } | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    setVerifyState(null);
    api.getPathDetail(pathId).then(setDetail).catch(() => setDetail(null));
  }, [pathId]);

  const handleReplay = async () => {
    setBusy(true);
    try {
      const res = await api.replayPath(pathId);
      setDetail(res);
      setRemTab('replay');
      onNotify(
        `Replayed ${res.hops.length} hop(s): ${res.detected_hops} detected, ${res.silent_hops} silent`,
      );
    } finally {
      setBusy(false);
    }
  };

  const handleVerifyPatch = async (apply: boolean) => {
    setBusy(true);
    try {
      const res = await api.verifyPatch(pathId, apply);
      setVerifyState(res);
      if (apply && res.eliminated) {
        onNotify(
          `Applied least-privilege patch — eliminated ${res.paths_eliminated_count} path(s)`,
        );
        onRefreshGlobal();
        onBack();
      } else {
        onNotify(
          res.eliminated
            ? `Verified in memory: patch eliminates ${res.paths_eliminated_count} path(s)`
            : 'Patch did not eliminate path',
        );
      }
    } finally {
      setBusy(false);
    }
  };

  const copyText = async (txt: string) => {
    await navigator.clipboard.writeText(txt);
    onNotify('Copied to clipboard');
  };

  if (!detail) {
    return (
      <div className="card" style={{ color: 'var(--text-secondary)' }}>
        Loading path analysis…
      </div>
    );
  }

  const isBlocked = detail.coverage_state === 'blocked_by_guardrail';
  const rem = detail.remediation;
  const replayJson = JSON.stringify(
    detail.hops.flatMap((h) => h.replay_events),
    null,
    2,
  );
  const sigmaText =
    rem?.recommended_rules.map((r) => r.sigma).join('\n---\n') ??
    '# No rule mapped to this primitive';

  return (
    <div>
      <button
        type="button"
        onClick={onBack}
        style={{
          display: 'inline-flex',
          alignItems: 'center',
          gap: 3,
          background: 'none',
          border: 'none',
          color: 'var(--accent)',
          fontSize: '0.88rem',
          fontWeight: 500,
          padding: 0,
          marginBottom: 14,
          cursor: 'pointer',
          fontFamily: 'inherit',
        }}
      >
        <ChevronLeft size={17} /> Attack Paths
      </button>

      <div className="page-header">
        <div>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 8 }}>
            <CoverageBadge state={detail.coverage_state} />
            {detail.confidence === 'conditional' && (
              <span className="tag-subtle">Conditional Statement</span>
            )}
            <span className="mono" style={{ fontSize: '0.78rem', color: 'var(--text-tertiary)' }}>
              {detail.id}
            </span>
          </div>
          <h1>{detail.title}</h1>
          <p className="page-subtitle">{detail.guardrail_reason ?? detail.subtitle}</p>
        </div>

        {!isBlocked && (
          <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
            <button
              type="button"
              className="btn"
              disabled={busy}
              onClick={() => void handleReplay()}
            >
              <Play size={14} /> Run Stratus Replay
            </button>
            <button
              type="button"
              className="btn"
              disabled={busy}
              onClick={() => void handleVerifyPatch(false)}
            >
              <ShieldCheck size={14} /> Verify Patch (Dry-Run)
            </button>
            <button
              type="button"
              className="btn btn-primary"
              disabled={busy}
              onClick={() => void handleVerifyPatch(true)}
            >
              Verify &amp; Apply Patch
            </button>
          </div>
        )}
      </div>

      {verifyState && (
        <div
          className="card"
          style={{
            marginBottom: 20,
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            gap: 12,
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
            <CheckCircle2 size={18} color="var(--ok)" />
            <div style={{ fontSize: '0.88rem' }}>
              <strong>In-Memory Solver Proof:</strong> Applying this least-privilege diff eliminates{' '}
              <strong>{verifyState.paths_eliminated_count}</strong> escalation path(s) (
              {verifyState.remaining_exploitable_paths} remaining in environment).
            </div>
          </div>
        </div>
      )}

      <div style={{ marginBottom: 22 }}>
        <h2 className="section-title">Fracture Graph</h2>
        <div className="card">
          <FractureGraph path={detail} />
        </div>
      </div>

      {!isBlocked && rem && (
        <div>
          <h2 className="section-title">
            <span>Closed-Loop Remediation ({rem.policy_label})</span>
          </h2>
          <div className="card">
            <p style={{ marginTop: 0, fontSize: '0.86rem', color: 'var(--text-secondary)' }}>
              {rem.rationale}
            </p>

            <div
              style={{
                display: 'flex',
                justifyContent: 'space-between',
                alignItems: 'center',
                gap: 10,
                marginBottom: 12,
                flexWrap: 'wrap',
              }}
            >
              <div className="segmented" role="group" aria-label="Remediation view">
                <button
                  type="button"
                  className="segment-btn"
                  aria-pressed={remTab === 'diff'}
                  onClick={() => setRemTab('diff')}
                >
                  IAM Policy Diff
                </button>
                <button
                  type="button"
                  className="segment-btn"
                  aria-pressed={remTab === 'terraform'}
                  onClick={() => setRemTab('terraform')}
                >
                  Terraform HCL
                </button>
                <button
                  type="button"
                  className="segment-btn"
                  aria-pressed={remTab === 'replay'}
                  onClick={() => setRemTab('replay')}
                >
                  CloudTrail Replay
                </button>
                <button
                  type="button"
                  className="segment-btn"
                  aria-pressed={remTab === 'sigma'}
                  onClick={() => setRemTab('sigma')}
                >
                  Sigma Detection
                </button>
              </div>

              <button
                type="button"
                className="btn btn-sm"
                onClick={() =>
                  void copyText(
                    remTab === 'diff'
                      ? rem.patched_iam_json
                      : remTab === 'terraform'
                        ? rem.terraform_hcl
                        : remTab === 'replay'
                          ? replayJson
                          : sigmaText,
                  )
                }
              >
                <Copy size={13} /> Copy
              </button>
            </div>

            {remTab === 'diff' && (
              <pre className="code-block">
                {rem.iam_json_diff.split('\n').map((line, i) => {
                  const cls =
                    line.startsWith('+') && !line.startsWith('+++')
                      ? 'diff-add'
                      : line.startsWith('-') && !line.startsWith('---')
                        ? 'diff-del'
                        : undefined;
                  return (
                    <span key={i} className={cls}>
                      {line}
                      {'\n'}
                    </span>
                  );
                })}
              </pre>
            )}

            {remTab === 'terraform' && <pre className="code-block">{rem.terraform_hcl}</pre>}
            {remTab === 'replay' && <pre className="code-block">{replayJson}</pre>}
            {remTab === 'sigma' && <pre className="code-block">{sigmaText}</pre>}
          </div>
        </div>
      )}
    </div>
  );
}
