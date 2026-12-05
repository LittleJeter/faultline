import { useCallback, useEffect, useRef, useState } from 'react';
import {
  Compass,
  Copy,
  Download,
  FileText,
  Grid,
  Moon,
  RotateCcw,
  Search,
  Sun,
  UploadCloud,
  UserCheck,
  Waypoints,
  X,
} from 'lucide-react';
import { api } from './api/client';
import { CoverageBadge } from './components/CoverageBadge';
import { TopologyCanvas } from './components/TopologyCanvas';
import { WorkbenchInspector } from './components/WorkbenchInspector';
import { AccountReviewPage } from './pages/AccountReviewPage';
import { CoverageStudio } from './pages/CoverageStudio';
import { ImportPage } from './pages/ImportPage';
import type {
  AccountReviewPayload,
  AttackPath,
  AuditReportPayload,
  EnvironmentItem,
  OverviewPayload,
  RuleItem,
} from './types/faultline';

type Mode = 'studio' | 'review' | 'coverage' | 'import';
type Scheme = 'system' | 'light' | 'dark';

function readScheme(): Scheme {
  try {
    const v = localStorage.getItem('faultline-color-scheme');
    if (v === 'light' || v === 'dark') return v;
  } catch {}
  return 'system';
}

function writeScheme(choice: Scheme) {
  const meta = document.querySelector('meta[name="color-scheme"]');
  if (meta) meta.setAttribute('content', choice === 'system' ? 'light dark' : choice);
  try {
    if (choice === 'system') localStorage.removeItem('faultline-color-scheme');
    else localStorage.setItem('faultline-color-scheme', choice);
  } catch {}
}

export function App() {
  const [mode, setMode] = useState<Mode>('studio');
  const [railFilter, setRailFilter] = useState<string>('');
  const [selectedPathId, setSelectedPathId] = useState<string | null>(null);
  const [selectedPrincipalArn, setSelectedPrincipalArn] = useState<string | null>(null);

  const [overview, setOverview] = useState<OverviewPayload | null>(null);
  const [environments, setEnvironments] = useState<EnvironmentItem[]>([]);
  const [paths, setPaths] = useState<AttackPath[]>([]);
  const [rules, setRules] = useState<RuleItem[]>([]);
  const [accountReview, setAccountReview] = useState<AccountReviewPayload | null>(null);
  const [toast, setToast] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const [paletteOpen, setPaletteOpen] = useState(false);
  const [paletteQuery, setPaletteQuery] = useState('');
  const [scheme, setScheme] = useState<Scheme>(() => readScheme());
  const paletteRef = useRef<HTMLDialogElement>(null);

  const [reportOpen, setReportOpen] = useState(false);
  const [reportFmt, setReportFmt] = useState<'markdown' | 'json'>('markdown');
  const [reportData, setReportData] = useState<AuditReportPayload | null>(null);
  const reportRef = useRef<HTMLDialogElement>(null);

  const notify = useCallback((msg: string) => setToast(msg), []);

  useEffect(() => {
    if (!toast) return;
    const t = setTimeout(() => setToast(null), 3500);
    return () => clearTimeout(t);
  }, [toast]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setPaletteOpen((v) => !v);
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);

  useEffect(() => {
    const dlg = paletteRef.current;
    if (!dlg) return;
    if (paletteOpen && !dlg.open) {
      setPaletteQuery('');
      dlg.showModal();
    } else if (!paletteOpen && dlg.open) {
      dlg.close();
    }
  }, [paletteOpen]);

  useEffect(() => {
    const dlg = reportRef.current;
    if (!dlg) return;
    if (reportOpen && !dlg.open) {
      dlg.showModal();
    } else if (!reportOpen && dlg.open) {
      dlg.close();
    }
  }, [reportOpen]);

  const handleOpenReport = async () => {
    const rep = await api.getAuditReport();
    setReportData(rep);
    setReportOpen(true);
  };

  const handleDownloadReport = () => {
    if (!reportData) return;
    const isMd = reportFmt === 'markdown';
    const content = isMd
      ? reportData.markdown
      : JSON.stringify(reportData.json_report, null, 2);
    const blob = new Blob([content], {
      type: isMd ? 'text/markdown;charset=utf-8' : 'application/json;charset=utf-8',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${reportData.filename_base}.${isMd ? 'md' : 'json'}`;
    a.click();
    URL.revokeObjectURL(url);
    notify(`Downloaded ${a.download}`);
  };

  const refreshAll = useCallback(async () => {
    try {
      setError(null);
      const [ov, envs, ps, rs, rev] = await Promise.all([
        api.getOverview(),
        api.getEnvironments(),
        api.getPaths(),
        api.getRules(),
        api.getAccountReview(),
      ]);
      setOverview(ov);
      setEnvironments(envs);
      setPaths(ps);
      setRules(rs);
      setAccountReview(rev);
      setSelectedPathId((curr) => {
        if (curr && ps.some((x) => x.id === curr)) return curr;
        return ps[0]?.id ?? null;
      });
      setSelectedPrincipalArn((curr) => {
        if (curr && rev.principals.some((x) => x.arn === curr)) return curr;
        return rev.principals[0]?.arn ?? null;
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to reach Faultline API');
    }
  }, []);

  useEffect(() => {
    void refreshAll();
  }, [refreshAll]);

  const handleSwitchEnv = async (slug: string) => {
    await api.activateEnvironment(slug);
    setSelectedPathId(null);
    setSelectedPrincipalArn(null);
    await refreshAll();
  };

  const handleResetEnv = async () => {
    if (!overview) return;
    await api.resetEnvironment(overview.environment.slug);
    notify('Lab snapshot and rule defaults restored');
    await refreshAll();
  };

  const cycleScheme = () => {
    const order: Scheme[] = ['system', 'light', 'dark'];
    const next = order[(order.indexOf(scheme) + 1) % order.length];
    setScheme(next);
    writeScheme(next);
    notify(`Appearance: ${next}`);
  };

  const filteredPaths = paths.filter((p) => !railFilter || p.coverage_state === railFilter);
  const kpis = overview?.kpis;

  const paletteMatches = [
    {
      id: 'export-audit-report',
      group: 'Export',
      label: 'Export Access Review & Purple-Team Sign-Off Report (Markdown / JSON)',
      run: () => void handleOpenReport(),
    },
    ...environments.map((e) => ({
      id: `env-${e.slug}`,
      group: 'Snapshot',
      label: `Load ${e.name}`,
      run: () => {
        void handleSwitchEnv(e.slug);
        setMode('studio');
      },
    })),
    ...(accountReview?.principals ?? []).map((pr) => ({
      id: `acct-${pr.arn}`,
      group: 'Account',
      label: `${pr.name} (${pr.archetype.label}${pr.counts.unusual_flags ? ` · ${pr.counts.unusual_flags} unusual` : ''})`,
      run: () => {
        setSelectedPrincipalArn(pr.arn);
        setMode('review');
      },
    })),
    ...paths.map((p) => ({
      id: `path-${p.id}`,
      group: 'Fracture',
      label: `${p.title} (${p.primitives.join(' → ')})`,
      run: () => {
        setSelectedPathId(p.id);
        setMode('studio');
      },
    })),
    ...rules.map((r) => ({
      id: `rule-${r.id}`,
      group: 'Rule',
      label: `${r.id}: ${r.name}`,
      run: () => setMode('coverage'),
    })),
  ].filter((x) => !paletteQuery || x.label.toLowerCase().includes(paletteQuery.toLowerCase()));

  return (
    <div className="studio-root">
      {/* Unified macOS Top Frosted Toolbar (Zero Left Sidebar) */}
      <header className="unified-toolbar">
        <div className="toolbar-group">
          <div className="wordmark">
            <span className="wordmark-glyph">
              <Waypoints size={15} strokeWidth={2.2} />
            </span>
            <span>Faultline</span>
          </div>

          <div className="mode-tabs" role="group" aria-label="Environment snapshot">
            {environments.map((env) => (
              <button
                key={env.slug}
                type="button"
                className="mode-tab"
                aria-pressed={env.is_active}
                onClick={() => void handleSwitchEnv(env.slug)}
              >
                {env.name}
              </button>
            ))}
          </div>

          {overview && overview.environment.patches_applied.length > 0 && (
            <button
              type="button"
              className="btn"
              onClick={() => void handleResetEnv()}
              title="Restore unpatched snapshot"
            >
              <RotateCcw size={13} /> Reset ({overview.environment.patches_applied.length})
            </button>
          )}
        </div>

        <nav className="mode-tabs" aria-label="Workspace mode">
          <button
            type="button"
            className="mode-tab"
            aria-current={mode === 'studio' ? 'page' : undefined}
            onClick={() => setMode('studio')}
          >
            <Compass size={14} /> Topology Studio
            {(kpis?.silent_blind_spots ?? 0) > 0 && (
              <span className="tab-pip tabular">{kpis?.silent_blind_spots}</span>
            )}
          </button>
          <button
            type="button"
            className="mode-tab"
            aria-current={mode === 'review' ? 'page' : undefined}
            onClick={() => setMode('review')}
          >
            <UserCheck size={14} /> Account Review
            {(kpis?.flagged_principals ?? 0) > 0 && (
              <span className="tab-pip tab-pip-warn tabular">{kpis?.flagged_principals}</span>
            )}
          </button>
          <button
            type="button"
            className="mode-tab"
            aria-current={mode === 'coverage' ? 'page' : undefined}
            onClick={() => setMode('coverage')}
          >
            <Grid size={14} /> Matrix &amp; Rules
          </button>
          <button
            type="button"
            className="mode-tab"
            aria-current={mode === 'import' ? 'page' : undefined}
            onClick={() => setMode('import')}
          >
            <UploadCloud size={14} /> Import
          </button>
        </nav>

        <div className="toolbar-group">
          {overview && (
            <span className="chip mono">
              {overview.environment.account_id} ·{' '}
              {overview.environment.source_kind === 'terraform_plan' ? 'TF Plan' : 'AWS IAM'}
            </span>
          )}
          <button
            type="button"
            className="btn"
            onClick={() => void handleOpenReport()}
            title="Export Access Review & Posture Sign-Off Report"
          >
            <FileText size={13} /> Export
          </button>
          <button
            type="button"
            className="btn"
            onClick={() => setPaletteOpen(true)}
            aria-label="Open Spotlight search"
          >
            <Search size={13} /> <kbd style={{ fontSize: '0.7rem', opacity: 0.75 }}>⌘K</kbd>
          </button>
          <button
            type="button"
            className="btn"
            onClick={cycleScheme}
            aria-label={`Appearance: ${scheme}`}
            title={`Appearance: ${scheme} (click to cycle)`}
          >
            {scheme === 'dark' ? <Moon size={14} /> : <Sun size={14} />}
          </button>
        </div>
      </header>

      {error && (
        <div style={{ padding: '12px 24px', color: 'var(--silent)', borderBottom: '1px solid var(--line)' }}>
          <strong>API Error:</strong> {error}
        </div>
      )}

      {/* Mode 1: Interactive Topology Studio + Side-by-Side Diff Workbench */}
      {mode === 'studio' && (
        <div className="workbench">
          <aside className="fracture-rail" aria-label="Escalation fracture navigator">
            <div className="rail-header">
              <div className="hud-strip">
                <div className="hud-metric">
                  <div
                    className="hud-metric-val tabular"
                    style={{
                      color: (kpis?.silent_blind_spots ?? 0) > 0 ? 'var(--silent)' : undefined,
                    }}
                  >
                    {kpis?.silent_blind_spots ?? 0}
                  </div>
                  <div className="hud-metric-lbl">Silent</div>
                </div>
                <div className="hud-metric">
                  <div className="hud-metric-val tabular">{kpis?.exploitable_paths ?? 0}</div>
                  <div className="hud-metric-lbl">Exploitable</div>
                </div>
                <div className="hud-metric">
                  <div className="hud-metric-val tabular" style={{ color: 'var(--accent)' }}>
                    {kpis?.coverage_percent ?? 100}%
                  </div>
                  <div className="hud-metric-lbl">Covered</div>
                </div>
              </div>

              <div className="mode-tabs" style={{ width: '100%' }}>
                {(
                  [
                    ['', 'All'],
                    ['silent_blind_spot', 'Silent'],
                    ['monitored', 'Monitored'],
                    ['blocked_by_guardrail', 'Guardrail'],
                  ] as const
                ).map(([val, lbl]) => (
                  <button
                    key={val}
                    type="button"
                    className="mode-tab"
                    style={{ flex: 1, justifyContent: 'center', padding: '4px 6px', fontSize: '0.73rem' }}
                    aria-pressed={railFilter === val}
                    onClick={() => setRailFilter(val)}
                  >
                    {lbl}
                  </button>
                ))}
              </div>
            </div>

            <div className="rail-scroll">
              {filteredPaths.length === 0 ? (
                <div style={{ padding: 20, fontSize: '0.82rem', color: 'var(--ink-muted)', textAlign: 'center' }}>
                  No fractures in this filter.
                </div>
              ) : (
                filteredPaths.map((p) => (
                  <button
                    key={p.id}
                    type="button"
                    className={`rail-item ${selectedPathId === p.id ? 'active' : ''}`}
                    onClick={() => setSelectedPathId(p.id)}
                  >
                    <div
                      style={{
                        display: 'flex',
                        justifyContent: 'space-between',
                        alignItems: 'center',
                        marginBottom: 4,
                      }}
                    >
                      <CoverageBadge state={p.coverage_state} />
                      <span className="mono" style={{ fontSize: '0.7rem', color: 'var(--ink-faint)' }}>
                        {p.hop_count}h · {p.primitives.join('→')}
                      </span>
                    </div>
                    <div style={{ fontWeight: 600, fontSize: '0.84rem', marginBottom: 2 }}>
                      {p.title}
                    </div>
                    <div
                      style={{
                        fontSize: '0.75rem',
                        color: 'var(--ink-muted)',
                        overflow: 'hidden',
                        textOverflow: 'ellipsis',
                        whiteSpace: 'nowrap',
                      }}
                    >
                      {p.subtitle}
                    </div>
                  </button>
                ))
              )}
            </div>
          </aside>

          <section className="stage">
            <TopologyCanvas
              topologyNodes={overview?.topology_nodes ?? []}
              paths={paths}
              selectedPathId={selectedPathId}
              onSelectPath={setSelectedPathId}
              onInspectPrincipal={(arn) => {
                setSelectedPrincipalArn(arn);
                setMode('review');
              }}
            />
            <WorkbenchInspector
              selectedPathId={selectedPathId}
              overview={overview}
              onRefreshGlobal={() => void refreshAll()}
              onNotify={notify}
            />
          </section>
        </div>
      )}

      {/* Mode 1.5: Account & Principal Entitlement Review */}
      {mode === 'review' && (
        <AccountReviewPage
          reviewData={accountReview}
          selectedPrincipalArn={selectedPrincipalArn}
          onSelectPrincipal={setSelectedPrincipalArn}
          onJumpToPath={(pid) => {
            setSelectedPathId(pid);
            setMode('studio');
          }}
          onRefreshGlobal={() => void refreshAll()}
          onNotify={notify}
        />
      )}

      {/* Mode 2: Purple-Team Matrix & Detection-as-Code Rules */}
      {mode === 'coverage' && (
        <CoverageStudio
          overview={overview}
          rules={rules}
          onRefresh={() => void refreshAll()}
          onNotify={notify}
        />
      )}

      {/* Mode 3: Snapshot Import */}
      {mode === 'import' && (
        <ImportPage
          onImported={() => {
            void refreshAll();
            setMode('studio');
          }}
          onNotify={notify}
        />
      )}

      {/* Spotlight ⌘K Command Palette */}
      <dialog
        ref={paletteRef}
        className="fl-dialog"
        aria-label="Spotlight Command Palette"
        onClose={() => setPaletteOpen(false)}
        {...({ closedby: 'any' } as Record<string, string>)}
      >
        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            gap: 10,
            padding: '14px 18px',
            borderBottom: '1px solid var(--line)',
          }}
        >
          <Search size={16} color="var(--ink-faint)" />
          <input
            type="search"
            value={paletteQuery}
            onChange={(e) => setPaletteQuery(e.target.value)}
            placeholder="Jump to account, snapshot, escalation fracture, or rule…"
            aria-label="Command search"
            style={{
              flex: 1,
              background: 'transparent',
              border: 'none',
              outline: 'none',
              color: 'var(--ink)',
              fontSize: '0.92rem',
              fontFamily: 'inherit',
            }}
          />
        </div>
        <div style={{ maxHeight: 320, overflowY: 'auto', padding: 6 }}>
          {paletteMatches.slice(0, 14).map((m) => (
            <button
              key={m.id}
              type="button"
              className="rail-item"
              onClick={() => {
                m.run();
                setPaletteOpen(false);
              }}
            >
              <span style={{ fontSize: '0.72rem', color: 'var(--ink-faint)', marginInlineEnd: 8 }}>
                {m.group}
              </span>
              <span style={{ fontSize: '0.84rem', fontWeight: 500 }}>{m.label}</span>
            </button>
          ))}
        </div>
      </dialog>

      {/* Sign-Off Audit Report Export Modal */}
      <dialog
        ref={reportRef}
        className="fl-dialog fl-report-dialog"
        aria-label="Export Access Review & Posture Report"
        onClose={() => setReportOpen(false)}
        {...({ closedby: 'any' } as Record<string, string>)}
      >
        <div
          style={{
            padding: '14px 18px',
            borderBottom: '1px solid var(--line)',
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
            gap: 10,
            flexWrap: 'wrap',
          }}
        >
          <div>
            <strong style={{ fontSize: '0.94rem' }}>
              IAM Posture &amp; Access Review Sign-Off Report
            </strong>
            <div style={{ fontSize: '0.75rem', color: 'var(--ink-muted)' }}>
              Ready for PR comments, Jira change tickets, or quarterly compliance sign-off
            </div>
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
            <div className="mode-tabs" role="group" aria-label="Report format">
              <button
                type="button"
                className="mode-tab"
                aria-pressed={reportFmt === 'markdown'}
                onClick={() => setReportFmt('markdown')}
              >
                Markdown
              </button>
              <button
                type="button"
                className="mode-tab"
                aria-pressed={reportFmt === 'json'}
                onClick={() => setReportFmt('json')}
              >
                JSON
              </button>
            </div>
            <button
              type="button"
              className="btn"
              onClick={() => {
                if (!reportData) return;
                const txt =
                  reportFmt === 'markdown'
                    ? reportData.markdown
                    : JSON.stringify(reportData.json_report, null, 2);
                void navigator.clipboard.writeText(txt);
                notify('Copied audit report to clipboard');
              }}
            >
              <Copy size={13} /> Copy
            </button>
            <button type="button" className="btn btn-accent" onClick={handleDownloadReport}>
              <Download size={13} /> Download .{reportFmt === 'markdown' ? 'md' : 'json'}
            </button>
            <button
              type="button"
              className="btn"
              aria-label="Close export modal"
              onClick={() => setReportOpen(false)}
            >
              <X size={14} />
            </button>
          </div>
        </div>
        <div style={{ padding: 16 }}>
          <pre
            className="sbs-code mono"
            style={{
              maxHeight: '62dvh',
              border: '1px solid var(--line)',
              borderRadius: 10,
              whiteSpace: reportFmt === 'markdown' ? 'pre-wrap' : 'pre',
              overflowWrap: 'anywhere',
            }}
          >
            {reportData
              ? reportFmt === 'markdown'
                ? reportData.markdown
                : JSON.stringify(reportData.json_report, null, 2)
              : 'Generating report…'}
          </pre>
        </div>
      </dialog>

      {toast && (
        <div role="status" aria-live="polite" className="toast">
          {toast}
        </div>
      )}
    </div>
  );
}
export default App;
