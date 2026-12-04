import { useCallback, useEffect, useRef, useState } from 'react';
import {
  Code2,
  GitBranch,
  LayoutGrid,
  Route,
  Search,
  SlidersHorizontal,
  UploadCloud,
  X,
} from 'lucide-react';
import { api } from './api/client';
import type {
  AttackPath,
  EnvironmentItem,
  OverviewPayload,
  RuleItem,
} from './types/faultline';
import { OverviewPage } from './pages/OverviewPage';
import { PathsPage } from './pages/PathsPage';
import { PathDetailPage } from './pages/PathDetailPage';
import { RulesPage } from './pages/RulesPage';
import { ImportPage } from './pages/ImportPage';

type Tab = 'overview' | 'paths' | 'rules' | 'import';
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
  const [tab, setTab] = useState<Tab>('overview');
  const [selectedPathId, setSelectedPathId] = useState<string | null>(null);
  const [overview, setOverview] = useState<OverviewPayload | null>(null);
  const [environments, setEnvironments] = useState<EnvironmentItem[]>([]);
  const [paths, setPaths] = useState<AttackPath[]>([]);
  const [rules, setRules] = useState<RuleItem[]>([]);
  const [toast, setToast] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const [paletteOpen, setPaletteOpen] = useState(false);
  const [paletteQuery, setPaletteQuery] = useState('');
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [scheme, setScheme] = useState<Scheme>(() => readScheme());

  const paletteRef = useRef<HTMLDialogElement>(null);
  const settingsRef = useRef<HTMLDialogElement>(null);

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
    const dlg = settingsRef.current;
    if (!dlg) return;
    if (settingsOpen && !dlg.open) dlg.showModal();
    else if (!settingsOpen && dlg.open) dlg.close();
  }, [settingsOpen]);

  const refreshAll = useCallback(async () => {
    try {
      setError(null);
      const [ov, envs, ps, rs] = await Promise.all([
        api.getOverview(),
        api.getEnvironments(),
        api.getPaths(),
        api.getRules(),
      ]);
      setOverview(ov);
      setEnvironments(envs);
      setPaths(ps);
      setRules(rs);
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
    await refreshAll();
  };

  const handleResetEnv = async () => {
    if (!overview) return;
    await api.resetEnvironment(overview.environment.slug);
    notify('Lab snapshot and rule defaults restored');
    await refreshAll();
  };

  const openPath = (id: string) => {
    setSelectedPathId(id);
    setTab('paths');
  };

  const handleNav = (next: string) => {
    setSelectedPathId(null);
    setTab(next as Tab);
  };

  const silentCount = overview?.kpis.silent_blind_spots ?? 0;

  const paletteMatches = [
    ...environments.map((e) => ({
      id: `env-${e.slug}`,
      group: 'Environment',
      label: `Switch to ${e.name}`,
      run: () => void handleSwitchEnv(e.slug),
    })),
    ...paths.map((p) => ({
      id: `path-${p.id}`,
      group: 'Path',
      label: `${p.title} (${p.primitives.join(' → ')})`,
      run: () => openPath(p.id),
    })),
    ...rules.map((r) => ({
      id: `rule-${r.id}`,
      group: 'Rule',
      label: `${r.id}: ${r.name}`,
      run: () => handleNav('rules'),
    })),
  ].filter((x) => !paletteQuery || x.label.toLowerCase().includes(paletteQuery.toLowerCase()));

  return (
    <div className="app-shell">
      <aside className="sidebar" aria-label="Sidebar">
        <div className="brand">
          <div className="brand-icon">
            <GitBranch size={17} strokeWidth={2.1} />
          </div>
          <div>
            <div className="brand-title">Faultline</div>
            <div className="brand-sub">IAM &amp; Purple Team</div>
          </div>
        </div>

        <button
          type="button"
          onClick={() => setPaletteOpen(true)}
          style={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            padding: '7px 11px',
            borderRadius: 9,
            border: '1px solid var(--border-hairline)',
            background: 'var(--fill-subtle)',
            color: 'var(--text-secondary)',
            fontSize: '0.81rem',
            fontFamily: 'inherit',
            cursor: 'pointer',
          }}
        >
          <span style={{ display: 'flex', alignItems: 'center', gap: 7 }}>
            <Search size={14} /> Search
          </span>
          <kbd style={{ fontSize: '0.72rem', opacity: 0.8 }}>⌘K</kbd>
        </button>

        <div>
          <div className="sidebar-section-label">Analyze</div>
          <nav className="nav-list">
            <button
              type="button"
              className="nav-btn"
              aria-current={tab === 'overview' ? 'page' : undefined}
              onClick={() => handleNav('overview')}
            >
              <span className="nav-btn-left">
                <LayoutGrid size={16} strokeWidth={1.8} /> Overview
              </span>
            </button>

            <button
              type="button"
              className="nav-btn"
              aria-current={tab === 'paths' ? 'page' : undefined}
              onClick={() => handleNav('paths')}
            >
              <span className="nav-btn-left">
                <Route size={16} strokeWidth={1.8} /> Attack Paths
              </span>
              {silentCount > 0 ? (
                <span className="nav-badge tabular">{silentCount}</span>
              ) : (
                <span className="nav-count tabular">{paths.length}</span>
              )}
            </button>

            <button
              type="button"
              className="nav-btn"
              aria-current={tab === 'rules' ? 'page' : undefined}
              onClick={() => handleNav('rules')}
            >
              <span className="nav-btn-left">
                <Code2 size={16} strokeWidth={1.8} /> Coverage Rules
              </span>
              <span className="nav-count tabular">{rules.length}</span>
            </button>

            <button
              type="button"
              className="nav-btn"
              aria-current={tab === 'import' ? 'page' : undefined}
              onClick={() => handleNav('import')}
            >
              <span className="nav-btn-left">
                <UploadCloud size={16} strokeWidth={1.8} /> Import Snapshot
              </span>
            </button>
          </nav>
        </div>

        <div className="sidebar-footer">
          <button
            type="button"
            className="nav-btn"
            onClick={() => setSettingsOpen(true)}
            style={{ color: 'var(--text-secondary)' }}
          >
            <span className="nav-btn-left">
              <SlidersHorizontal size={15} strokeWidth={1.8} /> Appearance
            </span>
            <span className="nav-count" style={{ textTransform: 'capitalize' }}>
              {scheme}
            </span>
          </button>
        </div>
      </aside>

      <main className="main-content">
        {/* Top Environment Switcher */}
        <div className="env-bar">
          <div className="segmented" role="group" aria-label="Cloud environment snapshot">
            {environments.map((env) => (
              <button
                key={env.slug}
                type="button"
                className="segment-btn"
                aria-pressed={env.is_active}
                onClick={() => void handleSwitchEnv(env.slug)}
              >
                {env.name}
              </button>
            ))}
          </div>
          {overview && (
            <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
              <span className="tag-subtle mono">Account {overview.environment.account_id}</span>
              <span className="tag-subtle">
                {overview.environment.source_kind === 'terraform_plan'
                  ? 'Terraform Plan'
                  : 'AWS IAM'}
              </span>
            </div>
          )}
        </div>

        {error && (
          <div className="card" style={{ marginBottom: 20, color: 'var(--sev-critical)' }}>
            <strong>Connection Unavailable:</strong> {error}
          </div>
        )}

        {tab === 'overview' && (
          <OverviewPage
            overview={overview}
            onSelectPath={openPath}
            onNavigate={handleNav}
            onResetEnv={() => void handleResetEnv()}
          />
        )}

        {tab === 'paths' &&
          (selectedPathId ? (
            <PathDetailPage
              pathId={selectedPathId}
              onBack={() => setSelectedPathId(null)}
              onRefreshGlobal={() => void refreshAll()}
              onNotify={notify}
            />
          ) : (
            <PathsPage paths={paths} onSelectPath={openPath} />
          ))}

        {tab === 'rules' && (
          <RulesPage
            rules={rules}
            onRefresh={() => void refreshAll()}
            onNotify={notify}
          />
        )}

        {tab === 'import' && (
          <ImportPage
            onImported={() => {
              void refreshAll();
              setTab('overview');
            }}
            onNotify={notify}
          />
        )}
      </main>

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
            borderBottom: '1px solid var(--border-hairline)',
          }}
        >
          <Search size={17} color="var(--text-tertiary)" />
          <input
            type="search"
            value={paletteQuery}
            onChange={(e) => setPaletteQuery(e.target.value)}
            placeholder="Switch environment, jump to attack path, or rule…"
            aria-label="Command search"
            style={{
              flex: 1,
              background: 'transparent',
              border: 'none',
              outline: 'none',
              color: 'var(--text-primary)',
              fontSize: '0.95rem',
              fontFamily: 'inherit',
            }}
          />
        </div>
        <div style={{ maxHeight: 340, overflowY: 'auto', padding: 6 }}>
          {paletteMatches.slice(0, 14).map((m) => (
            <button
              key={m.id}
              type="button"
              className="nav-btn"
              onClick={() => {
                m.run();
                setPaletteOpen(false);
              }}
            >
              <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                <span style={{ color: 'var(--text-tertiary)', marginInlineEnd: 8, fontSize: '0.75rem' }}>
                  {m.group}
                </span>
                {m.label}
              </span>
            </button>
          ))}
        </div>
      </dialog>

      {/* Appearance Sheet */}
      <dialog
        ref={settingsRef}
        className="fl-dialog"
        style={{ maxWidth: 420 }}
        aria-labelledby="fl-appearance-title"
        onClose={() => setSettingsOpen(false)}
        {...({ closedby: 'any' } as Record<string, string>)}
      >
        <div className="dialog-header">
          <h1 id="fl-appearance-title">Appearance</h1>
          <form method="dialog">
            <button type="submit" className="btn btn-sm">
              <X size={14} /> Done
            </button>
          </form>
        </div>
        <div className="dialog-body">
          <div className="segmented" style={{ width: '100%' }}>
            {(['system', 'light', 'dark'] as const).map((opt) => (
              <button
                key={opt}
                type="button"
                className="segment-btn"
                style={{ flex: 1, textTransform: 'capitalize' }}
                aria-pressed={scheme === opt}
                onClick={() => {
                  setScheme(opt);
                  writeScheme(opt);
                }}
              >
                {opt}
              </button>
            ))}
          </div>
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
