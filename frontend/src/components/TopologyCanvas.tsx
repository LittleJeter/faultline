import type { AttackPath, OverviewPayload } from '../types/faultline';

interface TopologyCanvasProps {
  topologyNodes: OverviewPayload['topology_nodes'];
  paths: AttackPath[];
  selectedPathId: string | null;
  onSelectPath: (id: string) => void;
  onInspectPrincipal?: (arn: string) => void;
}

export function TopologyCanvas({
  topologyNodes,
  paths,
  selectedPathId,
  onSelectPath,
  onInspectPrincipal,
}: TopologyCanvasProps) {
  const users = topologyNodes.filter((n) => n.kind === 'user');
  const roles = topologyNodes.filter((n) => n.kind === 'role');
  const admins = topologyNodes.filter((n) => n.kind === 'admin');

  const columns = [
    { title: 'ENTRY PRINCIPALS', items: users.length ? users : roles.slice(0, 1) },
    ...(users.length && roles.length ? [{ title: 'INTERMEDIATE ROLES', items: roles }] : []),
    { title: 'ADMIN BOUNDARY', items: admins },
  ].filter((c) => c.items.length > 0);

  const nodeW = 208;
  const nodeH = 44;
  const rowGap = 56;
  const colSpan = 304;
  const padX = 24;
  const padTop = 38;
  const padBottom = 20;

  const maxRows = Math.max(...columns.map((c) => c.items.length), 1);
  const svgW = Math.max((columns.length - 1) * colSpan + nodeW + padX * 2, 720);
  const svgH = Math.max(maxRows * rowGap + padTop + padBottom, 250);

  const pos = new Map<string, { x: number; y: number }>();
  columns.forEach((col, cIdx) => {
    const totalH = (col.items.length - 1) * rowGap + nodeH;
    const startY = padTop + (svgH - padTop - padBottom - totalH) / 2;
    col.items.forEach((n, rIdx) => {
      pos.set(n.id, { x: padX + cIdx * colSpan, y: startY + rIdx * rowGap });
    });
  });

  const activePath = paths.find((p) => p.id === selectedPathId) ?? null;
  const activeNodeSet = new Set(activePath?.nodes.map((n) => n.id) ?? []);

  const trunc = (s: string, max = 23) => (s.length > max ? `${s.slice(0, max - 1)}…` : s);

  // Map clicking a node to selecting the highest-priority path involving that node,
  // or opening its Account Review dossier if it has no attack path.
  const handleNodeClick = (nodeId: string) => {
    const match = paths.find((p) => p.nodes.some((n) => n.id === nodeId));
    if (match) onSelectPath(match.id);
    else if (onInspectPrincipal && !nodeId.startsWith('virtual:')) onInspectPrincipal(nodeId);
  };

  return (
    <div className="dot-canvas-wrap">
      <div className="canvas-floating-bar">
        <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
          <div style={{ fontSize: '0.8rem', fontWeight: 600, color: 'var(--ink-muted)' }}>
            Account IAM Fracture Topology
          </div>
          {activePath && onInspectPrincipal && (
            <button
              type="button"
              className="btn"
              style={{ padding: '3px 9px', fontSize: '0.73rem' }}
              onClick={() => onInspectPrincipal(activePath.start_arn)}
            >
              Review {activePath.start_principal} ↗
            </button>
          )}
        </div>

        <div className="canvas-legend">
          <span className="legend-item">
            <span
              className="legend-swatch"
              style={{
                background:
                  'repeating-linear-gradient(90deg, var(--silent) 0 5px, transparent 5px 8px)',
              }}
            />
            Silent Blind Spot
          </span>
          <span className="legend-item">
            <span className="legend-swatch" style={{ background: 'var(--accent)' }} />
            Monitored
          </span>
          <span className="legend-item">
            <span
              className="legend-swatch"
              style={{
                background:
                  'repeating-linear-gradient(90deg, var(--guard) 0 3px, transparent 3px 6px)',
              }}
            />
            Guardrail Stopped
          </span>
        </div>
      </div>

      <svg
        viewBox={`0 0 ${svgW} ${svgH}`}
        role="img"
        aria-label="Account IAM Fracture Topology Canvas"
        style={{ width: '100%', maxWidth: svgW, height: 'auto', display: 'block', margin: '0 auto' }}
      >
        <defs>
          <clipPath id="fl-node-text-clip">
            <rect x={18} y={2} width={nodeW - 26} height={nodeH - 4} rx={4} />
          </clipPath>
        </defs>

        {/* Column Headers */}
        {columns.map((col, cIdx) => (
          <text
            key={col.title}
            x={padX + cIdx * colSpan}
            y={20}
            fill="var(--ink-faint)"
            fontSize="9.5"
            fontWeight="650"
            letterSpacing="0.06em"
          >
            {col.title}
          </text>
        ))}

        {/* Background Unselected Edges */}
        {paths.map((p) => {
          const isSelected = p.id === activePath?.id;
          if (isSelected) return null;
          return p.hops.map((h, hIdx) => {
            const a = pos.get(h.from_id);
            const b = pos.get(h.to_id);
            if (!a || !b) return null;
            const x1 = a.x + nodeW;
            const y1 = a.y + nodeH / 2;
            const x2 = b.x;
            const y2 = b.y + nodeH / 2;
            const mx = (x1 + x2) / 2;
            const stroke =
              p.coverage_state === 'blocked_by_guardrail'
                ? 'var(--guard)'
                : !h.detected
                  ? 'var(--silent)'
                  : 'var(--accent)';
            return (
              <path
                key={`${p.id}-${hIdx}`}
                d={`M ${x1} ${y1} C ${mx} ${y1}, ${mx} ${y2}, ${x2} ${y2}`}
                fill="none"
                stroke={stroke}
                strokeWidth={1.5}
                strokeDasharray={
                  p.coverage_state === 'blocked_by_guardrail'
                    ? '3 4'
                    : !h.detected
                      ? '6 4'
                      : undefined
                }
                opacity={activePath ? 0.22 : 0.65}
                style={{ cursor: 'pointer' }}
                onClick={() => onSelectPath(p.id)}
              />
            );
          });
        })}

        {/* Foreground Selected Path Edges + Primitive Callout Pills */}
        {activePath?.hops.map((h, hIdx) => {
          const a = pos.get(h.from_id);
          const b = pos.get(h.to_id);
          if (!a || !b) return null;
          const x1 = a.x + nodeW;
          const y1 = a.y + nodeH / 2;
          const x2 = b.x;
          const y2 = b.y + nodeH / 2;
          const mx = (x1 + x2) / 2;
          const my = (y1 + y2) / 2;
          const isBlocked = activePath.coverage_state === 'blocked_by_guardrail';
          const stroke = isBlocked
            ? 'var(--guard)'
            : !h.detected
              ? 'var(--silent)'
              : 'var(--accent)';

          const pillW = Math.max(84, h.primitive_id.length * 7.6 + 22);

          return (
            <g key={`active-${hIdx}`}>
              <path
                d={`M ${x1} ${y1} C ${mx} ${y1}, ${mx} ${y2}, ${x2} ${y2}`}
                fill="none"
                stroke={stroke}
                strokeWidth={2.7}
                strokeDasharray={isBlocked ? '3 4' : !h.detected ? '7 4' : undefined}
              />
              <rect
                x={mx - pillW / 2}
                y={my - 11}
                width={pillW}
                height={22}
                rx={6}
                fill="var(--pane)"
                stroke={stroke}
                strokeWidth={1.3}
              />
              <text
                x={mx}
                y={my + 3.5}
                textAnchor="middle"
                fill="var(--ink)"
                fontSize="9.5"
                fontWeight="650"
                fontFamily="'SF Mono', ui-monospace, monospace"
              >
                {h.primitive_id}
              </text>
            </g>
          );
        })}

        {/* Nodes */}
        {topologyNodes.map((n) => {
          const p = pos.get(n.id);
          if (!p) return null;
          const inActive = activeNodeSet.has(n.id);
          const hasAnyPath = paths.some((pt) => pt.nodes.some((x) => x.id === n.id));
          const stroke = inActive
            ? n.kind === 'admin'
              ? 'var(--silent)'
              : 'var(--accent)'
            : 'var(--line)';

          return (
            <g
              key={n.id}
              transform={`translate(${p.x}, ${p.y})`}
              onClick={() => handleNodeClick(n.id)}
              onDoubleClick={() => {
                if (onInspectPrincipal && !n.id.startsWith('virtual:')) onInspectPrincipal(n.id);
              }}
              style={{ cursor: hasAnyPath || !n.id.startsWith('virtual:') ? 'pointer' : 'default' }}
              opacity={activePath && !inActive ? 0.46 : 1}
            >
              <rect
                width={nodeW}
                height={nodeH}
                rx={10}
                fill="var(--pane)"
                stroke={stroke}
                strokeWidth={inActive ? 2 : 1}
              />
              <rect
                x={8}
                y={10}
                width={4}
                height={nodeH - 20}
                rx={2}
                fill={
                  n.kind === 'admin'
                    ? 'var(--silent)'
                    : n.kind === 'role'
                      ? 'var(--warn)'
                      : 'var(--accent)'
                }
              />
              <g clipPath="url(#fl-node-text-clip)">
                <text x={20} y={19} fill="var(--ink)" fontSize="11" fontWeight="600">
                  {trunc(n.name)}
                </text>
                <text x={20} y={33} fill="var(--ink-faint)" fontSize="9.2">
                  {n.kind === 'admin'
                    ? 'Admin Target'
                    : n.has_boundary
                      ? `${n.kind} · boundary`
                      : (n.unusual_flags ?? 0) > 0
                        ? `${n.kind} · ${n.unusual_flags} unusual`
                        : n.kind}
                </text>
              </g>
            </g>
          );
        })}
      </svg>
    </div>
  );
}
