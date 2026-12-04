import { useState } from 'react';
import type { AttackPath } from '../types/faultline';

export function FractureGraph({ path }: { path: AttackPath }) {
  const [selectedHopIdx, setSelectedHopIdx] = useState<number>(0);

  const nodeW = 162;
  const nodeH = 54;
  const gapX = 110;
  const padX = 22;
  const padY = 34;

  const count = path.nodes.length;
  const svgW = Math.max(count * nodeW + (count - 1) * gapX + padX * 2, 540);
  const svgH = nodeH + padY * 2 + 16;

  const trunc = (s: string, n = 20) => (s.length > n ? `${s.slice(0, n - 1)}…` : s);
  const activeHop = path.hops[selectedHopIdx] ?? path.hops[0];

  return (
    <div>
      <div
        style={{
          overflowX: 'auto',
          background: 'var(--bg-window)',
          border: '1px solid var(--border-hairline)',
          borderRadius: 14,
          padding: 8,
        }}
      >
        <svg
          width={svgW}
          height={svgH}
          viewBox={`0 0 ${svgW} ${svgH}`}
          role="img"
          aria-label="Privilege escalation fracture graph"
        >
          {path.hops.map((hop, idx) => {
            const x1 = padX + idx * (nodeW + gapX) + nodeW;
            const x2 = padX + (idx + 1) * (nodeW + gapX);
            const y = padY + nodeH / 2;
            const mx = (x1 + x2) / 2;

            const isBlocked = hop.status === 'blocked_by_guardrail';
            const color = isBlocked
              ? 'var(--accent)'
              : hop.detected
                ? 'var(--ok)'
                : 'var(--sev-critical)';
            const isSelected = selectedHopIdx === idx;

            return (
              <g
                key={idx}
                onClick={() => setSelectedHopIdx(idx)}
                style={{ cursor: 'pointer' }}
              >
                <line
                  x1={x1}
                  y1={y}
                  x2={x2}
                  y2={y}
                  stroke={color}
                  strokeWidth={isSelected ? 2.8 : 2}
                  strokeDasharray={!hop.detected && !isBlocked ? '6 4' : undefined}
                />
                <rect
                  x={mx - 44}
                  y={y - 26}
                  width={88}
                  height={20}
                  rx={6}
                  fill="var(--surface-primary)"
                  stroke={isSelected ? color : 'var(--border-hairline)'}
                />
                <text
                  x={mx}
                  y={y - 13}
                  textAnchor="middle"
                  fill="var(--text-primary)"
                  fontSize="9.5"
                  fontWeight="600"
                >
                  {hop.primitive_id}
                </text>
                <text
                  x={mx}
                  y={y + 16}
                  textAnchor="middle"
                  fill={color}
                  fontSize="9.5"
                  fontWeight="600"
                >
                  {isBlocked
                    ? 'Blocked'
                    : hop.detected
                      ? hop.matched_rules[0]?.id ?? 'Monitored'
                      : 'Silent Hop'}
                </text>
              </g>
            );
          })}

          {path.nodes.map((node, idx) => {
            const x = padX + idx * (nodeW + gapX);
            const y = padY;
            const isTarget = idx === path.nodes.length - 1;
            const dot =
              node.kind === 'admin' || isTarget
                ? 'var(--sev-critical)'
                : node.kind === 'role'
                  ? 'var(--sev-high)'
                  : 'var(--accent)';

            return (
              <g key={node.id} transform={`translate(${x}, ${y})`}>
                <rect
                  width={nodeW}
                  height={nodeH}
                  rx={12}
                  fill="var(--surface-primary)"
                  stroke="var(--border-hairline)"
                  strokeWidth={1.2}
                />
                <circle cx={14} cy={18} r={3.5} fill={dot} />
                <text
                  x={24}
                  y={21}
                  fill="var(--text-secondary)"
                  fontSize="9.5"
                  fontWeight="500"
                >
                  {isTarget ? 'Target Admin' : node.kind === 'role' ? 'IAM Role' : 'IAM User'}
                </text>
                <text
                  x={13}
                  y={39}
                  fill="var(--text-primary)"
                  fontSize="11.5"
                  fontWeight="600"
                >
                  {trunc(node.name)}
                </text>
              </g>
            );
          })}
        </svg>
      </div>

      {activeHop && (
        <div
          style={{
            marginTop: 12,
            padding: '13px 16px',
            borderRadius: 12,
            background: 'var(--bg-window)',
            border: '1px solid var(--border-hairline)',
            fontSize: '0.83rem',
          }}
        >
          <div
            style={{
              display: 'flex',
              justifyContent: 'space-between',
              alignItems: 'center',
              gap: 8,
              flexWrap: 'wrap',
              marginBottom: 4,
            }}
          >
            <strong>
              Hop {activeHop.hop_index + 1}: {activeHop.primitive_id} — {activeHop.primitive_name}
            </strong>
            <span className="tag-subtle mono">
              {activeHop.mitre_id} · {activeHop.tactic}
            </span>
          </div>
          <div style={{ color: 'var(--text-secondary)', marginBottom: 8 }}>
            {activeHop.summary}
          </div>
          <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
            {activeHop.required_permissions.map((perm, i) => (
              <span key={i} className="tag-subtle mono">
                {perm.action} → {perm.status}
                {perm.conditional ? ' (conditional)' : ''}
              </span>
            ))}
          </div>
          {activeHop.guardrail_reason && (
            <div style={{ marginTop: 8, color: 'var(--accent)', fontWeight: 500 }}>
              {activeHop.guardrail_reason}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
