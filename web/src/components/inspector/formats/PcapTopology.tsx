import React, { useMemo } from 'react';
import { Network } from 'lucide-react';

export interface TopoEdge {
  src: string;
  target: string;
  dst: string;
}

interface Props {
  edges: TopoEdge[];
  selected: string | null;
  onSelect: (node: string | null) => void;
}

function posY(idx: number, total: number, h: number): number {
  if (total <= 1) return h / 2;
  const pad = 26;
  return pad + (idx / (total - 1)) * (h - pad * 2);
}

export function PcapTopology({ edges, selected, onSelect }: Props) {
  const { srcs, targets, dsts } = useMemo(() => {
    const s = Array.from(new Set(edges.map((e) => e.src))).slice(0, 6);
    const t = Array.from(new Set(edges.map((e) => e.target))).slice(0, 6);
    const d = Array.from(new Set(edges.map((e) => e.dst))).slice(0, 6);
    return { srcs: s, targets: t, dsts: d };
  }, [edges]);

  if (edges.length === 0) return null;

  const W = 680;
  const H = 190;

  return (
    <div className="lab-panel rounded-md p-3.5 space-y-2">
      <div className="flex items-center justify-between text-xs font-mono">
        <span className="inline-flex items-center gap-1.5 font-semibold text-[var(--text-primary)]">
          <Network className="w-3.5 h-3.5 text-[var(--accent-hover)]" />
          <span>CAPTURE TOPOLOGY GRAPH</span>
        </span>
        {selected ? (
          <button
            type="button"
            onClick={() => onSelect(null)}
            className="px-2 py-0.5 text-[11px] rounded border border-[var(--accent)] bg-[var(--accent-soft)] text-[var(--accent-hover)] cursor-pointer"
          >
            Filter: {selected} ×
          </button>
        ) : (
          <span className="text-[11px] text-[var(--text-muted)]">Click a host or IP node to filter flows</span>
        )}
      </div>

      <svg viewBox={`0 0 ${W} ${H}`} className="w-full h-auto block select-none">
        {edges.map((edge, idx) => {
          const si = srcs.indexOf(edge.src);
          const ti = targets.indexOf(edge.target);
          const di = dsts.indexOf(edge.dst);
          if (si < 0 || ti < 0 || di < 0) return null;
          const sy = posY(si, srcs.length, H);
          const ty = posY(ti, targets.length, H);
          const dy = posY(di, dsts.length, H);
          const hot = !selected || edge.src === selected || edge.target === selected || edge.dst === selected;
          return (
            <g key={idx} opacity={hot ? 0.75 : 0.14}>
              <path
                d={`M 140 ${sy} C 225 ${sy}, 250 ${ty}, 340 ${ty}`}
                fill="none"
                stroke="var(--accent)"
                strokeWidth="1.4"
              />
              <path
                d={`M 340 ${ty} C 430 ${ty}, 455 ${dy}, 540 ${dy}`}
                fill="none"
                stroke="var(--sev-low)"
                strokeWidth="1.4"
              />
            </g>
          );
        })}

        {srcs.map((s, i) => {
          const y = posY(i, srcs.length, H);
          const active = selected === s;
          return (
            <g key={`s-${s}`} onClick={() => onSelect(active ? null : s)} className="cursor-pointer">
              <circle cx={140} cy={y} r={4.5} fill={active ? 'var(--accent-hover)' : 'var(--accent)'} />
              <text x={130} y={y + 3} textAnchor="end" fontSize="10" fontFamily="Geist Mono Variable, monospace" fill="var(--text-primary)">
                {s}
              </text>
            </g>
          );
        })}

        {targets.map((t, i) => {
          const y = posY(i, targets.length, H);
          const active = selected === t;
          const shortT = t.length > 26 ? `${t.slice(0, 23)}…` : t;
          return (
            <g key={`t-${t}`} onClick={() => onSelect(active ? null : t)} className="cursor-pointer">
              <rect x={252} y={y - 10} width={176} height={20} rx={3} fill="var(--bg-subtle)" stroke={active ? 'var(--accent)' : 'var(--border)'} />
              <text x={340} y={y + 3} textAnchor="middle" fontSize="10" fontFamily="Geist Mono Variable, monospace" fill="var(--text-primary)">
                {shortT}
              </text>
            </g>
          );
        })}

        {dsts.map((d, i) => {
          const y = posY(i, dsts.length, H);
          const active = selected === d;
          return (
            <g key={`d-${d}`} onClick={() => onSelect(active ? null : d)} className="cursor-pointer">
              <circle cx={540} cy={y} r={4.5} fill="var(--sev-low)" />
              <text x={550} y={y + 3} textAnchor="start" fontSize="10" fontFamily="Geist Mono Variable, monospace" fill={active ? 'var(--accent-hover)' : 'var(--text-secondary)'}>
                {d}
              </text>
            </g>
          );
        })}
      </svg>
    </div>
  );
}
