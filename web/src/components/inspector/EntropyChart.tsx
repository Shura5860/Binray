import React, { useState } from 'react';
import { formatBytes } from '../../lib/format';
import type { EntropyReport } from '../../lib/types';
import type { UiDictionary } from '../../i18n/types';

interface Props {
  entropy: EntropyReport;
  dict: UiDictionary;
  onJumpOffset?: (offset: number) => void;
}

const CHART_W = 680;
const CHART_H = 190;
const PAD_L = 32;
const PAD_R = 12;
const PAD_T = 12;
const PAD_B = 24;

function binColor(val: number): string {
  if (val >= 7.2) return 'var(--sev-high)';
  if (val >= 5.0) return 'var(--accent)';
  return 'var(--text-muted)';
}

export function EntropyChart({ entropy, dict, onJumpOffset }: Props) {
  const [activeIdx, setActiveIdx] = useState<number | null>(null);
  const windows = entropy.windows;

  if (!windows.length) {
    return (
      <div className="lab-panel rounded px-3 py-4 text-xs text-[var(--text-muted)]">
        {dict.noEntropyBins}
      </div>
    );
  }

  const plotW = CHART_W - PAD_L - PAD_R;
  const plotH = CHART_H - PAD_T - PAD_B;
  const stepX = plotW / windows.length;
  const thresholdY = PAD_T + plotH * (1 - 7.2 / 8);
  const active = activeIdx !== null ? windows[activeIdx] : null;
  const activeX = activeIdx !== null ? PAD_L + (activeIdx + 0.5) * stepX : null;

  const linePts =
    windows.length === 1
      ? `${PAD_L},${(PAD_T + plotH * (1 - Math.min(8, windows[0].entropy) / 8)).toFixed(1)} ${PAD_L + plotW},${(PAD_T + plotH * (1 - Math.min(8, windows[0].entropy) / 8)).toFixed(1)}`
      : windows
          .map((win, idx) => {
            const x = PAD_L + (idx + 0.5) * stepX;
            const y = PAD_T + plotH * (1 - Math.min(8, win.entropy) / 8);
            return `${x.toFixed(1)},${y.toFixed(1)}`;
          })
          .join(' ');
  const areaPts = `${PAD_L},${PAD_T + plotH} ${linePts} ${PAD_L + plotW},${PAD_T + plotH}`;

  return (
    <div className="lab-panel rounded p-4 space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2 text-xs font-mono">
        <div className="flex flex-wrap items-center gap-4 text-[var(--text-secondary)]">
          <span>overall: <strong className="text-[var(--text-primary)]">{entropy.overall.toFixed(2)}</strong> bits/B</span>
          <span>window: {formatBytes(entropy.window_size)}</span>
          <span>≥7.2: <strong className="text-[var(--sev-high)]">{entropy.high_entropy_windows}</strong></span>
        </div>
        <div className="text-[11px] text-[var(--accent)] min-h-[1rem]">
          {active
            ? `0x${active.offset.toString(16)} (${formatBytes(active.length)}) · ${active.entropy.toFixed(3)} bits/B`
            : <span className="text-[var(--text-muted)]">{dict.entropyThresholdNote}</span>}
        </div>
      </div>

      <svg
        viewBox={`0 0 ${CHART_W} ${CHART_H}`}
        className="w-full h-auto block select-none"
        role="img"
        aria-label="Shannon entropy chart"
      >
        {[0, 2, 4, 6, 8].map((tick) => {
          const y = PAD_T + plotH * (1 - tick / 8);
          return (
            <g key={tick}>
              <line x1={PAD_L} x2={CHART_W - PAD_R} y1={y} y2={y} stroke="var(--border-subtle)" strokeWidth="1" />
              <text x={PAD_L - 6} y={y + 3} textAnchor="end" fontSize="10" fontFamily="Geist Mono Variable, ui-monospace, monospace" fill="var(--text-muted)">
                {tick}
              </text>
            </g>
          );
        })}

        <polygon points={areaPts} fill="var(--accent)" opacity="0.12" />
        <polyline points={linePts} fill="none" stroke="var(--accent)" strokeWidth="1.4" opacity="0.75" />

        {windows.map((win, idx) => {
          const h = Math.max(1, (Math.min(8, win.entropy) / 8) * plotH);
          const x = PAD_L + idx * stepX;
          const y = PAD_T + plotH - h;
          const isHover = activeIdx === idx;
          return (
            <rect
              key={win.offset}
              x={x}
              y={y}
              width={Math.max(1, stepX - 0.6)}
              height={h}
              fill={binColor(win.entropy)}
              opacity={isHover ? 1 : 0.55}
              className={onJumpOffset ? 'cursor-pointer' : undefined}
              onMouseEnter={() => setActiveIdx(idx)}
              onMouseLeave={() => setActiveIdx(null)}
              onClick={() => onJumpOffset?.(win.offset)}
            />
          );
        })}

        {activeX !== null && (
          <line
            x1={activeX}
            x2={activeX}
            y1={PAD_T}
            y2={PAD_T + plotH}
            stroke="var(--text-primary)"
            strokeWidth="1"
            strokeDasharray="2 2"
            pointerEvents="none"
          />
        )}

        <line x1={PAD_L} x2={CHART_W - PAD_R} y1={thresholdY} y2={thresholdY} stroke="var(--sev-high)" strokeDasharray="4 3" strokeWidth="1" />
        <text x={PAD_L} y={CHART_H - 6} fontSize="10" fontFamily="Geist Mono Variable, ui-monospace, monospace" fill="var(--text-muted)">
          0x0
        </text>
        <text x={CHART_W - PAD_R} y={CHART_H - 6} textAnchor="end" fontSize="10" fontFamily="Geist Mono Variable, ui-monospace, monospace" fill="var(--text-muted)">
          0x{(windows[windows.length - 1].offset + windows[windows.length - 1].length).toString(16)}
        </text>
      </svg>

      <div className="space-y-1">
        <div className="text-[10px] font-mono uppercase tracking-wider text-[var(--text-muted)]">
          Entropy Heat Strip
        </div>
        <div className="h-2.5 w-full rounded overflow-hidden flex border border-[var(--border-subtle)]">
          {windows.map((win, idx) => (
            <button
              key={`heat-${win.offset}`}
              type="button"
              title={`0x${win.offset.toString(16)} · ${win.entropy.toFixed(2)} bits/B`}
              onMouseEnter={() => setActiveIdx(idx)}
              onMouseLeave={() => setActiveIdx(null)}
              onClick={() => onJumpOffset?.(win.offset)}
              style={{ flex: 1, backgroundColor: binColor(win.entropy), opacity: activeIdx === idx ? 1 : 0.78 }}
              className="h-full cursor-pointer"
            />
          ))}
        </div>
      </div>
    </div>
  );
}
