import React, { useState } from 'react';
import { Check, Cpu, X } from 'lucide-react';

interface Props {
  weightsMb: number;
  baseKvAt4kMb: number;
  overheadMb: number;
}

const CONTEXT_STOPS = [4096, 8192, 32768, 131072];
const KV_QUANTS = [
  { id: 'fp16', label: 'FP16 (1.0x)', factor: 1.0 },
  { id: 'q8', label: 'Q8_0 (0.5x)', factor: 0.5 },
  { id: 'q4', label: 'Q4_0 (0.25x)', factor: 0.25 },
] as const;
const GPU_TIERS_GB = [8, 16, 24, 48];

export function VramSimulator({ weightsMb, baseKvAt4kMb, overheadMb }: Props) {
  const [ctx, setCtx] = useState(8192);
  const [kvIdx, setKvIdx] = useState(0);

  const kvFactor = KV_QUANTS[kvIdx].factor;
  const kvMb = Math.round(baseKvAt4kMb * (ctx / 4096) * kvFactor);
  const totalMb = weightsMb + kvMb + overheadMb;
  const totalGb = totalMb / 1024;

  return (
    <div className="lab-panel rounded-md p-3.5 space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2 text-xs font-mono">
        <span className="inline-flex items-center gap-1.5 font-semibold text-[var(--text-primary)]">
          <Cpu className="w-3.5 h-3.5 text-[var(--accent-hover)]" />
          <span>INTERACTIVE VRAM SIMULATOR</span>
        </span>
        <span className="text-[var(--accent-hover)] font-semibold">
          {totalMb.toFixed(0)} MB ({totalGb.toFixed(2)} GB)
        </span>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs font-mono">
        <div className="space-y-1.5">
          <div className="flex items-center justify-between text-[11px] text-[var(--text-secondary)]">
            <label htmlFor="vram-ctx-slider">Context: {ctx.toLocaleString()} tok</label>
            <div className="flex gap-1">
              {CONTEXT_STOPS.map((stop) => (
                <button
                  key={stop}
                  type="button"
                  onClick={() => setCtx(stop)}
                  className={`px-1.5 py-0.5 rounded border text-[10px] cursor-pointer ${
                    ctx === stop
                      ? 'border-[var(--accent)] bg-[var(--accent-soft)] text-[var(--accent-hover)]'
                      : 'border-[var(--border)] bg-[var(--bg-subtle)] text-[var(--text-muted)]'
                  }`}
                >
                  {stop / 1024}K
                </button>
              ))}
            </div>
          </div>
          <input
            id="vram-ctx-slider"
            name="context_length"
            type="range"
            min={2048}
            max={131072}
            step={2048}
            value={ctx}
            onChange={(e) => setCtx(Number(e.target.value))}
            className="w-full accent-[var(--accent)] cursor-pointer"
          />
        </div>

        <div className="space-y-1.5">
          <div className="text-[11px] text-[var(--text-secondary)]">KV Cache Precision</div>
          <div className="flex flex-wrap gap-1.5">
            {KV_QUANTS.map((q, idx) => (
              <button
                key={q.id}
                type="button"
                onClick={() => setKvIdx(idx)}
                className={`px-2 py-1 rounded border text-[11px] cursor-pointer ${
                  kvIdx === idx
                    ? 'border-[var(--accent)] bg-[var(--accent-soft)] text-[var(--accent-hover)]'
                    : 'border-[var(--border)] bg-[var(--bg-subtle)] text-[var(--text-secondary)]'
                }`}
              >
                {q.label}
              </button>
            ))}
          </div>
        </div>
      </div>

      <div className="space-y-1.5">
        <div className="h-3 w-full rounded bg-[var(--bg-canvas)] border border-[var(--border-subtle)] overflow-hidden flex">
          <span style={{ width: `${(weightsMb / totalMb) * 100}%`, backgroundColor: 'var(--accent)' }} title={`Weights: ${weightsMb.toFixed(0)} MB`} />
          <span style={{ width: `${(kvMb / totalMb) * 100}%`, backgroundColor: 'var(--sev-low)' }} title={`KV Cache: ${kvMb.toFixed(0)} MB`} />
          <span style={{ width: `${(overheadMb / totalMb) * 100}%`, backgroundColor: 'var(--text-muted)' }} title={`Overhead: ${overheadMb.toFixed(0)} MB`} />
        </div>
        <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono">
          <span className="text-[var(--text-muted)]">
            Weights {weightsMb.toFixed(0)} MB · KV {kvMb.toFixed(0)} MB · Overhead {overheadMb.toFixed(0)} MB
          </span>
          <div className="flex flex-wrap gap-1.5">
            {GPU_TIERS_GB.map((gb) => {
              const fits = totalMb <= gb * 1024;
              return (
                <span
                  key={gb}
                  className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded border text-[10px]"
                  style={
                    fits
                      ? { color: 'var(--sev-low)', backgroundColor: 'var(--sev-low-bg)', borderColor: 'var(--sev-low)' }
                      : { color: 'var(--sev-high)', backgroundColor: 'var(--sev-high-bg)', borderColor: 'var(--sev-high)' }
                  }
                >
                  {fits ? <Check className="w-3 h-3" /> : <X className="w-3 h-3" />}
                  {gb}GB
                </span>
              );
            })}
          </div>
        </div>
      </div>
    </div>
  );
}
