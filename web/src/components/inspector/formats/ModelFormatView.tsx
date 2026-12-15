import React from 'react';
import { formatBytes } from '../../../lib/format';
import { VramSimulator } from './VramSimulator';

interface VramEstimate {
  context_length: number;
  weights_mb: number;
  kv_cache_mb: number;
  overhead_mb: number;
  total_mb: number;
}

interface TensorRow {
  name: string;
  dtype: string;
  shape: number[];
  elements: number;
  size_bytes: number;
}

interface ModelDetails {
  format: string;
  architecture?: string;
  version?: number;
  tensor_count: number;
  parameter_count: number;
  weights_bytes: number;
  dtype_breakdown: Record<string, number>;
  metadata: Record<string, unknown>;
  vram_estimates: VramEstimate[];
  tensors: TensorRow[];
  truncated_tensors: boolean;
}

function formatParams(count: number): string {
  if (count >= 1e9) return `${(count / 1e9).toFixed(2)}B`;
  if (count >= 1e6) return `${(count / 1e6).toFixed(1)}M`;
  if (count >= 1e3) return `${(count / 1e3).toFixed(1)}K`;
  return String(count);
}

export function ModelFormatView({ details }: { details: Record<string, unknown> }) {
  const d = details as unknown as ModelDetails;
  const dtypes = Object.entries(d.dtype_breakdown ?? {});
  const metaEntries = Object.entries(d.metadata ?? {});
  const maxVram = Math.max(1, ...(d.vram_estimates ?? []).map((v) => v.total_mb));
  const baseEst = d.vram_estimates?.[0];
  const weightsMb = baseEst?.weights_mb ?? d.weights_bytes / (1024 * 1024);
  const baseKv4k = baseEst?.kv_cache_mb ?? 256;
  const overheadMb = baseEst?.overhead_mb ?? 512;

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 lab-panel rounded p-3 text-xs font-mono">
        <div>
          <div className="text-[11px] text-[var(--text-muted)]">ARCH</div>
          <div>{d.architecture ?? d.format}</div>
        </div>
        <div>
          <div className="text-[11px] text-[var(--text-muted)]">PARAMETERS</div>
          <div>{formatParams(d.parameter_count)} ({d.tensor_count} tensors)</div>
        </div>
        <div>
          <div className="text-[11px] text-[var(--text-muted)]">WEIGHTS</div>
          <div>{formatBytes(d.weights_bytes)}</div>
        </div>
        <div>
          <div className="text-[11px] text-[var(--text-muted)]">DTYPES</div>
          <div className="truncate">{dtypes.map(([k, v]) => `${k}:${v}`).join(' ') || '—'}</div>
        </div>
      </div>

      <VramSimulator weightsMb={weightsMb} baseKvAt4kMb={baseKv4k} overheadMb={overheadMb} />

      {d.vram_estimates?.length > 0 && (
        <div className="lab-panel rounded overflow-x-auto">
          <table className="w-full text-xs font-mono">
            <thead>
              <tr className="border-b border-[var(--border)] bg-[var(--bg-subtle)] text-[var(--text-secondary)] text-left">
                <th className="px-3 py-1.5">Context</th>
                <th className="px-3 py-1.5 w-44">Weights + KV + Overhead</th>
                <th className="px-3 py-1.5 text-right">Weights</th>
                <th className="px-3 py-1.5 text-right">KV Cache</th>
                <th className="px-3 py-1.5 text-right">Total VRAM</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--border-subtle)]">
              {d.vram_estimates.map((v) => (
                <tr key={v.context_length}>
                  <td className="px-3 py-1.5">{v.context_length.toLocaleString()}</td>
                  <td className="px-3 py-1.5">
                    <div className="h-2.5 w-full rounded bg-[var(--bg-subtle)] overflow-hidden flex">
                      <span style={{ width: `${(v.weights_mb / maxVram) * 100}%`, backgroundColor: 'var(--accent)' }} />
                      <span style={{ width: `${(v.kv_cache_mb / maxVram) * 100}%`, backgroundColor: 'var(--sev-low)' }} />
                      <span style={{ width: `${(v.overhead_mb / maxVram) * 100}%`, backgroundColor: 'var(--text-muted)' }} />
                    </div>
                  </td>
                  <td className="px-3 py-1.5 text-right">{v.weights_mb.toFixed(1)} MB</td>
                  <td className="px-3 py-1.5 text-right">{v.kv_cache_mb.toFixed(1)} MB</td>
                  <td className="px-3 py-1.5 text-right font-semibold text-[var(--text-primary)]">{v.total_mb.toFixed(1)} MB</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {d.tensors?.length > 0 && (
        <div className="lab-panel rounded overflow-x-auto">
          <table className="w-full text-xs font-mono">
            <thead>
              <tr className="border-b border-[var(--border)] bg-[var(--bg-subtle)] text-[var(--text-secondary)] text-left">
                <th className="px-3 py-1.5">Tensor</th>
                <th className="px-3 py-1.5">DType</th>
                <th className="px-3 py-1.5">Shape</th>
                <th className="px-3 py-1.5 text-right">Size</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--border-subtle)]">
              {d.tensors.slice(0, 100).map((t) => (
                <tr key={t.name}>
                  <td className="px-3 py-1.5 text-[var(--text-primary)]">{t.name}</td>
                  <td className="px-3 py-1.5 text-[var(--text-secondary)]">{t.dtype}</td>
                  <td className="px-3 py-1.5 text-[var(--text-muted)]">[{t.shape.join('×')}]</td>
                  <td className="px-3 py-1.5 text-right">{formatBytes(t.size_bytes)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {metaEntries.length > 0 && (
        <div className="lab-panel rounded p-3">
          <div className="text-xs font-medium mb-2">Metadata ({metaEntries.length})</div>
          <div className="max-h-56 overflow-y-auto text-xs font-mono space-y-1">
            {metaEntries.slice(0, 80).map(([k, val]) => (
              <div key={k} className="grid grid-cols-1 sm:grid-cols-3 gap-2 border-b border-[var(--border-subtle)] pb-1">
                <span className="text-[var(--text-muted)] truncate">{k}</span>
                <span className="sm:col-span-2 text-[var(--text-primary)] break-all">{JSON.stringify(val)}</span>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
