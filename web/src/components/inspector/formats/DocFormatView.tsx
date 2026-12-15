import React from 'react';
import { AlertTriangle, File, Folder, Lock } from 'lucide-react';
import { formatBytes } from '../../../lib/format';
import type { FileKind } from '../../../lib/types';

interface PdfDetails {
  metadata: {
    version?: string;
    producer?: string;
    creator?: string;
    author?: string;
    title?: string;
    page_count_estimate: number;
    object_count: number;
    stream_count: number;
    is_encrypted: boolean;
    incremental_updates: number;
  };
  indicator_counts: Record<string, number>;
  uris: string[];
}

interface ArchiveEntry {
  path: string;
  compressed_size: number;
  uncompressed_size: number;
  is_dir: boolean;
  is_encrypted: boolean;
  compression_method: string;
  ratio: number;
}

interface ArchiveDetails {
  format: string;
  entry_count: number;
  total_compressed_size: number;
  total_uncompressed_size: number;
  max_compression_ratio: number;
  entries: ArchiveEntry[];
  truncated_entries: boolean;
}

function isRiskyPath(p: string): boolean {
  return p.startsWith('/') || p.startsWith('\\') || p.split(/[/\\]/).includes('..');
}

export function DocFormatView({
  kind,
  details,
}: {
  kind: FileKind;
  details: Record<string, unknown>;
}) {
  if (kind === 'pdf') {
    const p = details as unknown as PdfDetails;
    const m = p.metadata;
    const indicators = Object.entries(p.indicator_counts ?? {});

    return (
      <div className="space-y-4">
        <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 lab-panel rounded p-3 text-xs font-mono">
          <div>
            <div className="text-[11px] text-[var(--text-muted)]">PDF VERSION</div>
            <div>{m?.version ?? '—'}</div>
          </div>
          <div>
            <div className="text-[11px] text-[var(--text-muted)]">OBJECTS / STREAMS</div>
            <div>{m?.object_count ?? 0} / {m?.stream_count ?? 0}</div>
          </div>
          <div>
            <div className="text-[11px] text-[var(--text-muted)]">ENCRYPTED</div>
            <div>{m?.is_encrypted ? 'YES' : 'NO'}</div>
          </div>
          <div>
            <div className="text-[11px] text-[var(--text-muted)]">REVISIONS</div>
            <div>{m?.incremental_updates ?? 0}</div>
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          <div className="lab-panel rounded p-3 text-xs font-mono space-y-1">
            <div className="font-sans font-medium text-[var(--text-primary)] mb-1">Active Indicators</div>
            {indicators.length === 0 ? (
              <div className="text-[var(--text-muted)]">None flagged</div>
            ) : (
              indicators.map(([k, v]) => (
                <div key={k} className="flex justify-between">
                  <span className="text-[var(--text-secondary)]">{k}</span>
                  <span className="text-[var(--sev-high)]">{v}</span>
                </div>
              ))
            )}
          </div>

          <div className="lab-panel rounded p-3 text-xs font-mono space-y-1">
            <div className="font-sans font-medium text-[var(--text-primary)] mb-1">
              Extracted URIs ({p.uris?.length ?? 0})
            </div>
            <div className="max-h-48 overflow-y-auto space-y-1">
              {(p.uris ?? []).length === 0 ? (
                <div className="text-[var(--text-muted)]">—</div>
              ) : (
                p.uris.map((u, i) => (
                  <div key={i} className="break-all text-[var(--text-secondary)]">{u}</div>
                ))
              )}
            </div>
          </div>
        </div>
      </div>
    );
  }

  const a = details as unknown as ArchiveDetails;
  return (
    <div className="space-y-4">
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 lab-panel rounded p-3 text-xs font-mono">
        <div>
          <div className="text-[11px] text-[var(--text-muted)]">ENTRIES</div>
          <div>{a.entry_count}</div>
        </div>
        <div>
          <div className="text-[11px] text-[var(--text-muted)]">COMPRESSED</div>
          <div>{formatBytes(a.total_compressed_size)}</div>
        </div>
        <div>
          <div className="text-[11px] text-[var(--text-muted)]">UNCOMPRESSED</div>
          <div>{formatBytes(a.total_uncompressed_size)}</div>
        </div>
        <div>
          <div className="text-[11px] text-[var(--text-muted)]">MAX RATIO</div>
          <div className={a.max_compression_ratio >= 20 ? 'text-[var(--sev-high)]' : undefined}>
            {a.max_compression_ratio.toFixed(1)}x
          </div>
        </div>
      </div>

      <div className="lab-panel rounded overflow-x-auto">
        <table className="w-full text-xs font-mono">
          <thead>
            <tr className="border-b border-[var(--border)] bg-[var(--bg-subtle)] text-[var(--text-secondary)] text-left">
              <th className="px-3 py-1.5">Path Tree</th>
              <th className="px-3 py-1.5">Method</th>
              <th className="px-3 py-1.5 text-right">Compressed</th>
              <th className="px-3 py-1.5 text-right">Size</th>
              <th className="px-3 py-1.5 text-right">Flags</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[var(--border-subtle)]">
            {(a.entries ?? []).slice(0, 200).map((e, i) => {
              const depth = Math.min(6, Math.max(0, e.path.replace(/[/\\]+$/, '').split(/[/\\]/).length - 1));
              const risky = isRiskyPath(e.path) || e.ratio >= 20;
              return (
                <tr key={`${e.path}-${i}`}>
                  <td className="px-3 py-1.5 text-[var(--text-primary)]">
                    <span className="inline-flex items-center gap-1.5" style={{ paddingLeft: `${depth * 12}px` }}>
                      {e.is_dir ? (
                        <Folder className="w-3.5 h-3.5 text-[var(--accent)] shrink-0" />
                      ) : (
                        <File className="w-3.5 h-3.5 text-[var(--text-muted)] shrink-0" />
                      )}
                      <span>{e.path}</span>
                    </span>
                  </td>
                  <td className="px-3 py-1.5 text-[var(--text-muted)]">{e.compression_method}</td>
                  <td className="px-3 py-1.5 text-right">{formatBytes(e.compressed_size)}</td>
                  <td className="px-3 py-1.5 text-right">{formatBytes(e.uncompressed_size)}</td>
                  <td className="px-3 py-1.5 text-right">
                    <span className="inline-flex items-center gap-1 justify-end">
                      {e.is_encrypted && <Lock className="w-3 h-3 text-[var(--sev-medium)]" />}
                      {risky && <AlertTriangle className="w-3 h-3 text-[var(--sev-critical)]" />}
                      {!e.is_encrypted && !risky && (e.is_dir ? 'DIR' : '—')}
                    </span>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
}
