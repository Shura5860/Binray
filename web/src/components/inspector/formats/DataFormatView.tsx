import React from 'react';
import { Copy } from 'lucide-react';
import { formatBytes } from '../../../lib/format';
import { copyText, emitToast } from '../../../lib/toastBus';
import type { FileKind } from '../../../lib/types';

interface SqliteDetails {
  page_size: number;
  page_count: number;
  text_encoding: string;
  sqlite_version: number;
  schema_items: Array<{
    object_type: string;
    name: string;
    table_name: string;
    root_page: number;
    sql?: string;
  }>;
  sample_table?: {
    table_name: string;
    rows: unknown[][];
  };
}

interface ParquetDetails {
  version: number;
  num_rows: number;
  created_by?: string;
  schema: Array<{
    name: string;
    physical_type?: string;
    repetition?: string;
    num_children?: number;
  }>;
  row_groups: Array<{
    num_rows: number;
    total_byte_size: number;
    column_chunks: number;
  }>;
}

export function DataFormatView({
  kind,
  details,
}: {
  kind: FileKind;
  details: Record<string, unknown>;
}) {
  if (kind === 'sqlite') {
    const d = details as unknown as SqliteDetails;

    function copySampleCsv() {
      if (!d.sample_table) return;
      const csv = d.sample_table.rows
        .map((r) => r.map((c) => `"${String(c ?? '').replace(/"/g, '""')}"`).join(','))
        .join('\n');
      void copyText(csv);
      emitToast(`Copied ${d.sample_table.rows.length} CSV rows`);
    }

    return (
      <div className="space-y-4">
        <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 lab-panel rounded p-3 text-xs font-mono">
          <div>
            <div className="text-[11px] text-[var(--text-muted)]">PAGE SIZE</div>
            <div>{formatBytes(d.page_size)}</div>
          </div>
          <div>
            <div className="text-[11px] text-[var(--text-muted)]">PAGES</div>
            <div>{d.page_count.toLocaleString()}</div>
          </div>
          <div>
            <div className="text-[11px] text-[var(--text-muted)]">ENCODING</div>
            <div>{d.text_encoding}</div>
          </div>
          <div>
            <div className="text-[11px] text-[var(--text-muted)]">OBJECTS</div>
            <div>{d.schema_items?.length ?? 0}</div>
          </div>
        </div>

        {d.schema_items?.length > 0 && (
          <div className="lab-panel rounded overflow-x-auto">
            <table className="w-full text-xs font-mono">
              <thead>
                <tr className="border-b border-[var(--border)] bg-[var(--bg-subtle)] text-[var(--text-secondary)] text-left">
                  <th className="px-3 py-1.5">Type</th>
                  <th className="px-3 py-1.5">Name</th>
                  <th className="px-3 py-1.5">DDL</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--border-subtle)]">
                {d.schema_items.map((item, i) => (
                  <tr key={`${item.name}-${i}`}>
                    <td className="px-3 py-1.5 text-[var(--text-muted)]">{item.object_type}</td>
                    <td className="px-3 py-1.5 text-[var(--text-primary)]">{item.name}</td>
                    <td className="px-3 py-1.5 text-[var(--text-secondary)]">{item.sql ?? '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {d.sample_table && d.sample_table.rows.length > 0 && (
          <div className="lab-panel rounded overflow-x-auto">
            <div className="px-3 py-2 border-b border-[var(--border-subtle)] bg-[var(--bg-subtle)] flex items-center justify-between text-xs font-mono">
              <span>Sample rows: {d.sample_table.table_name}</span>
              <button
                type="button"
                onClick={copySampleCsv}
                className="inline-flex items-center gap-1 px-2 py-0.5 border border-[var(--border)] rounded bg-[var(--bg-surface)] hover:border-[var(--accent)] cursor-pointer text-[11px]"
              >
                <Copy className="w-3 h-3" />
                <span>Copy CSV</span>
              </button>
            </div>
            <table className="w-full text-xs font-mono">
              <tbody className="divide-y divide-[var(--border-subtle)]">
                {d.sample_table.rows.map((row, idx) => (
                  <tr key={idx}>
                    {row.map((cell, cIdx) => (
                      <td key={cIdx} className="px-3 py-1.5 text-[var(--text-primary)]">
                        {cell === null ? 'NULL' : String(cell)}
                      </td>
                    ))}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    );
  }

  const p = details as unknown as ParquetDetails;
  return (
    <div className="space-y-4">
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 lab-panel rounded p-3 text-xs font-mono">
        <div>
          <div className="text-[11px] text-[var(--text-muted)]">VERSION</div>
          <div>v{p.version}</div>
        </div>
        <div>
          <div className="text-[11px] text-[var(--text-muted)]">ROWS</div>
          <div>{p.num_rows.toLocaleString()}</div>
        </div>
        <div>
          <div className="text-[11px] text-[var(--text-muted)]">ROW GROUPS</div>
          <div>{p.row_groups?.length ?? 0}</div>
        </div>
        <div>
          <div className="text-[11px] text-[var(--text-muted)]">CREATED BY</div>
          <div className="truncate">{p.created_by ?? '—'}</div>
        </div>
      </div>

      {p.schema?.length > 0 && (
        <div className="lab-panel rounded overflow-x-auto">
          <table className="w-full text-xs font-mono">
            <thead>
              <tr className="border-b border-[var(--border)] bg-[var(--bg-subtle)] text-[var(--text-secondary)] text-left">
                <th className="px-3 py-1.5">Column</th>
                <th className="px-3 py-1.5">Physical Type</th>
                <th className="px-3 py-1.5">Repetition</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--border-subtle)]">
              {p.schema.map((col, i) => (
                <tr key={`${col.name}-${i}`}>
                  <td className="px-3 py-1.5 text-[var(--text-primary)]">{col.name}</td>
                  <td className="px-3 py-1.5 text-[var(--text-secondary)]">{col.physical_type ?? 'GROUP'}</td>
                  <td className="px-3 py-1.5 text-[var(--text-muted)]">{col.repetition ?? '—'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
