import React, { useMemo, useState } from 'react';
import { severityStyle } from '../../lib/format';
import type { Finding, Severity } from '../../lib/types';
import type { UiDictionary } from '../../i18n/types';

interface Props {
  findings: Finding[];
  dict: UiDictionary;
  onJumpOffset?: (offset: number) => void;
}

const SEVERITIES: Severity[] = ['critical', 'high', 'medium', 'low', 'info'];

export function FindingsPanel({ findings, dict, onJumpOffset }: Props) {
  const [filter, setFilter] = useState<'all' | Severity>('all');

  const counts = useMemo(() => {
    const map: Record<Severity, number> = {
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
      info: 0,
    };
    for (const f of findings) map[f.severity] += 1;
    return map;
  }, [findings]);

  const visible = useMemo(
    () => (filter === 'all' ? findings : findings.filter((f) => f.severity === filter)),
    [findings, filter]
  );

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-1.5">
        <button
          type="button"
          onClick={() => setFilter('all')}
          className={`px-2 py-1 text-xs font-mono border rounded transition-colors ${
            filter === 'all'
              ? 'border-[var(--accent)] bg-[var(--accent-soft)] text-[var(--accent)]'
              : 'border-[var(--border)] text-[var(--text-secondary)] hover:bg-[var(--bg-subtle)]'
          }`}
        >
          {dict.allSeverities} ({findings.length})
        </button>
        {SEVERITIES.map((sev) => (
          <button
            key={sev}
            type="button"
            onClick={() => setFilter(sev)}
            className={`px-2 py-1 text-xs font-mono uppercase border rounded transition-colors ${
              filter === sev
                ? 'border-[var(--accent)] bg-[var(--accent-soft)] text-[var(--accent)]'
                : 'border-[var(--border)] text-[var(--text-secondary)] hover:bg-[var(--bg-subtle)]'
            }`}
          >
            {sev} ({counts[sev]})
          </button>
        ))}
      </div>

      {visible.length === 0 ? (
        <div className="border border-[var(--border-subtle)] bg-[var(--bg-subtle)] rounded px-3 py-4 text-xs text-[var(--text-muted)]">
          {dict.noFindings}
        </div>
      ) : (
        <ul className="border border-[var(--border)] rounded divide-y divide-[var(--border-subtle)] bg-[var(--bg-surface)]">
          {visible.map((f, idx) => (
            <li key={`${f.id}-${idx}`} className="px-3 py-2.5 flex items-start gap-2.5">
              <span
                className="text-[11px] font-mono uppercase px-1.5 py-0.5 rounded shrink-0 mt-0.5"
                style={severityStyle(f.severity)}
              >
                {f.severity}
              </span>
              <div className="min-w-0 flex-1 space-y-1">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-xs font-medium text-[var(--text-primary)]">{f.title}</span>
                  <div className="flex items-center gap-2 text-[11px] font-mono text-[var(--text-muted)]">
                    <span>{f.category}</span>
                    {f.offset !== undefined && onJumpOffset && (
                      <button
                        type="button"
                        onClick={() => onJumpOffset(f.offset!)}
                        className="text-[var(--accent)] hover:underline"
                      >
                        0x{f.offset.toString(16)}
                      </button>
                    )}
                    {f.offset !== undefined && !onJumpOffset && (
                      <span>0x{f.offset.toString(16)}</span>
                    )}
                  </div>
                </div>
                <p className="text-xs text-[var(--text-secondary)]">{f.detail}</p>
                {f.evidence && (
                  <pre className="text-[11px] font-mono bg-[var(--bg-subtle)] border border-[var(--border-subtle)] rounded px-2 py-1 overflow-x-auto text-[var(--text-primary)]">
                    {f.evidence}
                  </pre>
                )}
              </div>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
