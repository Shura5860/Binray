import React, { useMemo, useRef, useState } from 'react';
import { useVirtualizer } from '@tanstack/react-virtual';
import { Copy } from 'lucide-react';
import { copyText, emitToast } from '../../lib/toastBus';
import type { ExtractedString, Ioc } from '../../lib/types';
import type { UiDictionary } from '../../i18n/types';

interface Props {
  iocs: Ioc[];
  strings: ExtractedString[];
  dict: UiDictionary;
  onJumpOffset?: (offset: number) => void;
}

export function StringsIocPanel({ iocs, strings, dict, onJumpOffset }: Props) {
  const scrollRef = useRef<HTMLDivElement | null>(null);
  const [mode, setMode] = useState<'iocs' | 'strings'>(iocs.length > 0 ? 'iocs' : 'strings');
  const [query, setQuery] = useState('');
  const [regexMode, setRegexMode] = useState(false);
  const [encoding, setEncoding] = useState<'all' | 'ascii' | 'utf16_le'>('all');

  const { matcher, regexError } = useMemo(() => {
    const raw = query.trim();
    if (!raw) return { matcher: null, regexError: false };
    if (!regexMode) {
      const lower = raw.toLowerCase();
      return { matcher: (v: string) => v.toLowerCase().includes(lower), regexError: false };
    }
    try {
      const re = new RegExp(raw, 'i');
      return { matcher: (v: string) => re.test(v), regexError: false };
    } catch {
      return { matcher: () => false, regexError: true };
    }
  }, [query, regexMode]);

  const rows = useMemo(() => {
    if (mode === 'iocs') {
      return iocs
        .filter((i) => !matcher || matcher(i.value) || matcher(i.kind))
        .map((i) => ({ offset: i.offset, tag: i.kind, value: i.value }));
    }
    return strings
      .filter(
        (s) =>
          (encoding === 'all' || s.encoding === encoding) &&
          (!matcher || matcher(s.value))
      )
      .map((s) => ({ offset: s.offset, tag: s.encoding, value: s.value }));
  }, [mode, iocs, strings, encoding, matcher]);

  const rowVirtualizer = useVirtualizer({
    count: rows.length,
    getScrollElement: () => scrollRef.current,
    estimateSize: () => 34,
    overscan: 12,
  });

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-1.5">
          <button
            type="button"
            onClick={() => setMode('iocs')}
            className={`px-2.5 py-1 text-xs font-mono border rounded cursor-pointer ${
              mode === 'iocs'
                ? 'border-[var(--accent)] bg-[var(--accent-soft)] text-[var(--accent-hover)]'
                : 'border-[var(--border)] text-[var(--text-secondary)]'
            }`}
          >
            {dict.modeIocs} ({iocs.length})
          </button>
          <button
            type="button"
            onClick={() => setMode('strings')}
            className={`px-2.5 py-1 text-xs font-mono border rounded cursor-pointer ${
              mode === 'strings'
                ? 'border-[var(--accent)] bg-[var(--accent-soft)] text-[var(--accent-hover)]'
                : 'border-[var(--border)] text-[var(--text-secondary)]'
            }`}
          >
            {dict.modeStrings} ({strings.length})
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {mode === 'strings' && (
            <select
              id="strings-encoding"
              name="encoding"
              aria-label="Encoding filter"
              value={encoding}
              onChange={(e) => setEncoding(e.target.value as 'all' | 'ascii' | 'utf16_le')}
              className="px-2 py-1 text-xs font-mono bg-[var(--bg-surface)] border border-[var(--border)] rounded text-[var(--text-primary)]"
            >
              <option value="all">{dict.allEncodings}</option>
              <option value="ascii">ascii</option>
              <option value="utf16_le">utf16_le</option>
            </select>
          )}
          <div className="flex items-center">
            <input
              id="strings-filter"
              name="filter"
              type="search"
              aria-label={dict.filterPlaceholder}
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder={dict.filterPlaceholder}
              className={`px-2.5 py-1 text-xs font-mono bg-[var(--bg-surface)] border rounded-l text-[var(--text-primary)] w-52 ${
                regexError ? 'border-[var(--sev-critical)]' : 'border-[var(--border)]'
              }`}
            />
            <button
              type="button"
              title="Toggle RegExp"
              onClick={() => setRegexMode((v) => !v)}
              className={`px-2 py-1 text-xs font-mono border border-l-0 rounded-r cursor-pointer ${
                regexMode
                  ? 'border-[var(--accent)] bg-[var(--accent-soft)] text-[var(--accent-hover)]'
                  : 'border-[var(--border)] bg-[var(--bg-subtle)] text-[var(--text-muted)]'
              }`}
            >
              .*
            </button>
          </div>
        </div>
      </div>

      <div className="lab-panel rounded overflow-hidden">
        <div className="grid grid-cols-12 border-b border-[var(--border)] bg-[var(--bg-subtle)] px-3 py-1.5 text-xs font-mono text-[var(--text-secondary)]">
          <div className="col-span-2">{dict.offsetLabel}</div>
          <div className="col-span-3">{mode === 'iocs' ? 'Kind' : 'Encoding'}</div>
          <div className="col-span-7">Value ({rows.length.toLocaleString()})</div>
        </div>

        {rows.length === 0 ? (
          <div className="px-3 py-6 text-center text-xs font-mono text-[var(--text-muted)]">
            {dict.noMatches}
          </div>
        ) : (
          <div ref={scrollRef} className="h-[400px] overflow-auto font-mono text-xs">
            <div style={{ height: `${rowVirtualizer.getTotalSize()}px`, position: 'relative' }}>
              {rowVirtualizer.getVirtualItems().map((vRow) => {
                const item = rows[vRow.index];
                return (
                  <div
                    key={vRow.key}
                    style={{
                      position: 'absolute',
                      top: 0,
                      left: 0,
                      width: '100%',
                      height: `${vRow.size}px`,
                      transform: `translateY(${vRow.start}px)`,
                    }}
                    className="grid grid-cols-12 items-center px-3 border-b border-[var(--border-subtle)] hover:bg-[var(--bg-subtle)]/50 group"
                  >
                    <div className="col-span-2 text-[var(--text-muted)]">
                      {onJumpOffset ? (
                        <button
                          type="button"
                          onClick={() => onJumpOffset(item.offset)}
                          className="text-[var(--accent-hover)] hover:underline cursor-pointer"
                        >
                          0x{item.offset.toString(16)}
                        </button>
                      ) : (
                        `0x${item.offset.toString(16)}`
                      )}
                    </div>
                    <div className="col-span-3 text-[var(--text-secondary)] truncate pr-2">{item.tag}</div>
                    <div className="col-span-7 flex items-center justify-between gap-2 min-w-0">
                      <span className="truncate text-[var(--text-primary)]">{item.value}</span>
                      <button
                        type="button"
                        aria-label="Copy value"
                        onClick={async () => {
                          await copyText(item.value);
                          emitToast(`Copied: ${item.value.slice(0, 40)}`);
                        }}
                        className="opacity-0 group-hover:opacity-100 p-1 rounded hover:bg-[var(--bg-hover)] text-[var(--text-muted)] cursor-pointer shrink-0"
                      >
                        <Copy className="w-3 h-3" />
                      </button>
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
