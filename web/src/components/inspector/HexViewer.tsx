import React, { useCallback, useEffect, useRef, useState } from 'react';
import { useVirtualizer } from '@tanstack/react-virtual';
import { Group, Panel, Separator } from 'react-resizable-panels';
import { formatBytes } from '../../lib/format';
import type { UiDictionary } from '../../i18n/types';
import { DataInspectorPanel } from './DataInspectorPanel';

export type ByteSource =
  | { kind: 'file'; file: File; size: number }
  | { kind: 'bytes'; bytes: Uint8Array; size: number };

interface Props {
  source: ByteSource | null;
  dict: UiDictionary;
  targetOffset?: number | null;
}

const ROW_BYTES = 16;
const CHUNK_BYTES = 64 * 1024;

export function HexViewer({ source, dict, targetOffset }: Props) {
  const scrollRef = useRef<HTMLDivElement | null>(null);
  const cacheRef = useRef<Map<number, Uint8Array>>(new Map());
  const pendingRef = useRef<Set<number>>(new Set());
  const [, setChunkTick] = useState(0);
  const [selectedOffset, setSelectedOffset] = useState(0);
  const [jumpInput, setJumpInput] = useState('');

  useEffect(() => {
    cacheRef.current.clear();
    pendingRef.current.clear();
    setSelectedOffset(0);
  }, [source]);

  const totalRows = source ? Math.max(1, Math.ceil(source.size / ROW_BYTES)) : 0;
  const rowVirtualizer = useVirtualizer({
    count: totalRows,
    getScrollElement: () => scrollRef.current,
    estimateSize: () => 24,
    overscan: 14,
  });

  useEffect(() => {
    if (targetOffset === null || targetOffset === undefined || !source) return;
    const clamped = Math.max(0, Math.min(Math.max(0, source.size - 1), targetOffset));
    setSelectedOffset(clamped);
    rowVirtualizer.scrollToIndex(Math.floor(clamped / ROW_BYTES), { align: 'center' });
  }, [targetOffset, source, rowVirtualizer]);

  const requestChunk = useCallback(
    (chunkIdx: number) => {
      if (!source || source.kind !== 'file') return;
      if (cacheRef.current.has(chunkIdx) || pendingRef.current.has(chunkIdx)) return;
      const start = chunkIdx * CHUNK_BYTES;
      if (start >= source.size) return;
      pendingRef.current.add(chunkIdx);
      const end = Math.min(source.size, start + CHUNK_BYTES);
      source.file
        .slice(start, end)
        .arrayBuffer()
        .then((buf) => {
          if (cacheRef.current.size >= 16) {
            const first = cacheRef.current.keys().next().value;
            if (first !== undefined) cacheRef.current.delete(first);
          }
          cacheRef.current.set(chunkIdx, new Uint8Array(buf));
          pendingRef.current.delete(chunkIdx);
          setChunkTick((t) => t + 1);
        })
        .catch(() => pendingRef.current.delete(chunkIdx));
    },
    [source]
  );

  const readSlice = useCallback(
    (offset: number, len: number): Uint8Array => {
      if (!source || offset >= source.size) return new Uint8Array(0);
      const end = Math.min(source.size, offset + len);
      if (source.kind === 'bytes') return source.bytes.slice(offset, end);

      const out = new Uint8Array(end - offset);
      for (let i = 0; i < out.length; i++) {
        const abs = offset + i;
        const cIdx = Math.floor(abs / CHUNK_BYTES);
        const chunk = cacheRef.current.get(cIdx);
        if (chunk) out[i] = chunk[abs - cIdx * CHUNK_BYTES];
        else requestChunk(cIdx);
      }
      return out;
    },
    [source, requestChunk]
  );

  if (!source) return null;

  const inspectorBytes = readSlice(selectedOffset, 8);

  const handleJump = (e: React.FormEvent) => {
    e.preventDefault();
    const raw = jumpInput.trim().toLowerCase();
    if (!raw) return;
    const parsed = raw.startsWith('0x') ? Number.parseInt(raw.slice(2), 16) : Number.parseInt(raw, 10);
    if (!Number.isFinite(parsed) || parsed < 0) return;
    const clamped = Math.min(Math.max(0, source.size - 1), parsed);
    setSelectedOffset(clamped);
    rowVirtualizer.scrollToIndex(Math.floor(clamped / ROW_BYTES), { align: 'center' });
  };

  return (
    <div className="space-y-2">
      <div className="flex flex-wrap items-center justify-between gap-2 text-xs font-mono">
        <span className="text-[var(--text-secondary)]">
          selected: <strong className="text-[var(--accent-hover)]">0x{selectedOffset.toString(16).padStart(8, '0')}</strong> / {formatBytes(source.size)} · {totalRows.toLocaleString()} rows (virtualized)
        </span>
        <form onSubmit={handleJump} className="flex items-center gap-1.5">
          <input
            id="hex-jump"
            name="hex_offset"
            type="text"
            aria-label={dict.jumpOffset}
            value={jumpInput}
            onChange={(e) => setJumpInput(e.target.value)}
            placeholder={dict.jumpOffset}
            className="px-2.5 py-1 text-xs font-mono bg-[var(--bg-surface)] border border-[var(--border)] rounded w-52 text-[var(--text-primary)]"
          />
          <button
            type="submit"
            className="px-2.5 py-1 border border-[var(--border)] rounded bg-[var(--bg-subtle)] hover:border-[var(--accent)] cursor-pointer"
          >
            Go
          </button>
        </form>
      </div>

      <div className="lab-panel rounded-md overflow-hidden h-[460px]">
        <Group orientation="horizontal">
          <Panel defaultSize="70%" minSize="45%">
            <div ref={scrollRef} className="h-full overflow-auto font-mono text-xs bg-[var(--bg-canvas)] select-none">
              <div style={{ height: `${rowVirtualizer.getTotalSize()}px`, position: 'relative' }}>
                {rowVirtualizer.getVirtualItems().map((vRow) => {
                  const rowOffset = vRow.index * ROW_BYTES;
                  const rowBytes = readSlice(rowOffset, ROW_BYTES);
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
                      className="flex items-center px-3 hover:bg-[var(--bg-subtle)]/50 whitespace-pre"
                    >
                      <span className="text-[var(--text-muted)] mr-4">{rowOffset.toString(16).padStart(8, '0')}</span>
                      <div className="flex items-center mr-4">
                        {Array.from({ length: ROW_BYTES }, (_, c) => {
                          const abs = rowOffset + c;
                          const gap = c === 8 ? 'ml-2' : '';
                          if (c >= rowBytes.length) return <span key={c} className={`w-5 text-center ${gap}`}>  </span>;
                          const sel = abs === selectedOffset;
                          return (
                            <button
                              key={c}
                              type="button"
                              onClick={() => setSelectedOffset(abs)}
                              className={`w-5 text-center rounded-sm cursor-pointer ${gap} ${
                                sel ? 'bg-[var(--accent)] text-[var(--accent-fg)]' : 'hover:bg-[var(--accent-soft)]'
                              }`}
                            >
                              {rowBytes[c].toString(16).padStart(2, '0')}
                            </button>
                          );
                        })}
                      </div>
                      <div className="flex items-center text-[var(--sev-low)]">
                        {Array.from(rowBytes, (b, c) => {
                          const abs = rowOffset + c;
                          const sel = abs === selectedOffset;
                          const ch = b >= 32 && b <= 126 ? String.fromCharCode(b) : '.';
                          return (
                            <span
                              key={c}
                              onClick={() => setSelectedOffset(abs)}
                              className={`cursor-pointer ${sel ? 'bg-[var(--accent)] text-[var(--accent-fg)]' : ''}`}
                            >
                              {ch}
                            </span>
                          );
                        })}
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>
          </Panel>

          <Separator className="w-1.5 bg-[var(--border-subtle)] hover:bg-[var(--accent)] transition-colors cursor-col-resize" />

          <Panel defaultSize="30%" minSize="22%">
            <DataInspectorPanel offset={selectedOffset} bytes={inspectorBytes} />
          </Panel>
        </Group>
      </div>
    </div>
  );
}
