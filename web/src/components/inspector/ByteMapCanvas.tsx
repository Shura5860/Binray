import React, { useEffect, useRef, useState } from 'react';
import { formatBytes } from '../../lib/format';
import type { ByteSource } from './HexViewer';

interface Props {
  source: ByteSource | null;
  onJumpOffset?: (offset: number) => void;
}

function byteColor(b: number): string {
  if (b === 0x00) return '#1c1c1a';
  if (b >= 32 && b <= 126) return '#C87D55';
  if (b < 32) return '#787874';
  return '#E03C28';
}

function computeGrid(byteLen: number): { cols: number; rows: number } {
  const len = Math.max(1, Math.min(byteLen, 65536));
  const cols = Math.min(256, Math.max(32, Math.ceil(Math.sqrt(len * 4))));
  const rows = Math.max(8, Math.ceil(len / cols));
  return { cols, rows };
}

export function ByteMapCanvas({ source, onJumpOffset }: Props) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const sampleRef = useRef<Uint8Array>(new Uint8Array(0));
  const gridRef = useRef<{ cols: number; rows: number }>({ cols: 64, rows: 16 });
  const [hoverInfo, setHoverInfo] = useState<{ offset: number; byte: number } | null>(null);

  useEffect(() => {
    let cancelled = false;
    if (!source || source.size === 0) {
      sampleRef.current = new Uint8Array(0);
      return;
    }

    const loadAndDraw = async () => {
      let bytes: Uint8Array;
      if (source.kind === 'bytes') bytes = source.bytes;
      else if (source.size <= 65536) bytes = new Uint8Array(await source.file.arrayBuffer());
      else bytes = new Uint8Array(await source.file.slice(0, 65536).arrayBuffer());
      if (cancelled) return;

      sampleRef.current = bytes;
      const grid = computeGrid(bytes.length);
      gridRef.current = grid;

      const canvas = canvasRef.current;
      const ctx = canvas?.getContext('2d');
      if (!canvas || !ctx) return;

      canvas.width = grid.cols;
      canvas.height = grid.rows;
      ctx.clearRect(0, 0, grid.cols, grid.rows);

      const cells = grid.cols * grid.rows;
      for (let i = 0; i < cells; i++) {
        const idx = Math.min(bytes.length - 1, Math.floor((i / cells) * bytes.length));
        ctx.fillStyle = byteColor(bytes[idx]);
        ctx.fillRect(i % grid.cols, Math.floor(i / grid.cols), 1, 1);
      }
    };

    loadAndDraw();
    return () => {
      cancelled = true;
    };
  }, [source]);

  if (!source || source.size === 0) return null;

  const spanSize = Math.min(source.size, 65536);

  function resolvePointer(e: React.MouseEvent<HTMLCanvasElement>) {
    const canvas = canvasRef.current;
    const bytes = sampleRef.current;
    const { cols, rows } = gridRef.current;
    if (!canvas || bytes.length === 0) return null;
    const rect = canvas.getBoundingClientRect();
    const cx = Math.max(0, Math.min(cols - 1, Math.floor(((e.clientX - rect.left) / rect.width) * cols)));
    const cy = Math.max(0, Math.min(rows - 1, Math.floor(((e.clientY - rect.top) / rect.height) * rows)));
    const ratio = Math.min(0.999999, (cy * cols + cx) / Math.max(1, cols * rows));
    const offset = Math.min(bytes.length - 1, Math.floor(ratio * spanSize));
    return { offset, byte: bytes[offset] };
  }

  return (
    <div className="lab-panel rounded-lg p-4 space-y-2.5">
      <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
        <div className="flex items-center gap-3">
          <span className="text-[13px] font-medium text-[var(--text-primary)]">2D Byte Map</span>
          <span className="font-mono text-[11px] text-[var(--text-muted)]">
            0x00–0x{Math.max(0, spanSize - 1).toString(16)} ({formatBytes(spanSize)})
          </span>
        </div>
        <div className="font-mono text-[11px] text-[var(--accent)] min-h-[1rem]">
          {hoverInfo
            ? `0x${hoverInfo.offset.toString(16).padStart(4, '0')} · byte 0x${hoverInfo.byte.toString(16).padStart(2, '0')} (click to jump)`
            : <span className="text-[var(--text-muted)]">0x00: CARBON · ASCII: COPPER · CTRL: TITANIUM · HIGH/PACKED: VERMILION</span>}
        </div>
      </div>

      <canvas
        ref={canvasRef}
        onMouseMove={(e) => setHoverInfo(resolvePointer(e))}
        onMouseLeave={() => setHoverInfo(null)}
        onClick={(e) => {
          const hit = resolvePointer(e);
          if (hit) onJumpOffset?.(hit.offset);
        }}
        className="w-full h-28 rounded border border-[var(--border)] bg-[var(--bg-canvas)] cursor-crosshair block"
        style={{ imageRendering: 'pixelated' }}
        aria-label="Interactive 2D byte map"
      />
    </div>
  );
}
