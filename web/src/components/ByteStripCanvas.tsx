import React, { useEffect, useRef } from 'react';
import type { EntropyWindow } from '../lib/types';

interface Props {
  windows: EntropyWindow[];
  bytes?: Uint8Array | null;
  height?: number;
}

export function ByteStripCanvas({ windows, bytes, height = 28 }: Props) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    const w = canvas.width;
    const h = canvas.height;
    ctx.clearRect(0, 0, w, h);

    if (bytes && bytes.length > 0) {
      const step = Math.max(1, bytes.length / w);
      for (let x = 0; x < w; x++) {
        const val = bytes[Math.min(bytes.length - 1, Math.floor(x * step))];
        if (val === 0) ctx.fillStyle = '#1c1c1a';
        else if (val >= 32 && val <= 126) ctx.fillStyle = '#C87D55';
        else if (val < 32) ctx.fillStyle = '#787874';
        else ctx.fillStyle = '#E03C28';
        ctx.fillRect(x, 0, 1, h);
      }
      return;
    }

    if (windows.length > 0) {
      const colW = w / windows.length;
      windows.forEach((win, idx) => {
        const ratio = Math.min(1, Math.max(0.08, win.entropy / 8));
        if (win.entropy >= 7.2) ctx.fillStyle = '#E03C28';
        else if (win.entropy >= 5.0) ctx.fillStyle = '#C87D55';
        else if (win.entropy >= 2.0) ctx.fillStyle = '#787874';
        else ctx.fillStyle = '#262624';
        const barH = Math.max(3, Math.round(ratio * h));
        ctx.fillRect(idx * colW, h - barH, Math.max(1, colW - 0.5), barH);
      });
    }
  }, [windows, bytes]);

  return (
    <canvas
      ref={canvasRef}
      width={360}
      height={height}
      className="w-full rounded border border-[var(--border-subtle)] bg-[var(--bg-canvas)] block"
      style={{ height: `${height}px` }}
      aria-label="2D byte structure strip"
    />
  );
}
