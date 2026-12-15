import React, { useEffect, useRef } from 'react';

interface Props {
  busy: boolean;
  dragging: boolean;
  bytes?: Uint8Array | null;
}

export function ChamberWaveform({ busy, dragging, bytes }: Props) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    const reducedMotion =
      typeof window !== 'undefined' &&
      window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;

    let raf = 0;
    let phase = 0;

    const draw = () => {
      const w = canvas.width;
      const h = canvas.height;
      const mid = h / 2;
      ctx.clearRect(0, 0, w, h);

      // Soft central copper/vermilion optical beam glow
      const beam = ctx.createLinearGradient(0, 0, w, 0);
      beam.addColorStop(0, 'rgba(200, 125, 85, 0)');
      beam.addColorStop(0.18, 'rgba(200, 125, 85, 0.28)');
      beam.addColorStop(0.5, dragging || busy ? 'rgba(224, 60, 40, 0.55)' : 'rgba(237, 234, 228, 0.42)');
      beam.addColorStop(0.82, 'rgba(200, 125, 85, 0.28)');
      beam.addColorStop(1, 'rgba(200, 125, 85, 0)');
      ctx.fillStyle = beam;
      ctx.fillRect(0, mid - 1, w, 2);

      // Reactive optical waveform driven by real sample bytes when available
      const len = bytes?.length ?? 0;
      const speed = reducedMotion ? 0 : busy || dragging ? 0.14 : 0.045;
      phase += speed;

      ctx.beginPath();
      for (let x = 0; x < w; x += 2) {
        const norm = x / w;
        const env = Math.sin(norm * Math.PI);
        const sample = len > 0 ? bytes![(Math.floor(norm * len) + Math.floor(phase * 12)) % len] / 255 : 0.5;
        const amp = (busy || dragging ? 16 : 9) * env * (0.4 + sample * 0.9);
        const y = mid + Math.sin(norm * 26 + phase) * amp * Math.cos(norm * 7 - phase * 0.6);
        if (x === 0) ctx.moveTo(x, y);
        else ctx.lineTo(x, y);
      }
      ctx.strokeStyle = busy || dragging ? 'rgba(224, 60, 40, 0.85)' : 'rgba(200, 125, 85, 0.72)';
      ctx.lineWidth = 1.25;
      ctx.stroke();

      // Secondary bone-white harmonic trace
      ctx.beginPath();
      for (let x = 0; x < w; x += 3) {
        const norm = x / w;
        const env = Math.sin(norm * Math.PI);
        const y = mid + Math.cos(norm * 34 - phase * 1.4) * (busy ? 10 : 5) * env;
        if (x === 0) ctx.moveTo(x, y);
        else ctx.lineTo(x, y);
      }
      ctx.strokeStyle = 'rgba(237, 234, 228, 0.35)';
      ctx.lineWidth = 0.85;
      ctx.stroke();

      if (!reducedMotion) {
        raf = window.requestAnimationFrame(draw);
      }
    };

    if (reducedMotion) {
      draw();
      return undefined;
    }
    raf = window.requestAnimationFrame(draw);
    return () => window.cancelAnimationFrame(raf);
  }, [busy, dragging, bytes]);

  return (
    <canvas
      ref={canvasRef}
      width={260}
      height={110}
      aria-hidden="true"
      className="pointer-events-none absolute inset-0 w-full h-full opacity-90"
    />
  );
}
