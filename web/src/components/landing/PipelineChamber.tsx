import React, { useRef, useState } from 'react';
import { Loader2 } from 'lucide-react';
import { ChamberWaveform } from './ChamberWaveform';

interface Props {
  label: string;
  analyzingLabel: string;
  busy: boolean;
  progress: { bytesRead: number; totalBytes: number } | null;
  previewBytes?: Uint8Array | null;
  onFile: (file: File) => void;
  compact?: boolean;
}

export function PipelineChamber({
  label,
  analyzingLabel,
  busy,
  progress,
  previewBytes,
  onFile,
  compact = false,
}: Props) {
  const inputRef = useRef<HTMLInputElement>(null);
  const [dragging, setDragging] = useState(false);

  const pct =
    progress && progress.totalBytes > 0
      ? Math.min(100, Math.round((progress.bytesRead / progress.totalBytes) * 100))
      : 0;

  return (
    <div
      role="button"
      tabIndex={0}
      title={label}
      onClick={() => !busy && inputRef.current?.click()}
      onKeyDown={(e) => {
        if ((e.key === 'Enter' || e.key === ' ') && !busy) {
          e.preventDefault();
          inputRef.current?.click();
        }
      }}
      onDragOver={(e) => {
        e.preventDefault();
        setDragging(true);
      }}
      onDragLeave={() => setDragging(false)}
      onDrop={(e) => {
        e.preventDefault();
        setDragging(false);
        const file = e.dataTransfer.files?.[0];
        if (file) onFile(file);
      }}
      className={`relative w-full h-full overflow-hidden cursor-pointer select-none flex flex-col items-center justify-center text-center transition-colors ${
        compact
          ? 'rounded-xl border border-[#3A3A38] bg-gradient-to-b from-[#1d1d1b] to-[#141413] shadow-[inset_0_1px_0_rgba(237,234,228,0.1)] py-6 px-5'
          : 'px-2 py-1'
      } ${dragging ? 'bg-[var(--accent-soft)]' : 'hover:bg-[var(--copper-soft)]/25'}`}
    >
      {compact && (
        <>
          <span aria-hidden="true" className="pointer-events-none absolute inset-y-3 left-0 w-[3px] rounded-r bg-gradient-to-b from-[#C87D55]/30 via-[#C87D55] to-[#C87D55]/30" />
          <span aria-hidden="true" className="pointer-events-none absolute inset-y-3 right-0 w-[3px] rounded-l bg-gradient-to-b from-[#C87D55]/30 via-[#C87D55] to-[#C87D55]/30" />
        </>
      )}
      {/* Subtle inner reticle corners inside glass chamber */}
      <span aria-hidden="true" className="pointer-events-none absolute top-2 left-2.5 w-2 h-2 border-t border-l border-[#EDEAE4]/40" />
      <span aria-hidden="true" className="pointer-events-none absolute top-2 right-2.5 w-2 h-2 border-t border-r border-[#EDEAE4]/40" />
      <span aria-hidden="true" className="pointer-events-none absolute bottom-2 left-2.5 w-2 h-2 border-b border-l border-[#EDEAE4]/40" />
      <span aria-hidden="true" className="pointer-events-none absolute bottom-2 right-2.5 w-2 h-2 border-b border-r border-[#EDEAE4]/40" />

      <ChamberWaveform busy={busy} dragging={dragging} bytes={previewBytes} />

      <input
        ref={inputRef}
        type="file"
        className="hidden"
        onChange={(e) => {
          const file = e.target.files?.[0];
          if (file) onFile(file);
          e.target.value = '';
        }}
      />

      <div className="relative z-10 flex flex-col items-center gap-1.5">
        {busy ? (
          <Loader2 className="w-4 h-4 text-[var(--accent)] animate-spin" />
        ) : (
          <svg width="20" height="20" viewBox="0 0 24 24" fill="none" aria-hidden="true">
            <circle cx="12" cy="12" r="8" stroke="#EDEAE4" strokeOpacity="0.85" strokeWidth="1" />
            <path d="M12 1V6M12 18V23M1 12H6M18 12H23" stroke="#EDEAE4" strokeOpacity="0.85" strokeWidth="1.2" />
            <circle cx="12" cy="12" r="1.8" fill="#E03C28" />
          </svg>
        )}

        <div
          className={`font-mono font-semibold tracking-[0.12em] uppercase leading-tight text-[#EDEAE4] drop-shadow-[0_1px_2px_rgba(0,0,0,0.9)] ${
            compact ? 'text-[11px] max-w-[260px]' : 'text-[9px] xl:text-[10px] max-w-[180px]'
          }`}
        >
          {busy ? `${analyzingLabel}${progress ? ` ${pct}%` : ''}` : label}
        </div>
      </div>

      {busy && (
        <div className="absolute bottom-1 inset-x-4 h-0.5 bg-black/60 overflow-hidden">
          <div className="h-full bg-[var(--accent)] transition-all duration-150" style={{ width: `${Math.max(pct, 12)}%` }} />
        </div>
      )}
    </div>
  );
}
