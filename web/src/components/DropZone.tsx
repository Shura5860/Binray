import React, { useRef, useState } from 'react';
import { FileCode2, Loader2, Upload } from 'lucide-react';
import type { SampleManifestEntry } from '../lib/types';
import { GlobalDropOverlay } from './GlobalDropOverlay';

interface Props {
  prompt: string;
  hint: string;
  selectLabel: string;
  trySamplesLabel: string;
  analyzingLabel: string;
  dropAnywhereLabel?: string;
  busy: boolean;
  progress: { bytesRead: number; totalBytes: number } | null;
  samples: SampleManifestEntry[];
  onFile: (file: File) => void;
  onSample: (sample: SampleManifestEntry) => void;
  accept?: string;
  embedded?: boolean;
}

export function DropZone({
  prompt,
  hint,
  selectLabel,
  trySamplesLabel,
  analyzingLabel,
  dropAnywhereLabel,
  busy,
  progress,
  samples,
  onFile,
  onSample,
  accept,
  embedded = false,
}: Props) {
  const inputRef = useRef<HTMLInputElement>(null);
  const [dragging, setDragging] = useState(false);

  const pct =
    progress && progress.totalBytes > 0
      ? Math.min(100, Math.round((progress.bytesRead / progress.totalBytes) * 100))
      : 0;

  return (
    <>
      {dropAnywhereLabel && <GlobalDropOverlay label={dropAnywhereLabel} onFile={onFile} />}

      <div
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
        className={`p-5 transition-colors flex flex-col justify-between h-full ${
          embedded ? '' : 'border border-[var(--border)] rounded-lg bg-[var(--bg-surface)]'
        } ${dragging ? 'bg-[var(--accent-soft)] border-[var(--accent)]' : ''}`}
      >
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div className="space-y-1">
            <p className="text-[14px] font-medium text-[var(--text-primary)]">{prompt}</p>
            <p className="text-[13px] text-[var(--text-secondary)]">{hint}</p>
          </div>

          <div className="shrink-0 flex items-center gap-3">
            {busy && progress && (
              <span className="text-xs font-mono text-[var(--accent)]">{pct}%</span>
            )}
            <input
              ref={inputRef}
              type="file"
              accept={accept}
              className="hidden"
              onChange={(e) => {
                const file = e.target.files?.[0];
                if (file) onFile(file);
                e.target.value = '';
              }}
            />
            <button
              type="button"
              disabled={busy}
              onClick={() => inputRef.current?.click()}
              className="inline-flex items-center gap-2 px-3.5 py-2 text-[13px] font-medium rounded-md bg-[var(--accent)] text-[var(--accent-fg)] hover:bg-[var(--accent-hover)] disabled:opacity-50 cursor-pointer transition-colors"
            >
              {busy ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Upload className="w-3.5 h-3.5" />}
              <span>{busy ? analyzingLabel : selectLabel}</span>
            </button>
          </div>
        </div>

        {busy && (
          <div className="mt-4">
            <div className="h-1 w-full bg-[var(--bg-subtle)] rounded overflow-hidden">
              <div
                className="h-full bg-[var(--accent)] transition-all duration-150"
                style={{ width: `${Math.max(pct, 8)}%` }}
              />
            </div>
          </div>
        )}

        {samples.length > 0 && (
          <div className="mt-5 pt-4 border-t border-[var(--border-subtle)] flex flex-wrap items-center gap-2">
            <span className="text-xs text-[var(--text-muted)] mr-1">{trySamplesLabel}</span>
            {samples.map((s) => (
              <button
                key={s.file_name}
                type="button"
                disabled={busy}
                onClick={() => onSample(s)}
                title={s.description}
                className="inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-mono border border-[var(--border)] rounded-md bg-[var(--bg-subtle)] text-[var(--text-secondary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-hover)] hover:border-[var(--border-strong)] disabled:opacity-50 cursor-pointer transition-colors"
              >
                <FileCode2 className="w-3 h-3 text-[var(--text-muted)]" />
                <span>{s.file_name}</span>
              </button>
            ))}
          </div>
        )}
      </div>
    </>
  );
}
