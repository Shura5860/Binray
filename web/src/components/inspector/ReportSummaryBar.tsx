import React, { useRef, useState } from 'react';
import { Check, Copy, Download, FileText, Upload } from 'lucide-react';
import { formatBytes } from '../../lib/format';
import { formatReportMarkdown } from '../../lib/markdownReport';
import { copyText, emitToast } from '../../lib/toastBus';
import type { AutopsyReport, SampleManifestEntry } from '../../lib/types';
import type { UiDictionary } from '../../i18n/types';

interface Props {
  report: AutopsyReport;
  dict: UiDictionary;
  onFile?: (file: File) => void;
  accept?: string;
  samples?: SampleManifestEntry[];
  onSample?: (sample: SampleManifestEntry) => void;
  busy?: boolean;
}

export function ReportSummaryBar({ report, dict, onFile, accept, samples, onSample, busy }: Props) {
  const inputRef = useRef<HTMLInputElement>(null);
  const [copiedSha, setCopiedSha] = useState(false);
  const [copiedMd, setCopiedMd] = useState(false);

  function downloadJson() {
    const blob = new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    const base = report.overview.file_name ?? report.overview.sha256.slice(0, 12);
    a.href = url;
    a.download = `${base}.autopsy.json`;
    a.click();
    URL.revokeObjectURL(url);
    emitToast(dict.downloadedJsonMsg);
  }

  function copySha() {
    void copyText(report.overview.sha256);
    setCopiedSha(true);
    emitToast(dict.copiedShaMsg);
    setTimeout(() => setCopiedSha(false), 3000);
  }

  function copyMarkdown() {
    void copyText(formatReportMarkdown(report));
    setCopiedMd(true);
    emitToast(dict.copiedMarkdownMsg);
    setTimeout(() => setCopiedMd(false), 3000);
  }

  return (
    <div className="border border-[var(--border)] rounded-lg bg-[var(--bg-surface)] px-4 py-3 flex flex-wrap items-center justify-between gap-4">
      <div className="flex flex-wrap items-center gap-x-6 gap-y-2 text-xs min-w-0">
        <div className="min-w-0">
          <div className="text-[11px] text-[var(--text-muted)]">{dict.overviewKind}</div>
          <div className="font-mono font-medium uppercase text-[var(--text-primary)] truncate">
            {report.overview.file_name ? `${report.overview.file_name} · ` : ''}
            <span className="text-[var(--accent)]">{report.overview.detected_kind}</span>
          </div>
        </div>
        <div>
          <div className="text-[11px] text-[var(--text-muted)]">{dict.overviewSize}</div>
          <div className="font-mono text-[var(--text-primary)]">{formatBytes(report.overview.size)}</div>
        </div>
        <div>
          <div className="text-[11px] text-[var(--text-muted)]">{dict.overviewEntropy}</div>
          <div className="font-mono text-[var(--text-primary)]">{report.entropy.overall.toFixed(2)} bits/B</div>
        </div>
        <div>
          <div className="text-[11px] text-[var(--text-muted)]">{dict.overviewSha256}</div>
          <button
            type="button"
            onClick={copySha}
            title={report.overview.sha256}
            className="inline-flex items-center gap-1 font-mono text-[var(--text-secondary)] hover:text-[var(--text-primary)] cursor-pointer"
          >
            <span>{report.overview.sha256.slice(0, 12)}…</span>
            {copiedSha ? <Check className="w-3 h-3 text-[var(--sev-low)]" /> : <Copy className="w-3 h-3" />}
          </button>
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-2 shrink-0">
        {onFile && (
          <>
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
              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium border border-[var(--border)] rounded-md bg-[var(--bg-subtle)] text-[var(--text-primary)] hover:bg-[var(--bg-hover)] disabled:opacity-50 cursor-pointer transition-colors"
            >
              <Upload className="w-3.5 h-3.5 text-[var(--text-muted)]" />
              <span>{dict.selectFile}</span>
            </button>
          </>
        )}

        {samples && samples.length > 0 && onSample && (
          <select
            aria-label={dict.trySamples}
            disabled={busy}
            value={samples.some((s) => s.file_name === report.overview.file_name) ? report.overview.file_name! : ''}
            onChange={(e) => {
              const hit = samples.find((s) => s.file_name === e.target.value);
              if (hit) onSample(hit);
            }}
            className="px-2.5 py-1.5 text-xs font-mono border border-[var(--border)] rounded-md bg-[var(--bg-subtle)] text-[var(--text-secondary)] hover:text-[var(--text-primary)] cursor-pointer"
          >
            <option value="" disabled>
              {dict.trySamples}
            </option>
            {samples.map((s) => (
              <option key={s.file_name} value={s.file_name}>
                {s.file_name}
              </option>
            ))}
          </select>
        )}

        <button
          type="button"
          onClick={copyMarkdown}
          className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium border border-[var(--border)] rounded-md bg-[var(--bg-subtle)] text-[var(--text-secondary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-hover)] cursor-pointer transition-colors"
        >
          {copiedMd ? <Check className="w-3.5 h-3.5 text-[var(--sev-low)]" /> : <FileText className="w-3.5 h-3.5" />}
          <span>{copiedMd ? dict.copied : dict.copyMarkdown}</span>
        </button>

        <button
          type="button"
          onClick={downloadJson}
          className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium rounded-md bg-[var(--accent)] text-[var(--accent-fg)] hover:bg-[var(--accent-hover)] cursor-pointer transition-colors"
        >
          <Download className="w-3.5 h-3.5" />
          <span>{dict.downloadJson}</span>
        </button>
      </div>
    </div>
  );
}
