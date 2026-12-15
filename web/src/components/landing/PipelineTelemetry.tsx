import React from 'react';
import { ArrowRight } from 'lucide-react';
import type { Locale } from '../../i18n/types';
import { formatBytes } from '../../lib/format';
import type { AutopsyReport } from '../../lib/types';
import { ByteStripCanvas } from '../ByteStripCanvas';

interface TelemetryProps {
  locale?: Locale;
  report: AutopsyReport | null;
  previewBytes: Uint8Array | null;
  inspectorHref: string;
  analyzingLabel: string;
  inspectLabel: string;
  compact?: boolean;
}

function hexRows(bytes: Uint8Array | null): string[] {
  if (!bytes || bytes.length === 0) return ['00 00 00 00', '00 00 00 00'];
  const rows: string[] = [];
  for (let r = 0; r < 2; r++) {
    const slice = Array.from(bytes.slice(r * 4, r * 4 + 4))
      .map((b) => b.toString(16).padStart(2, '0').toUpperCase())
      .join(' ');
    if (slice) rows.push(slice);
  }
  return rows;
}

export function PipelineTelemetry({
  locale = 'en',
  report,
  previewBytes,
  inspectorHref,
  analyzingLabel,
  inspectLabel,
  compact = false,
}: TelemetryProps) {
  const rows = hexRows(previewBytes);
  const count = report?.findings.length ?? 0;
  const findingsLabel =
    locale === 'tr' ? `${count} BULGU` : `${count} ${count === 1 ? 'FINDING' : 'FINDINGS'}`;

  return (
    <div
      className={`w-full h-full flex flex-col justify-between font-mono text-[#EDEAE4] overflow-hidden ${
        compact ? 'rounded-xl border border-[#3A3A38] bg-[#181817] shadow-[inset_0_1px_0_rgba(237,234,228,0.06)] p-4 gap-3' : 'p-1.5 sm:p-2 gap-1'
      }`}
    >
      {!report ? (
        <div className={`m-auto text-[#A8A59E] text-center ${compact ? 'text-xs' : 'text-[9px]'}`}>{analyzingLabel}</div>
      ) : (
        <>
          <div className={`grid grid-cols-2 divide-x divide-[#3A3A38]/70 flex-1 min-h-0 ${compact ? 'gap-3' : 'gap-1.5'}`}>
            <div className={`flex flex-col justify-between min-w-0 ${compact ? 'pr-2 gap-1.5' : 'pr-1'}`}>
              <div className={`${compact ? 'text-[11px]' : 'text-[7px] xl:text-[8px]'} text-[#C87D55] uppercase truncate`}>
                [{report.overview.detected_kind}/HDR]
              </div>
              <div className={`leading-tight ${compact ? 'space-y-1 text-xs' : 'space-y-0.5 text-[8px] xl:text-[9px]'}`}>
                <div className="flex justify-between gap-1">
                  <span className="text-[#787874]">{locale === 'tr' ? 'BOY' : 'SIZE'}</span>
                  <span className="truncate">{formatBytes(report.overview.size)}</span>
                </div>
                <div className="flex justify-between gap-1">
                  <span className="text-[#787874]">ENT</span>
                  <span>{report.entropy.overall.toFixed(2)}</span>
                </div>
              </div>
              <ByteStripCanvas windows={report.entropy.windows} bytes={previewBytes} height={compact ? 16 : 10} />
            </div>

            <div className={`flex flex-col justify-between min-w-0 ${compact ? 'pl-3 gap-1.5' : 'pl-1.5'}`}>
              <div className={`${compact ? 'text-[11px]' : 'text-[7px] xl:text-[8px]'} text-[#A8A59E] uppercase truncate`}>
                {locale === 'tr' ? 'HAM BAYT' : 'RAW BYTES'}
              </div>
              <div className={`${compact ? 'text-[11px] space-y-1' : 'text-[7.5px] xl:text-[8px] space-y-0.5'} leading-tight text-[#A8A59E]`}>
                {rows.map((line, i) => (
                  <div key={i} className="whitespace-nowrap tracking-tight">
                    {line}
                  </div>
                ))}
              </div>
              <div className={`${compact ? 'text-[11px]' : 'text-[7.5px] xl:text-[8px]'} text-[#E03C28] truncate`}>
                {findingsLabel}
              </div>
            </div>
          </div>

          <div className={`border-t border-[#3A3A38]/70 flex items-center justify-between gap-1 ${compact ? 'pt-2 text-xs' : 'pt-1 text-[7.5px] xl:text-[8.5px]'}`}>
            <span className="text-[#787874] truncate">{report.overview.sha256.slice(0, 10)}…</span>
            <a
              href={inspectorHref}
              className="inline-flex items-center gap-0.5 text-[#EDEAE4] hover:text-[#C87D55] transition-colors shrink-0 uppercase"
            >
              <span>{inspectLabel}</span>
              <ArrowRight className={compact ? 'w-3 h-3' : 'w-2.5 h-2.5'} />
            </a>
          </div>
        </>
      )}
    </div>
  );
}
