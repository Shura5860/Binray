import React from 'react';
import { formatBytes } from '../../../lib/format';

interface SectionRow {
  name: string;
  offset: number;
  size: number;
  virtual_address: number;
  permissions: string;
  entropy: number;
}

interface ImportRow {
  library?: string;
  symbol: string;
}

interface BinaryDetails {
  format: string;
  skipped_full_parse?: boolean;
  size?: number;
  max_full_parse_bytes?: number;
  architecture?: string;
  bitness?: number;
  endianness?: string;
  entry_point?: number;
  security?: {
    nx_or_dep?: boolean;
    pie_or_aslr?: boolean;
    relro?: string;
    stack_canary?: boolean;
    high_entropy_sections: number;
    rwx_sections: number;
  };
  sections?: SectionRow[];
  imports?: ImportRow[];
  exports?: string[];
}

function pillStyle(good?: boolean) {
  if (good === true) return { color: 'var(--sev-low)', backgroundColor: 'var(--sev-low-bg)', borderColor: 'var(--sev-low)' };
  if (good === false) return { color: 'var(--sev-high)', backgroundColor: 'var(--sev-high-bg)', borderColor: 'var(--sev-high)' };
  return { color: 'var(--text-muted)', backgroundColor: 'var(--bg-subtle)', borderColor: 'var(--border)' };
}

function sectionColor(s: SectionRow): string {
  const perm = s.permissions.toUpperCase();
  if (perm.includes('W') && perm.includes('X')) return 'var(--sev-critical)';
  if (s.entropy >= 7.2) return 'var(--sev-high)';
  if (perm.includes('X')) return 'var(--accent)';
  return 'var(--sev-low)';
}

export function BinaryFormatView({
  details,
  onJumpOffset,
}: {
  details: Record<string, unknown>;
  onJumpOffset?: (offset: number) => void;
}) {
  const d = details as unknown as BinaryDetails;

  if (d.skipped_full_parse) {
    return (
      <div className="lab-panel rounded p-3 text-xs font-mono text-[var(--text-secondary)]">
        Full header parse skipped ({formatBytes(d.size ?? 0)} exceeds {formatBytes(d.max_full_parse_bytes ?? 0)} cap).
        Streaming hash, entropy, strings, and IOCs remain complete.
      </div>
    );
  }

  const sec = d.security;
  const sections = d.sections ?? [];
  const imports = d.imports ?? [];
  const exportsList = d.exports ?? [];
  const mapSections = sections.filter((s) => s.size > 0);
  const totalSecBytes = mapSections.reduce((acc, s) => acc + s.size, 0);

  return (
    <div className="space-y-4">
      <div className="lab-panel rounded p-3 flex flex-wrap items-center justify-between gap-3 text-xs font-mono">
        <div className="flex flex-wrap items-center gap-4">
          <span><span className="text-[var(--text-muted)]">ARCH </span>{d.architecture} ({d.bitness}-bit {d.endianness})</span>
          <span><span className="text-[var(--text-muted)]">ENTRY </span>{d.entry_point !== undefined ? `0x${d.entry_point.toString(16)}` : '—'}</span>
        </div>
        <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
          <span className="px-2 py-0.5 rounded border" style={pillStyle(sec?.nx_or_dep)}>NX {sec?.nx_or_dep === true ? 'ON' : sec?.nx_or_dep === false ? 'OFF' : 'N/A'}</span>
          <span className="px-2 py-0.5 rounded border" style={pillStyle(sec?.pie_or_aslr)}>PIE {sec?.pie_or_aslr === true ? 'ON' : sec?.pie_or_aslr === false ? 'OFF' : 'N/A'}</span>
          <span className="px-2 py-0.5 rounded border" style={pillStyle(sec?.stack_canary)}>CANARY {sec?.stack_canary === true ? 'ON' : sec?.stack_canary === false ? 'OFF' : 'N/A'}</span>
          <span className="px-2 py-0.5 rounded border" style={pillStyle(sec?.relro === 'full' ? true : sec?.relro === 'none' ? false : undefined)}>
            RELRO {(sec?.relro ?? 'n/a').toUpperCase()}
          </span>
          <span className="px-2 py-0.5 rounded border" style={pillStyle((sec?.rwx_sections ?? 0) === 0)}>
            RWX {sec?.rwx_sections ?? 0}
          </span>
        </div>
      </div>

      {totalSecBytes > 0 && (
        <div className="lab-panel rounded p-3 space-y-2">
          <div className="flex items-center justify-between text-[11px] font-mono text-[var(--text-muted)]">
            <span>SECTION MEMORY MAP ({mapSections.length})</span>
            <span>CODE: BLUE · DATA: TEAL · ≥7.2: AMBER · RWX: RED</span>
          </div>
          <div className="h-5 w-full rounded overflow-hidden flex border border-[var(--border)] bg-[var(--bg-subtle)]">
            {mapSections.map((s, i) => (
              <button
                key={`map-${s.name}-${i}`}
                type="button"
                onClick={() => onJumpOffset?.(s.offset)}
                title={`${s.name || '(unnamed)'} · ${formatBytes(s.size)} · ${s.permissions} · ent ${s.entropy.toFixed(2)}`}
                style={{ width: `${Math.max(2, (s.size / totalSecBytes) * 100)}%`, backgroundColor: sectionColor(s) }}
                className="h-full border-r border-[var(--bg-canvas)] last:border-r-0 opacity-85 hover:opacity-100 cursor-pointer flex items-center justify-center overflow-hidden"
              >
                <span className="text-[10px] font-mono font-medium text-white truncate px-1">{s.name}</span>
              </button>
            ))}
          </div>
        </div>
      )}

      {sections.length > 0 && (
        <div className="lab-panel rounded overflow-x-auto">
          <table className="w-full text-xs font-mono">
            <thead>
              <tr className="border-b border-[var(--border)] bg-[var(--bg-subtle)] text-[var(--text-secondary)] text-left">
                <th className="px-3 py-1.5">Section</th>
                <th className="px-3 py-1.5">Offset</th>
                <th className="px-3 py-1.5">VAddr</th>
                <th className="px-3 py-1.5">Size</th>
                <th className="px-3 py-1.5">Perm</th>
                <th className="px-3 py-1.5 text-right">Entropy</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--border-subtle)]">
              {sections.map((s, i) => (
                <tr key={`${s.name}-${i}`}>
                  <td className="px-3 py-1.5 text-[var(--text-primary)]">{s.name || '(unnamed)'}</td>
                  <td className="px-3 py-1.5">
                    {onJumpOffset ? (
                      <button type="button" onClick={() => onJumpOffset(s.offset)} className="text-[var(--accent)] hover:underline cursor-pointer">
                        0x{s.offset.toString(16)}
                      </button>
                    ) : `0x${s.offset.toString(16)}`}
                  </td>
                  <td className="px-3 py-1.5 text-[var(--text-muted)]">0x{s.virtual_address.toString(16)}</td>
                  <td className="px-3 py-1.5">{formatBytes(s.size)}</td>
                  <td className="px-3 py-1.5">{s.permissions}</td>
                  <td className="px-3 py-1.5 text-right">{s.entropy.toFixed(2)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {(imports.length > 0 || exportsList.length > 0) && (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          <div className="lab-panel rounded p-3">
            <div className="text-xs font-medium mb-2 text-[var(--text-primary)]">Imports ({imports.length})</div>
            <div className="max-h-56 overflow-y-auto text-xs font-mono space-y-1 text-[var(--text-secondary)]">
              {imports.slice(0, 150).map((imp, i) => (
                <div key={`${imp.symbol}-${i}`} className="truncate">
                  {imp.library ? <span className="text-[var(--text-muted)]">{imp.library}!</span> : null}
                  {imp.symbol}
                </div>
              ))}
            </div>
          </div>
          <div className="lab-panel rounded p-3">
            <div className="text-xs font-medium mb-2 text-[var(--text-primary)]">Exports ({exportsList.length})</div>
            <div className="max-h-56 overflow-y-auto text-xs font-mono space-y-1 text-[var(--text-secondary)]">
              {exportsList.slice(0, 150).map((exp, i) => (
                <div key={`${exp}-${i}`} className="truncate">{exp}</div>
              ))}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
