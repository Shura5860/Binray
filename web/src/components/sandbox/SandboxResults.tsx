import React, { useState } from 'react';
import { FileEdit, FileMinus2, FilePlus2 } from 'lucide-react';
import type { UiDictionary } from '../../i18n/types';
import { formatBytes } from '../../lib/format';
import { copyText, emitToast } from '../../lib/toastBus';
import type { DetonateResponse } from '../../lib/sandboxApi';
import { FindingsPanel } from '../inspector/FindingsPanel';

type ResultTab = 'output' | 'cow' | 'net' | 'syscalls' | 'toml' | 'findings';

interface Props {
  result: DetonateResponse | null;
  liveStdout: string;
  liveStderr: string;
  busy: boolean;
  dict: UiDictionary;
}

export function SandboxResults({ result, liveStdout, liveStderr, busy, dict }: Props) {
  const [tab, setTab] = useState<ResultTab>('output');
  const [copiedToml, setCopiedToml] = useState(false);

  const dyn = result?.dynamic;
  const stdoutText = dyn ? dyn.stdout : liveStdout;
  const stderrText = dyn ? dyn.stderr : liveStderr;

  function copyToml() {
    if (!result) return;
    void copyText(result.sandbox_toml);
    setCopiedToml(true);
    emitToast('sandbox.toml copied');
    setTimeout(() => setCopiedToml(false), 1500);
  }

  function downloadToml() {
    if (!result) return;
    const blob = new Blob([result.sandbox_toml], { type: 'application/toml' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'sandbox.toml';
    a.click();
    URL.revokeObjectURL(url);
    emitToast('Downloaded sandbox.toml');
  }

  const tabs: Array<{ key: ResultTab; label: string }> = [
    { key: 'output', label: dict.sandboxTabOutput },
    { key: 'cow', label: `${dict.sandboxTabCow} (${dyn?.cow_diffs.length ?? 0})` },
    { key: 'net', label: `${dict.sandboxTabNet} (${dyn?.net_events.length ?? 0})` },
    { key: 'syscalls', label: `${dict.sandboxTabSyscalls} (${dyn?.syscalls.length ?? 0})` },
    { key: 'toml', label: dict.sandboxTabToml },
    { key: 'findings', label: `${dict.sandboxTabFindings} (${result?.report.findings.length ?? 0})` },
  ];

  return (
    <div className="flex-1 flex flex-col gap-3">
      {dyn && (
        <div className="border border-[var(--border-subtle)] bg-[var(--bg-subtle)]/50 rounded p-2.5 flex flex-wrap items-center justify-between gap-2 text-xs font-mono">
          <div className="flex flex-wrap items-center gap-3">
            <span>exit: <strong>{dyn.exit_code}</strong>{dyn.timed_out ? ' (TIMEOUT)' : ''}</span>
            <span>time: <strong>{dyn.duration_ms} ms</strong></span>
            <span>RAM: <strong>{formatBytes(dyn.peak_ram_kb * 1024)}</strong></span>
          </div>
          <div className="flex flex-wrap items-center gap-1 text-[10px]">
            <span className="px-1.5 py-0.5 border border-[var(--border)] rounded bg-[var(--bg-surface)]">
              Landlock {dyn.landlock_abi ? `v${dyn.landlock_abi}` : 'off'}
            </span>
            <span className="px-1.5 py-0.5 border border-[var(--border)] rounded bg-[var(--bg-surface)]">
              Seccomp {dyn.seccomp_bpf_insns}B
            </span>
            <span className="px-1.5 py-0.5 border border-[var(--border)] rounded bg-[var(--bg-surface)]">
              NS {dyn.namespaces_active ? 'on' : 'off'}
            </span>
          </div>
        </div>
      )}

      <div className="flex flex-nowrap overflow-x-auto border-b border-[var(--border)] gap-0.5">
        {tabs.map((t) => (
          <button
            key={t.key}
            type="button"
            disabled={!result && t.key !== 'output'}
            onClick={() => setTab(t.key)}
            className={`px-2 py-1.5 text-[11px] font-mono whitespace-nowrap border-b-2 -mb-px transition-colors disabled:opacity-40 cursor-pointer shrink-0 ${
              tab === t.key
                ? 'border-[var(--accent)] text-[var(--accent)]'
                : 'border-transparent text-[var(--text-secondary)] hover:text-[var(--text-primary)]'
            }`}
          >
            {t.label}
          </button>
        ))}
      </div>

      {tab === 'output' && (
        <div className="flex-1 flex flex-col gap-2">
          {!stdoutText && !stderrText ? (
            <div className="flex-1 border border-[var(--border-subtle)] bg-[var(--bg-canvas)] rounded p-3 min-h-[260px] text-xs font-mono text-[var(--text-muted)]">
              {busy ? '$ rsb run --cow --preset ... (streaming)' : `$ ${dict.sandboxReadyLabel} · ${dict.sandboxNoStdout}`}
            </div>
          ) : (
            <>
              {stdoutText && (
                <pre className="border border-[var(--border-subtle)] bg-[var(--bg-canvas)] rounded p-3 min-h-[160px] text-xs font-mono overflow-x-auto whitespace-pre-wrap">
                  {stdoutText}
                </pre>
              )}
              {stderrText && (
                <pre
                  className="border border-[var(--sev-high)] rounded p-3 text-xs font-mono overflow-x-auto whitespace-pre-wrap"
                  style={{ color: 'var(--sev-high)', backgroundColor: 'var(--sev-high-bg)' }}
                >
                  {stderrText}
                </pre>
              )}
            </>
          )}
        </div>
      )}

      {tab === 'cow' && dyn && (
        dyn.cow_diffs.length === 0 ? (
          <div className="border border-[var(--border-subtle)] bg-[var(--bg-canvas)] rounded px-3 py-4 text-xs text-[var(--text-muted)]">{dict.sandboxNoCow}</div>
        ) : (
          <div className="border border-[var(--border-subtle)] bg-[var(--bg-canvas)] rounded overflow-x-auto">
            <table className="w-full text-xs font-mono">
              <thead>
                <tr className="border-b border-[var(--border)] bg-[var(--bg-subtle)] text-[var(--text-secondary)] text-left">
                  <th className="px-3 py-1.5 w-24">Action</th>
                  <th className="px-3 py-1.5">Path</th>
                  <th className="px-3 py-1.5 text-right w-24">Size</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--border-subtle)]">
                {dyn.cow_diffs.map((d, i) => {
                  const act = d.action.toLowerCase();
                  const Icon = act.includes('del') || act.includes('rem') ? FileMinus2 : act.includes('mod') ? FileEdit : FilePlus2;
                  return (
                    <tr key={`${d.path}-${i}`}>
                      <td className="px-3 py-1.5 uppercase text-[var(--accent-hover)]">
                        <span className="inline-flex items-center gap-1.5"><Icon className="w-3.5 h-3.5" />{d.action}</span>
                      </td>
                      <td className="px-3 py-1.5 break-all">{d.path}</td>
                      <td className="px-3 py-1.5 text-right">{formatBytes(d.size_bytes)}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )
      )}

      {tab === 'net' && dyn && (
        dyn.net_events.length === 0 ? (
          <div className="border border-[var(--border-subtle)] bg-[var(--bg-canvas)] rounded px-3 py-4 text-xs text-[var(--text-muted)]">{dict.sandboxNoNet}</div>
        ) : (
          <div className="border border-[var(--border-subtle)] bg-[var(--bg-canvas)] rounded overflow-x-auto">
            <table className="w-full text-xs font-mono">
              <thead>
                <tr className="border-b border-[var(--border)] bg-[var(--bg-subtle)] text-[var(--text-secondary)] text-left">
                  <th className="px-3 py-1.5 w-28">Kind</th>
                  <th className="px-3 py-1.5">Target</th>
                  <th className="px-3 py-1.5 text-right w-16">Port</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--border-subtle)]">
                {dyn.net_events.map((ev, i) => (
                  <tr key={`${ev.target}-${i}`}>
                    <td className="px-3 py-1.5 text-[var(--text-secondary)]">{ev.kind}</td>
                    <td className="px-3 py-1.5 break-all">{ev.target}</td>
                    <td className="px-3 py-1.5 text-right">{ev.port ?? '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )
      )}

      {tab === 'syscalls' && dyn && (
        dyn.syscalls.length === 0 ? (
          <div className="border border-[var(--border-subtle)] bg-[var(--bg-canvas)] rounded px-3 py-4 text-xs text-[var(--text-muted)]">{dict.sandboxNoSyscalls}</div>
        ) : (
          <div className="border border-[var(--border-subtle)] bg-[var(--bg-canvas)] rounded p-3 flex flex-wrap gap-1.5">
            {dyn.syscalls.map((sc, i) => (
              <span key={`${sc}-${i}`} className="px-2 py-0.5 text-xs font-mono border border-[var(--border-subtle)] bg-[var(--bg-subtle)] rounded">
                {sc}
              </span>
            ))}
          </div>
        )
      )}

      {tab === 'toml' && result && (
        <div className="space-y-2">
          <div className="flex items-center gap-2">
            <button type="button" onClick={copyToml} className="px-2.5 py-1 text-xs font-mono border border-[var(--border)] rounded bg-[var(--bg-subtle)] hover:bg-[var(--bg-hover)] cursor-pointer">
              {copiedToml ? dict.copied : dict.sandboxCopyToml}
            </button>
            <button type="button" onClick={downloadToml} className="px-2.5 py-1 text-xs font-mono border border-[var(--accent)] rounded bg-[var(--accent-soft)] text-[var(--accent)] cursor-pointer">
              {dict.sandboxDownloadToml}
            </button>
          </div>
          <pre className="border border-[var(--border-subtle)] bg-[var(--bg-canvas)] rounded p-3 text-xs font-mono overflow-x-auto">
            {result.sandbox_toml}
          </pre>
        </div>
      )}

      {tab === 'findings' && result && <FindingsPanel findings={result.report.findings} dict={dict} />}
    </div>
  );
}
