import React, { Suspense, lazy, useEffect, useState } from 'react';
import { Play, Square } from 'lucide-react';
import type { UiDictionary } from '../../i18n/types';
import type { NetworkMode, RuntimeKind } from '../../lib/sandboxApi';
import type { SandboxPreset } from '../../lib/sandboxPresets';
import { SandboxControls } from './SandboxControls';
import { TurnstileWidget } from './TurnstileWidget';

const CodeEditorPane = lazy(() => import('./CodeEditorPane'));

interface Props {
  fileName: string;
  script: string;
  runtime: RuntimeKind;
  networkMode: NetworkMode;
  stage: string;
  busy: boolean;
  siteKey: string;
  turnstileToken: string | null;
  resetNonce: number;
  dict: UiDictionary;
  onRuntimeChange: (r: RuntimeKind) => void;
  onNetworkModeChange: (m: NetworkMode) => void;
  onSelectPreset: (p: SandboxPreset) => void;
  onLoadFile: (file: File) => void;
  onScriptChange: (code: string) => void;
  onToken: (tok: string | null) => void;
  onRun: () => void;
  onCancel: () => void;
}

export function SandboxEditor({
  fileName,
  script,
  runtime,
  networkMode,
  stage,
  busy,
  siteKey,
  turnstileToken,
  resetNonce,
  dict,
  onRuntimeChange,
  onNetworkModeChange,
  onSelectPreset,
  onLoadFile,
  onScriptChange,
  onToken,
  onRun,
  onCancel,
}: Props) {
  const [isDark, setIsDark] = useState(true);

  useEffect(() => {
    const sync = () => setIsDark(document.documentElement.getAttribute('data-theme') !== 'light');
    sync();
    const obs = new MutationObserver(sync);
    obs.observe(document.documentElement, { attributes: true, attributeFilter: ['data-theme'] });
    return () => obs.disconnect();
  }, []);

  const canRun = Boolean(script.trim()) && (!siteKey || Boolean(turnstileToken));

  return (
    <div className="lg:col-span-6 lab-panel rounded overflow-hidden flex flex-col">
      <div className="px-3 py-2 border-b border-[var(--border)] bg-[var(--bg-subtle)] flex items-center justify-between text-xs font-mono">
        <span className="text-[var(--text-primary)]">{fileName}</span>
        <span className="text-[var(--text-muted)]">{new Blob([script]).size} B · Ctrl+Enter</span>
      </div>

      <SandboxControls
        runtime={runtime}
        networkMode={networkMode}
        dict={dict}
        onRuntimeChange={onRuntimeChange}
        onNetworkModeChange={onNetworkModeChange}
        onSelectPreset={onSelectPreset}
        onLoadFile={onLoadFile}
      />

      <div
        className="border-b border-[var(--border-subtle)] text-xs"
        onDragOver={(e) => e.preventDefault()}
        onDrop={(e) => {
          e.preventDefault();
          const f = e.dataTransfer.files?.[0];
          if (f) onLoadFile(f);
        }}
        onKeyDown={(e) => {
          if ((e.metaKey || e.ctrlKey) && e.key === 'Enter' && !busy && canRun) {
            e.preventDefault();
            onRun();
          }
        }}
      >
        <Suspense fallback={<div className="h-[288px] bg-[var(--bg-canvas)] flex items-center justify-center font-mono text-xs text-[var(--text-muted)]">Loading editor…</div>}>
          <CodeEditorPane value={script} runtime={runtime} isDark={isDark} onChange={onScriptChange} />
        </Suspense>
      </div>

      <div className="p-3 space-y-2.5 mt-auto">
        {siteKey && <TurnstileWidget siteKey={siteKey} resetNonce={resetNonce} onToken={onToken} />}
        <p className="font-mono text-[10px] text-[var(--text-muted)] leading-snug">
          {dict.sandboxServerNotice}
        </p>
        <div className="flex items-center justify-between gap-2">
          <span className="text-[11px] font-mono text-[var(--text-muted)]">
            {stage === 'idle' ? dict.sandboxReadyLabel : stage}
          </span>
          {busy ? (
            <button
              type="button"
              onClick={onCancel}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-mono border border-[var(--sev-critical)] rounded text-[var(--sev-critical)] cursor-pointer"
            >
              <Square className="w-3 h-3" />
              <span>{dict.sandboxCancelBtn}</span>
            </button>
          ) : (
            <button
              type="button"
              disabled={!canRun}
              onClick={onRun}
              className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-mono font-medium rounded bg-[var(--accent)] hover:bg-[var(--accent-hover)] text-[var(--accent-fg)] disabled:opacity-40 cursor-pointer"
            >
              <Play className="w-3 h-3" />
              <span>{dict.sandboxRunBtn}</span>
            </button>
          )}
        </div>
      </div>
    </div>
  );
}
