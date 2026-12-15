import React, { useCallback, useEffect, useRef, useState } from 'react';
import { en } from '../../i18n/en';
import { tr } from '../../i18n/tr';
import type { Locale } from '../../i18n/types';
import {
  detonateStream,
  fetchGatewayHealth,
  getTurnstileSiteKey,
  type DetonateResponse,
  type HealthResponse,
  type NetworkMode,
  type RuntimeKind,
} from '../../lib/sandboxApi';
import { SANDBOX_PRESETS } from '../../lib/sandboxPresets';
import { buildDemoDetonateResponse } from '../../lib/sandboxSampleReport';
import { ErrorBoundary } from '../shell/ErrorBoundary';
import { SandboxStatusBar } from './SandboxControls';
import { SandboxEditor } from './SandboxEditor';
import { SandboxResults } from './SandboxResults';

type Stage = 'idle' | 'started' | 'static_ready' | 'complete' | 'error';

function inferRuntime(name: string): RuntimeKind | null {
  const lower = name.toLowerCase();
  if (lower.endsWith('.py')) return 'python';
  if (lower.endsWith('.sh') || lower.endsWith('.bash')) return 'shell';
  if (lower.endsWith('.js') || lower.endsWith('.mjs')) return 'node';
  return null;
}

const STAGES: Array<{ key: Stage; label: string }> = [
  { key: 'started', label: 'Allocate' },
  { key: 'static_ready', label: 'Static Scan' },
  { key: 'complete', label: 'Execute & Diff' },
];

export function SandboxWorkspace({ locale }: { locale: Locale }) {
  const dict = locale === 'tr' ? tr : en;
  const siteKey = getTurnstileSiteKey();

  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [runtime, setRuntime] = useState<RuntimeKind>(SANDBOX_PRESETS[0].runtime);
  const [networkMode, setNetworkMode] = useState<NetworkMode>('strict_offline');
  const [fileName, setFileName] = useState<string>(SANDBOX_PRESETS[0].fileName);
  const [script, setScript] = useState<string>(SANDBOX_PRESETS[0].code);
  const [turnstileToken, setTurnstileToken] = useState<string | null>(null);
  const [resetNonce, setResetNonce] = useState(0);

  const [busy, setBusy] = useState(false);
  const [stage, setStage] = useState<Stage>('idle');
  const [liveStdout, setLiveStdout] = useState('');
  const [liveStderr, setLiveStderr] = useState('');
  const [result, setResult] = useState<DetonateResponse | null>(null);
  const [error, setError] = useState<string | null>(null);

  const abortRef = useRef<AbortController | null>(null);

  useEffect(() => {
    const ac = new AbortController();
    fetchGatewayHealth(ac.signal).then(setHealth);
    return () => ac.abort();
  }, []);

  const handleToken = useCallback((tok: string | null) => setTurnstileToken(tok), []);
  const maxBytes = health?.limits.max_script_bytes ?? 65536;

  async function loadFile(file: File) {
    if (file.size > maxBytes) {
      setError(dict.sandboxFileTooLarge);
      return;
    }
    setError(null);
    setScript(await file.text());
    setFileName(file.name);
    const inferred = inferRuntime(file.name);
    if (inferred) setRuntime(inferred);
  }

  async function runSandbox() {
    setBusy(true);
    setError(null);
    setResult(null);
    setLiveStdout('');
    setLiveStderr('');
    setStage('started');

    const ac = new AbortController();
    abortRef.current = ac;
    try {
      await detonateStream(
        {
          runtime,
          script,
          file_name: fileName || undefined,
          network_mode: networkMode,
          turnstile_token: turnstileToken ?? undefined,
        },
        {
          onPhase: (p) => setStage(p),
          onStdout: (c) => setLiveStdout((prev) => prev + c),
          onStderr: (c) => setLiveStderr((prev) => prev + c),
          onComplete: (res) => {
            setResult(res);
            setStage('complete');
          },
        },
        ac.signal
      );
    } catch (e) {
      if ((e as Error).name !== 'AbortError') {
        setError(e instanceof Error ? e.message : String(e));
        setStage('error');
      } else {
        setStage('idle');
      }
    } finally {
      abortRef.current = null;
      setBusy(false);
      if (siteKey) setResetNonce((n) => n + 1);
    }
  }

  const stageRank = stage === 'started' ? 1 : stage === 'static_ready' ? 2 : stage === 'complete' ? 3 : 0;

  function loadDemoAutopsy() {
    setError(null);
    setLiveStdout('');
    setLiveStderr('');
    setResult(buildDemoDetonateResponse());
    setStage('complete');
  }

  return (
    <ErrorBoundary label="SANDBOX WORKSPACE FAULT">
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex-1 min-w-[260px]">
          <SandboxStatusBar health={health} maxBytes={maxBytes} dict={dict} />
        </div>
        <button
          type="button"
          onClick={loadDemoAutopsy}
          className="px-3 py-2 text-xs font-mono border border-[var(--border-strong)] rounded bg-[var(--bg-surface)] text-[var(--copper)] hover:border-[var(--copper)] hover:text-[var(--text-primary)] cursor-pointer transition-colors shrink-0"
        >
          {locale === 'tr' ? 'Örnek Otopsi Raporu' : 'Demo Report'}
        </button>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-stretch">
        <SandboxEditor
          fileName={fileName}
          script={script}
          runtime={runtime}
          networkMode={networkMode}
          stage={stage}
          busy={busy}
          siteKey={siteKey}
          turnstileToken={turnstileToken}
          resetNonce={resetNonce}
          dict={dict}
          onRuntimeChange={setRuntime}
          onNetworkModeChange={setNetworkMode}
          onSelectPreset={(p) => {
            setRuntime(p.runtime);
            setFileName(p.fileName);
            setScript(p.code);
          }}
          onLoadFile={loadFile}
          onScriptChange={setScript}
          onToken={handleToken}
          onRun={runSandbox}
          onCancel={() => abortRef.current?.abort()}
        />

        <div className="lg:col-span-6 border border-[var(--border)] bg-[var(--bg-surface)] rounded-lg p-3.5 flex flex-col gap-3">
          <div className="grid grid-cols-3 divide-x divide-[var(--border)] border border-[var(--border)] rounded-md overflow-hidden text-xs font-medium">
            {STAGES.map((st, idx) => {
              const active = stageRank >= idx + 1;
              return (
                <div
                  key={st.key}
                  className={`px-2.5 py-1.5 text-center transition-colors ${
                    active
                      ? 'bg-[var(--accent-soft)] text-[var(--accent)]'
                      : 'bg-[var(--bg-canvas)] text-[var(--text-muted)]'
                  }`}
                >
                  {st.label}
                </div>
              );
            })}
          </div>

          {error && (
            <div
              className="border border-[var(--sev-critical)] rounded px-3 py-2.5 text-xs font-mono"
              style={{ color: 'var(--sev-critical)', backgroundColor: 'var(--sev-critical-bg)' }}
            >
              {error}
            </div>
          )}

          <SandboxResults result={result} liveStdout={liveStdout} liveStderr={liveStderr} busy={busy} dict={dict} />
        </div>
      </div>
    </div>
    </ErrorBoundary>
  );
}
