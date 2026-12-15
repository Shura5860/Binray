import React, { useRef } from 'react';
import type { UiDictionary } from '../../i18n/types';
import type { HealthResponse, NetworkMode, RuntimeKind } from '../../lib/sandboxApi';
import { SANDBOX_PRESETS, type SandboxPreset } from '../../lib/sandboxPresets';

interface Props {
  health: HealthResponse | null;
  runtime: RuntimeKind;
  networkMode: NetworkMode;
  maxBytes: number;
  dict: UiDictionary;
  onRuntimeChange: (r: RuntimeKind) => void;
  onNetworkModeChange: (m: NetworkMode) => void;
  onSelectPreset: (p: SandboxPreset) => void;
  onLoadFile: (file: File) => void;
}

export function SandboxStatusBar({
  health,
  maxBytes,
  dict,
}: {
  health: HealthResponse | null;
  maxBytes: number;
  dict: UiDictionary;
}) {
  const timeoutSec = Math.round((health?.limits.timeout_ms ?? 5000) / 1000);
  const memMb = health?.limits.memory_limit_mb ?? 128;

  return (
    <div className="lab-panel rounded px-3.5 py-2.5 flex flex-wrap items-center justify-between gap-2 text-xs font-mono">
      <div className="flex items-center gap-2">
        <span
          className="inline-flex items-center gap-2 px-2 py-0.5 rounded border"
          style={
            health
              ? { color: 'var(--sev-low)', backgroundColor: 'var(--sev-low-bg)', borderColor: 'var(--sev-low)' }
              : { color: 'var(--text-muted)', backgroundColor: 'var(--bg-subtle)', borderColor: 'var(--border)' }
          }
        >
          <span
            className="w-1.5 h-1.5 rounded-full"
            style={{ backgroundColor: health ? 'var(--sev-low)' : 'var(--text-muted)' }}
          />
          {health
            ? `${dict.sandboxGatewayOnline} (${health.workers_available} ${dict.sandboxWorkersFree})`
            : dict.sandboxGatewayOffline}
        </span>
      </div>

      <div className="flex flex-wrap items-center gap-1.5 text-[11px] text-[var(--text-secondary)]">
        <span className="px-2 py-0.5 border border-[var(--border)] rounded bg-[var(--bg-subtle)]">{timeoutSec}{dict.sandboxLimitTimeSuffix}</span>
        <span className="px-2 py-0.5 border border-[var(--border)] rounded bg-[var(--bg-subtle)]">{memMb} MB RAM</span>
        <span className="px-2 py-0.5 border border-[var(--border)] rounded bg-[var(--bg-subtle)]">{Math.round(maxBytes / 1024)} {dict.sandboxLimitScriptSuffix}</span>
        <span className="px-2 py-0.5 border border-[var(--border)] rounded bg-[var(--bg-subtle)]">CoW + Landlock</span>
      </div>
    </div>
  );
}

export function SandboxControls({
  runtime,
  networkMode,
  dict,
  onRuntimeChange,
  onNetworkModeChange,
  onSelectPreset,
  onLoadFile,
}: Omit<Props, 'health' | 'maxBytes'>) {
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  return (
    <div className="p-3 bg-[var(--bg-subtle)]/60 border-b border-[var(--border)] space-y-2">
      <div className="flex flex-wrap items-center gap-1.5 text-xs font-mono">
        <select
          id="sandbox-runtime"
          name="runtime"
          aria-label={dict.sandboxRuntimeLabel}
          value={runtime}
          onChange={(e) => onRuntimeChange(e.target.value as RuntimeKind)}
          className="px-2 py-1 border border-[var(--border)] rounded bg-[var(--bg-surface)] text-[var(--text-primary)]"
        >
          <option value="python">python</option>
          <option value="shell">shell</option>
          <option value="node">node</option>
        </select>
        <button
          type="button"
          onClick={() => onNetworkModeChange('strict_offline')}
          className={`px-2 py-1 border rounded text-[11px] cursor-pointer ${
            networkMode === 'strict_offline'
              ? 'border-[var(--accent)] bg-[var(--accent-soft)] text-[var(--accent)]'
              : 'border-[var(--border)] bg-[var(--bg-surface)] text-[var(--text-secondary)]'
          }`}
        >
          {dict.sandboxPresetOffline}
        </button>
        <button
          type="button"
          onClick={() => onNetworkModeChange('transparent_tap_sinkhole')}
          className={`px-2 py-1 border rounded text-[11px] cursor-pointer ${
            networkMode === 'transparent_tap_sinkhole'
              ? 'border-[var(--accent)] bg-[var(--accent-soft)] text-[var(--accent)]'
              : 'border-[var(--border)] bg-[var(--bg-surface)] text-[var(--text-secondary)]'
          }`}
        >
          {dict.sandboxPresetTap}
        </button>
      </div>

      <div className="flex flex-wrap items-center gap-1.5 text-[11px] font-mono">
        {SANDBOX_PRESETS.map((p) => (
          <button
            key={p.id}
            type="button"
            onClick={() => onSelectPreset(p)}
            className="px-2 py-0.5 border border-[var(--border)] rounded bg-[var(--bg-surface)] hover:border-[var(--accent)] text-[var(--text-secondary)] cursor-pointer"
          >
            {p.label}
          </button>
        ))}
        <button
          type="button"
          onClick={() => fileInputRef.current?.click()}
          className="px-2 py-0.5 border border-[var(--border)] rounded bg-[var(--bg-surface)] hover:border-[var(--accent)] text-[var(--accent)] cursor-pointer"
        >
          {dict.sandboxLoadFile}
        </button>
        <input
          ref={fileInputRef}
          id="sandbox-file-input"
          name="script_file"
          aria-label={dict.sandboxLoadFile}
          type="file"
          accept=".py,.sh,.bash,.js,.mjs,.txt"
          className="hidden"
          onChange={(e) => {
            const f = e.target.files?.[0];
            if (f) onLoadFile(f);
          }}
        />
      </div>
    </div>
  );
}
