import type { AutopsyReport } from './types';

export type RuntimeKind = 'python' | 'node' | 'shell';
export type NetworkMode = 'strict_offline' | 'transparent_tap_sinkhole';

export interface HealthResponse {
  status: string;
  workers_available: number;
  limits: {
    max_script_bytes: number;
    timeout_ms: number;
    memory_limit_mb: number;
    pids_max: number;
    rate_limit_per_hour: number;
  };
}

export interface DetonateRequest {
  runtime: RuntimeKind;
  script: string;
  file_name?: string;
  network_mode: NetworkMode;
  turnstile_token?: string;
}

export interface CowFileDiff {
  action: string;
  path: string;
  size_bytes: number;
}

export interface CapturedNetEvent {
  kind: string;
  target: string;
  port?: number;
}

export interface DynamicTelemetry {
  exit_code: number;
  timed_out: boolean;
  duration_ms: number;
  peak_ram_kb: number;
  stdout: string;
  stderr: string;
  cow_diffs: CowFileDiff[];
  net_events: CapturedNetEvent[];
  syscalls: string[];
  landlock_abi?: number | null;
  seccomp_bpf_insns: number;
  namespaces_active: boolean;
  cgroup_active: boolean;
}

export interface DetonateResponse {
  report: AutopsyReport;
  dynamic: DynamicTelemetry;
  sandbox_toml: string;
}

export interface SandboxStreamCallbacks {
  onPhase?: (phase: 'started' | 'static_ready') => void;
  onStdout?: (chunk: string) => void;
  onStderr?: (chunk: string) => void;
  onComplete: (res: DetonateResponse) => void;
}

export function getApiBase(): string {
  const raw = import.meta.env.PUBLIC_SANDBOX_API_URL ?? '';
  return raw.replace(/\/+$/, '');
}

export function getTurnstileSiteKey(): string {
  return import.meta.env.PUBLIC_TURNSTILE_SITE_KEY ?? '';
}

export async function fetchGatewayHealth(signal?: AbortSignal): Promise<HealthResponse | null> {
  try {
    const res = await fetch(`${getApiBase()}/health`, { signal });
    if (!res.ok) return null;
    return (await res.json()) as HealthResponse;
  } catch {
    return null;
  }
}

export async function detonateStream(
  req: DetonateRequest,
  callbacks: SandboxStreamCallbacks,
  signal?: AbortSignal
): Promise<void> {
  const res = await fetch(`${getApiBase()}/api/v1/detonate/stream`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Accept: 'text/event-stream',
    },
    body: JSON.stringify(req),
    signal,
  });

  if (!res.ok) {
    let msg = `HTTP ${res.status}`;
    try {
      const body = (await res.json()) as { error?: string };
      if (body.error) msg = body.error;
    } catch {}
    const retryAfter = res.headers.get('retry-after');
    if (retryAfter) msg = `${msg} (Retry-After: ${retryAfter}s)`;
    throw new Error(msg);
  }

  const reader = res.body?.getReader();
  if (!reader) throw new Error('ReadableStream not available');

  const decoder = new TextDecoder();
  let buffer = '';

  const dispatchBlock = (block: string) => {
    let eventName = 'message';
    const dataLines: string[] = [];
    for (const rawLine of block.split(/\r?\n/)) {
      if (rawLine.startsWith('event:')) eventName = rawLine.slice(6).trim();
      else if (rawLine.startsWith('data:')) dataLines.push(rawLine.slice(5).trimStart());
    }
    if (dataLines.length === 0) return;
    const payload = JSON.parse(dataLines.join('\n')) as Record<string, unknown>;

    if (eventName === 'started' || eventName === 'static_ready') {
      callbacks.onPhase?.(eventName);
    } else if (eventName === 'stdout') {
      callbacks.onStdout?.(String(payload.chunk ?? ''));
    } else if (eventName === 'stderr') {
      callbacks.onStderr?.(String(payload.chunk ?? ''));
    } else if (eventName === 'complete') {
      callbacks.onComplete(payload as unknown as DetonateResponse);
    } else if (eventName === 'error') {
      throw new Error(String(payload.error ?? 'Sandbox execution failed'));
    }
  };

  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    buffer += decoder.decode(value, { stream: true });
    let sepIdx: number;
    while ((sepIdx = buffer.search(/\r?\n\r?\n/)) !== -1) {
      const block = buffer.slice(0, sepIdx);
      const sepMatch = buffer.slice(sepIdx).match(/^\r?\n\r?\n/);
      buffer = buffer.slice(sepIdx + (sepMatch ? sepMatch[0].length : 2));
      if (block.trim()) dispatchBlock(block);
    }
  }
  if (buffer.trim()) dispatchBlock(buffer);
}
