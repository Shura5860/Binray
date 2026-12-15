import type { Severity } from './types';

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  const units = ['KB', 'MB', 'GB', 'TB'];
  let val = bytes / 1024;
  let idx = 0;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx += 1;
  }
  return `${val.toFixed(val >= 100 ? 0 : 1)} ${units[idx]}`;
}

export function severityStyle(sev: Severity): { color: string; backgroundColor: string } {
  switch (sev) {
    case 'critical':
      return { color: 'var(--sev-critical)', backgroundColor: 'var(--sev-critical-bg)' };
    case 'high':
      return { color: 'var(--sev-high)', backgroundColor: 'var(--sev-high-bg)' };
    case 'medium':
      return { color: 'var(--sev-medium)', backgroundColor: 'var(--sev-medium-bg)' };
    case 'low':
      return { color: 'var(--sev-low)', backgroundColor: 'var(--sev-low-bg)' };
    default:
      return { color: 'var(--sev-info)', backgroundColor: 'var(--sev-info-bg)' };
  }
}
