import { formatBytes } from './format';
import type { AutopsyReport } from './types';

export function formatReportMarkdown(report: AutopsyReport): string {
  const { overview, entropy, findings, iocs } = report;
  const lines: string[] = [
    `# Binray Autopsy Report${overview.file_name ? `: \`${overview.file_name}\`` : ''}`,
    '',
    '| Field | Value |',
    '| --- | --- |',
    `| Format | \`${overview.detected_kind}\` |`,
    `| Size | ${formatBytes(overview.size)} (${overview.size.toLocaleString()} B) |`,
    `| SHA-256 | \`${overview.sha256}\` |`,
    `| Overall Entropy | ${entropy.overall.toFixed(3)} bits/B |`,
    `| Findings | ${findings.length} |`,
    `| Extracted IOCs | ${iocs.length} |`,
  ];

  if (findings.length > 0) {
    lines.push('', '## Findings', '');
    for (const f of findings.slice(0, 30)) {
      const off = f.offset !== undefined ? ` (\`0x${f.offset.toString(16)}\`)` : '';
      lines.push(`- **[${f.severity.toUpperCase()}]** ${f.title}${off} — ${f.detail}`);
    }
  }

  if (iocs.length > 0) {
    lines.push('', '## Extracted IOCs (Top 25)', '');
    for (const ioc of iocs.slice(0, 25)) {
      lines.push(`- \`${ioc.kind}\` \`0x${ioc.offset.toString(16)}\`: \`${ioc.value}\``);
    }
  }

  return `${lines.join('\n')}\n`;
}
