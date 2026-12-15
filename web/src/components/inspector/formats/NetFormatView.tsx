import React, { useMemo, useState } from 'react';
import { Copy } from 'lucide-react';
import { formatBytes } from '../../../lib/format';
import { copyText, emitToast } from '../../../lib/toastBus';
import { PcapTopology, type TopoEdge } from './PcapTopology';

interface DnsRecord {
  query_name: string;
  query_type: string;
  is_response: boolean;
  answers: string[];
  src_ip: string;
  dst_ip: string;
}

interface TlsSession {
  sni?: string;
  tls_version: string;
  ja3_string: string;
  src_ip: string;
  dst_ip: string;
  dst_port: number;
}

interface FlowRow {
  protocol: string;
  src_ip: string;
  src_port: number;
  dst_ip: string;
  dst_port: number;
  packets: number;
  bytes: number;
}

interface NetDetails {
  format: string;
  total_packets: number;
  total_bytes: number;
  link_types: string[];
  protocol_counts: Record<string, number>;
  dns_records: DnsRecord[];
  tls_sessions: TlsSession[];
  top_flows: FlowRow[];
  truncated: boolean;
}

export function NetFormatView({ details }: { details: Record<string, unknown> }) {
  const d = details as unknown as NetDetails;
  const [selected, setSelected] = useState<string | null>(null);
  const protocols = Object.entries(d.protocol_counts ?? {});

  const edges = useMemo<TopoEdge[]>(() => {
    const out: TopoEdge[] = [];
    for (const r of d.dns_records ?? []) {
      out.push({ src: r.src_ip, target: r.query_name, dst: `${r.dst_ip}:53` });
    }
    for (const s of d.tls_sessions ?? []) {
      out.push({ src: s.src_ip, target: s.sni ?? s.dst_ip, dst: `${s.dst_ip}:${s.dst_port}` });
    }
    if (out.length === 0) {
      for (const f of d.top_flows ?? []) {
        out.push({ src: f.src_ip, target: `${f.protocol} → ${f.dst_ip}`, dst: `${f.dst_ip}:${f.dst_port}` });
      }
    }
    return out;
  }, [d]);

  const dns = (d.dns_records ?? []).filter(
    (r) => !selected || r.src_ip === selected || r.query_name === selected || `${r.dst_ip}:53` === selected
  );
  const tls = (d.tls_sessions ?? []).filter(
    (s) => !selected || s.src_ip === selected || (s.sni ?? s.dst_ip) === selected || `${s.dst_ip}:${s.dst_port}` === selected
  );
  const flows = (d.top_flows ?? []).filter(
    (f) => !selected || f.src_ip === selected || `${f.dst_ip}:${f.dst_port}` === selected || f.dst_ip === selected
  );

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 lab-panel rounded p-3 text-xs font-mono">
        <div>
          <div className="text-[11px] text-[var(--text-muted)]">PACKETS</div>
          <div className="text-[var(--text-primary)]">{d.total_packets.toLocaleString()}</div>
        </div>
        <div>
          <div className="text-[11px] text-[var(--text-muted)]">CAPTURED</div>
          <div className="text-[var(--text-primary)]">{formatBytes(d.total_bytes)}</div>
        </div>
        <div>
          <div className="text-[11px] text-[var(--text-muted)]">LINK</div>
          <div className="text-[var(--text-primary)]">{(d.link_types ?? []).join(', ') || '—'}</div>
        </div>
        <div>
          <div className="text-[11px] text-[var(--text-muted)]">PROTOCOLS</div>
          <div className="text-[var(--text-primary)] truncate">
            {protocols.map(([k, v]) => `${k}:${v}`).join(' ') || '—'}
          </div>
        </div>
      </div>

      <PcapTopology edges={edges} selected={selected} onSelect={setSelected} />

      {dns.length > 0 && (
        <div className="lab-panel rounded overflow-x-auto">
          <table className="w-full text-xs font-mono">
            <thead>
              <tr className="border-b border-[var(--border)] bg-[var(--bg-subtle)] text-[var(--text-secondary)] text-left">
                <th className="px-3 py-1.5">DNS Query</th>
                <th className="px-3 py-1.5">Type</th>
                <th className="px-3 py-1.5">Endpoints</th>
                <th className="px-3 py-1.5">Answers</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--border-subtle)]">
              {dns.slice(0, 100).map((r, i) => (
                <tr key={`${r.query_name}-${i}`}>
                  <td className="px-3 py-1.5 text-[var(--text-primary)] break-all">{r.query_name}</td>
                  <td className="px-3 py-1.5">{r.query_type}</td>
                  <td className="px-3 py-1.5 text-[var(--text-muted)]">{r.src_ip} → {r.dst_ip}</td>
                  <td className="px-3 py-1.5 text-[var(--text-secondary)]">{r.answers.join(', ') || '—'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {tls.length > 0 && (
        <div className="lab-panel rounded overflow-x-auto">
          <table className="w-full text-xs font-mono">
            <thead>
              <tr className="border-b border-[var(--border)] bg-[var(--bg-subtle)] text-[var(--text-secondary)] text-left">
                <th className="px-3 py-1.5">TLS SNI</th>
                <th className="px-3 py-1.5">Version</th>
                <th className="px-3 py-1.5">Endpoints</th>
                <th className="px-3 py-1.5">JA3</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--border-subtle)]">
              {tls.slice(0, 100).map((s, i) => (
                <tr key={`${s.ja3_string}-${i}`} className="group">
                  <td className="px-3 py-1.5 text-[var(--text-primary)]">{s.sni ?? '(no SNI)'}</td>
                  <td className="px-3 py-1.5">{s.tls_version}</td>
                  <td className="px-3 py-1.5 text-[var(--text-muted)]">{s.src_ip} → {s.dst_ip}:{s.dst_port}</td>
                  <td className="px-3 py-1.5 text-[var(--text-secondary)]">
                    <span className="inline-flex items-center gap-1.5">
                      <span className="break-all">{s.ja3_string}</span>
                      <button
                        type="button"
                        aria-label="Copy JA3"
                        onClick={() => {
                          void copyText(s.ja3_string);
                          emitToast('Copied JA3 fingerprint');
                        }}
                        className="opacity-0 group-hover:opacity-100 p-0.5 rounded hover:bg-[var(--bg-hover)] cursor-pointer shrink-0"
                      >
                        <Copy className="w-3 h-3" />
                      </button>
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {flows.length > 0 && (
        <div className="lab-panel rounded overflow-x-auto">
          <table className="w-full text-xs font-mono">
            <thead>
              <tr className="border-b border-[var(--border)] bg-[var(--bg-subtle)] text-[var(--text-secondary)] text-left">
                <th className="px-3 py-1.5">Proto</th>
                <th className="px-3 py-1.5">Flow</th>
                <th className="px-3 py-1.5 text-right">Packets</th>
                <th className="px-3 py-1.5 text-right">Bytes</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--border-subtle)]">
              {flows.slice(0, 50).map((f, i) => (
                <tr key={i}>
                  <td className="px-3 py-1.5">{f.protocol}</td>
                  <td className="px-3 py-1.5 text-[var(--text-primary)]">
                    {f.src_ip}:{f.src_port} → {f.dst_ip}:{f.dst_port}
                  </td>
                  <td className="px-3 py-1.5 text-right">{f.packets}</td>
                  <td className="px-3 py-1.5 text-right">{formatBytes(f.bytes)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
