use std::collections::{BTreeMap, HashMap, HashSet};

use binray_core::{AnalysisError, ByteSource, Finding, FormatOutput, Severity};

use crate::model::{CaptureDetails, DnsRecord, FlowSummary, TlsSession};
use crate::parsers::{dns::parse_dns, packet::parse_frame, tls::parse_tls_client_hello};

const MAX_DNS_RECORDS: usize = 500;
const MAX_TLS_SESSIONS: usize = 500;
const MAX_FLOW_KEYS: usize = 4096;
const TOP_FLOWS_LIMIT: usize = 100;

#[derive(Hash, PartialEq, Eq)]
struct FlowKey {
    protocol: &'static str,
    src_ip: String,
    src_port: u16,
    dst_ip: String,
    dst_port: u16,
}

pub struct CaptureAccumulator {
    format: String,
    total_packets: u64,
    total_bytes: u64,
    link_types: Vec<String>,
    seen_link_types: HashSet<String>,
    protocol_counts: BTreeMap<String, u64>,
    dns_records: Vec<DnsRecord>,
    tls_sessions: Vec<TlsSession>,
    flows: HashMap<FlowKey, (u64, u64)>,
    seen_sni: HashSet<String>,
    flagged_dns_tunnel: usize,
    flagged_http: bool,
    flagged_tls_ports: HashSet<u16>,
    truncated: bool,
    findings: Vec<Finding>,
}

impl CaptureAccumulator {
    pub fn new(format: impl Into<String>) -> Self {
        Self {
            format: format.into(),
            total_packets: 0,
            total_bytes: 0,
            link_types: Vec::new(),
            seen_link_types: HashSet::new(),
            protocol_counts: BTreeMap::new(),
            dns_records: Vec::new(),
            tls_sessions: Vec::new(),
            flows: HashMap::new(),
            seen_sni: HashSet::new(),
            flagged_dns_tunnel: 0,
            flagged_http: false,
            flagged_tls_ports: HashSet::new(),
            truncated: false,
            findings: Vec::new(),
        }
    }

    pub fn record_link_type(&mut self, dlt: u32) {
        let name = link_type_name(dlt);
        if self.seen_link_types.insert(name.clone()) {
            self.link_types.push(name);
        }
    }

    pub fn observe_frame(&mut self, link_type: u32, frame: &[u8], orig_len: u64) {
        self.record_link_type(link_type);
        self.total_packets += 1;
        self.total_bytes = self.total_bytes.saturating_add(orig_len);

        let Some(pkt) = parse_frame(link_type, frame) else {
            *self.protocol_counts.entry("other".to_string()).or_insert(0) += 1;
            return;
        };

        *self
            .protocol_counts
            .entry(pkt.protocol.to_string())
            .or_insert(0) += 1;

        let key = FlowKey {
            protocol: pkt.protocol,
            src_ip: pkt.src_ip.clone(),
            src_port: pkt.src_port,
            dst_ip: pkt.dst_ip.clone(),
            dst_port: pkt.dst_port,
        };
        if let Some(entry) = self.flows.get_mut(&key) {
            entry.0 += 1;
            entry.1 = entry.1.saturating_add(orig_len);
        } else if self.flows.len() < MAX_FLOW_KEYS {
            self.flows.insert(key, (1, orig_len));
        } else {
            self.truncated = true;
        }

        if matches!(pkt.protocol, "udp" | "tcp") && (pkt.src_port == 53 || pkt.dst_port == 53) {
            if let Some(dns) = parse_dns(pkt.payload) {
                self.handle_dns(&pkt.src_ip, &pkt.dst_ip, dns);
            }
        }

        if pkt.protocol == "tcp" {
            if let Some(tls) = parse_tls_client_hello(pkt.payload) {
                self.handle_tls(&pkt.src_ip, &pkt.dst_ip, pkt.dst_port, tls);
            } else if !self.flagged_http && looks_like_cleartext_http(pkt.payload) {
                self.flagged_http = true;
                self.findings.push(Finding {
                    id: "net.cleartext_http".to_string(),
                    category: "network".to_string(),
                    severity: Severity::Low,
                    title: "Cleartext HTTP traffic observed".to_string(),
                    detail: format!(
                        "Unencrypted HTTP payload observed between {}:{} and {}:{}.",
                        pkt.src_ip, pkt.src_port, pkt.dst_ip, pkt.dst_port
                    ),
                    offset: None,
                    evidence: None,
                });
            }
        }
    }

    fn handle_dns(&mut self, src_ip: &str, dst_ip: &str, dns: crate::parsers::dns::ParsedDns) {
        let is_tunnel_suspect =
            dns.query_name.len() >= 75 || dns.query_name.split('.').any(|lbl| lbl.len() >= 45);
        if is_tunnel_suspect && self.flagged_dns_tunnel < 10 {
            self.flagged_dns_tunnel += 1;
            self.findings.push(Finding {
                id: "net.suspicious_dns".to_string(),
                category: "network".to_string(),
                severity: Severity::Medium,
                title: format!("Unusually long DNS query ({} chars)", dns.query_name.len()),
                detail: "Long DNS labels or domain names may indicate DNS tunneling or data exfiltration.".to_string(),
                offset: None,
                evidence: Some(dns.query_name.clone()),
            });
        }

        if self.dns_records.len() < MAX_DNS_RECORDS {
            self.dns_records.push(DnsRecord {
                query_name: dns.query_name,
                query_type: dns.query_type,
                is_response: dns.is_response,
                answers: dns.answers,
                src_ip: src_ip.to_string(),
                dst_ip: dst_ip.to_string(),
            });
        } else {
            self.truncated = true;
        }
    }

    fn handle_tls(
        &mut self,
        src_ip: &str,
        dst_ip: &str,
        dst_port: u16,
        tls: crate::parsers::tls::ParsedTls,
    ) {
        if let Some(sni) = &tls.sni {
            self.seen_sni.insert(sni.clone());
        }
        if !matches!(dst_port, 443 | 8443 | 465 | 993 | 995 | 853)
            && self.flagged_tls_ports.insert(dst_port)
        {
            self.findings.push(Finding {
                id: "net.unusual_tls_port".to_string(),
                category: "network".to_string(),
                severity: Severity::Low,
                title: format!("TLS handshake on non-standard port {dst_port}"),
                detail: format!("Observed TLS ClientHello targeting {dst_ip}:{dst_port}."),
                offset: None,
                evidence: tls.sni.clone(),
            });
        }
        if self.tls_sessions.len() < MAX_TLS_SESSIONS {
            self.tls_sessions.push(TlsSession {
                sni: tls.sni,
                tls_version: tls.tls_version,
                ja3_string: tls.ja3_string,
                src_ip: src_ip.to_string(),
                dst_ip: dst_ip.to_string(),
                dst_port,
            });
        } else {
            self.truncated = true;
        }
    }

    pub fn into_output(mut self) -> Result<FormatOutput, AnalysisError> {
        if !self.seen_sni.is_empty() {
            let mut snis: Vec<String> = self.seen_sni.into_iter().collect();
            snis.sort();
            let preview: Vec<&str> = snis.iter().take(20).map(String::as_str).collect();
            self.findings.push(Finding {
                id: "net.tls_sni_summary".to_string(),
                category: "network".to_string(),
                severity: Severity::Info,
                title: format!("{} unique TLS SNI host(s) observed", snis.len()),
                detail: preview.join(", "),
                offset: None,
                evidence: None,
            });
        }

        let mut top_flows: Vec<FlowSummary> = self
            .flows
            .into_iter()
            .map(|(k, (packets, bytes))| FlowSummary {
                protocol: k.protocol.to_string(),
                src_ip: k.src_ip,
                src_port: k.src_port,
                dst_ip: k.dst_ip,
                dst_port: k.dst_port,
                packets,
                bytes,
            })
            .collect();
        top_flows.sort_by(|a, b| {
            b.bytes
                .cmp(&a.bytes)
                .then_with(|| b.packets.cmp(&a.packets))
        });
        if top_flows.len() > TOP_FLOWS_LIMIT {
            top_flows.truncate(TOP_FLOWS_LIMIT);
            self.truncated = true;
        }

        let details = CaptureDetails {
            format: self.format,
            total_packets: self.total_packets,
            total_bytes: self.total_bytes,
            link_types: self.link_types,
            protocol_counts: self.protocol_counts,
            dns_records: self.dns_records,
            tls_sessions: self.tls_sessions,
            top_flows,
            truncated: self.truncated,
        };
        let serialized = serde_json::to_value(&details)
            .map_err(|e| AnalysisError::new(format!("failed to serialize capture details: {e}")))?;

        Ok(FormatOutput {
            findings: self.findings,
            details: serialized,
        })
    }
}

pub fn link_type_name(dlt: u32) -> String {
    match dlt {
        0 => "null_loopback".to_string(),
        1 => "ethernet".to_string(),
        101 => "raw_ip".to_string(),
        113 => "linux_sll".to_string(),
        276 => "linux_sll2".to_string(),
        _ => format!("dlt_{dlt}"),
    }
}

pub fn read_up_to(
    source: &dyn ByteSource,
    offset: u64,
    buf: &mut [u8],
) -> Result<usize, AnalysisError> {
    let mut filled = 0usize;
    while filled < buf.len() {
        let n = source.read_at(offset + filled as u64, &mut buf[filled..])?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    Ok(filled)
}

fn looks_like_cleartext_http(payload: &[u8]) -> bool {
    const PREFIXES: &[&[u8]] = &[
        b"GET ",
        b"POST ",
        b"PUT ",
        b"HEAD ",
        b"DELETE ",
        b"OPTIONS ",
        b"HTTP/1.",
    ];
    PREFIXES.iter().any(|p| payload.starts_with(p))
}
