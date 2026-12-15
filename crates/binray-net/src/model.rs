use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

pub use crate::accumulator::{link_type_name, read_up_to, CaptureAccumulator};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsRecord {
    pub query_name: String,
    pub query_type: String,
    pub is_response: bool,
    pub answers: Vec<String>,
    pub src_ip: String,
    pub dst_ip: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsSession {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
    pub tls_version: String,
    pub ja3_string: String,
    pub src_ip: String,
    pub dst_ip: String,
    pub dst_port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowSummary {
    pub protocol: String,
    pub src_ip: String,
    pub src_port: u16,
    pub dst_ip: String,
    pub dst_port: u16,
    pub packets: u64,
    pub bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureDetails {
    pub format: String,
    pub total_packets: u64,
    pub total_bytes: u64,
    pub link_types: Vec<String>,
    pub protocol_counts: BTreeMap<String, u64>,
    pub dns_records: Vec<DnsRecord>,
    pub tls_sessions: Vec<TlsSession>,
    pub top_flows: Vec<FlowSummary>,
    pub truncated: bool,
}
