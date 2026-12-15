use binray_core::{AnalyzerRegistry, FileKind, Severity, StreamConfig};
use binray_net::register_net_analyzers;

fn eth_ipv4_l4(src_ip: [u8; 4], dst_ip: [u8; 4], proto: u8, l4_payload: &[u8]) -> Vec<u8> {
    let mut frame = vec![0u8; 14];
    frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes()); // IPv4

    let total_len = (20 + l4_payload.len()) as u16;
    let mut ip = vec![0u8; 20];
    ip[0] = 0x45; // v4, IHL=5
    ip[2..4].copy_from_slice(&total_len.to_be_bytes());
    ip[8] = 64; // TTL
    ip[9] = proto;
    ip[12..16].copy_from_slice(&src_ip);
    ip[16..20].copy_from_slice(&dst_ip);

    frame.extend_from_slice(&ip);
    frame.extend_from_slice(l4_payload);
    frame
}

fn eth_ipv4_udp(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = (8 + payload.len()) as u16;
    let mut udp = Vec::with_capacity(8 + payload.len());
    udp.extend_from_slice(&src_port.to_be_bytes());
    udp.extend_from_slice(&dst_port.to_be_bytes());
    udp.extend_from_slice(&udp_len.to_be_bytes());
    udp.extend_from_slice(&0u16.to_be_bytes());
    udp.extend_from_slice(payload);
    eth_ipv4_l4(src_ip, dst_ip, 17, &udp)
}

fn eth_ipv4_tcp(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let mut tcp = vec![0u8; 20];
    tcp[0..2].copy_from_slice(&src_port.to_be_bytes());
    tcp[2..4].copy_from_slice(&dst_port.to_be_bytes());
    tcp[12] = 0x50; // 20-byte header
    tcp.extend_from_slice(payload);
    eth_ipv4_l4(src_ip, dst_ip, 6, &tcp)
}

fn encode_dns_name(out: &mut Vec<u8>, name: &str) {
    for label in name.split('.') {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
}

fn build_dns_query(qname: &str) -> Vec<u8> {
    let mut dns = vec![
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    encode_dns_name(&mut dns, qname);
    dns.extend_from_slice(&1u16.to_be_bytes()); // A
    dns.extend_from_slice(&1u16.to_be_bytes()); // IN
    dns
}

fn build_dns_response_a(qname: &str, ip: [u8; 4]) -> Vec<u8> {
    let mut dns = vec![
        0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
    ];
    encode_dns_name(&mut dns, qname);
    dns.extend_from_slice(&1u16.to_be_bytes()); // A
    dns.extend_from_slice(&1u16.to_be_bytes()); // IN
    dns.extend_from_slice(&[0xC0, 0x0C]); // compression ptr to offset 12
    dns.extend_from_slice(&1u16.to_be_bytes()); // A
    dns.extend_from_slice(&1u16.to_be_bytes()); // IN
    dns.extend_from_slice(&60u32.to_be_bytes()); // TTL
    dns.extend_from_slice(&4u16.to_be_bytes()); // RDLEN
    dns.extend_from_slice(&ip);
    dns
}

fn build_tls_client_hello(sni: &str) -> Vec<u8> {
    let mut sni_ext = Vec::new();
    let entry_len = (3 + sni.len()) as u16;
    sni_ext.extend_from_slice(&entry_len.to_be_bytes());
    sni_ext.push(0); // host_name
    sni_ext.extend_from_slice(&(sni.len() as u16).to_be_bytes());
    sni_ext.extend_from_slice(sni.as_bytes());

    let mut exts = Vec::new();
    // 0x0000 SNI
    exts.extend_from_slice(&0x0000u16.to_be_bytes());
    exts.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
    exts.extend_from_slice(&sni_ext);
    // 0x000A supported_groups: x25519 (29)
    exts.extend_from_slice(&0x000Au16.to_be_bytes());
    exts.extend_from_slice(&4u16.to_be_bytes());
    exts.extend_from_slice(&2u16.to_be_bytes());
    exts.extend_from_slice(&29u16.to_be_bytes());
    // 0x000B ec_point_formats: uncompressed (0)
    exts.extend_from_slice(&0x000Bu16.to_be_bytes());
    exts.extend_from_slice(&2u16.to_be_bytes());
    exts.push(1);
    exts.push(0);
    // 0x002B supported_versions: TLS 1.3 (0x0304)
    exts.extend_from_slice(&0x002Bu16.to_be_bytes());
    exts.extend_from_slice(&3u16.to_be_bytes());
    exts.push(2);
    exts.extend_from_slice(&0x0304u16.to_be_bytes());

    let mut hello = Vec::new();
    hello.extend_from_slice(&0x0303u16.to_be_bytes()); // TLS 1.2 legacy
    hello.extend_from_slice(&[0xAA; 32]); // random
    hello.push(0); // session_id len
    hello.extend_from_slice(&4u16.to_be_bytes()); // cipher suites len
    hello.extend_from_slice(&0x1A1Au16.to_be_bytes()); // GREASE
    hello.extend_from_slice(&0x1301u16.to_be_bytes()); // TLS_AES_128_GCM_SHA256
    hello.push(1); // compression len
    hello.push(0); // null compression
    hello.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    hello.extend_from_slice(&exts);

    let hs_len = hello.len() as u32;
    let mut record = Vec::new();
    record.push(0x16); // Handshake
    record.extend_from_slice(&0x0301u16.to_be_bytes());
    record.extend_from_slice(&((4 + hello.len()) as u16).to_be_bytes());
    record.push(0x01); // ClientHello
    record.push(((hs_len >> 16) & 0xFF) as u8);
    record.push(((hs_len >> 8) & 0xFF) as u8);
    record.push((hs_len & 0xFF) as u8);
    record.extend_from_slice(&hello);
    record
}

fn push_pcap_packet(pcap: &mut Vec<u8>, frame: &[u8]) {
    pcap.extend_from_slice(&1700000000u32.to_le_bytes());
    pcap.extend_from_slice(&0u32.to_le_bytes());
    pcap.extend_from_slice(&(frame.len() as u32).to_le_bytes());
    pcap.extend_from_slice(&(frame.len() as u32).to_le_bytes());
    pcap.extend_from_slice(frame);
}

#[test]
fn pcap_analyzer_extracts_dns_tls_sni_and_flows() {
    let mut pcap = Vec::new();
    pcap.extend_from_slice(&[0xD4, 0xC3, 0xB2, 0xA1]); // LE magic
    pcap.extend_from_slice(&2u16.to_le_bytes());
    pcap.extend_from_slice(&4u16.to_le_bytes());
    pcap.extend_from_slice(&0i32.to_le_bytes());
    pcap.extend_from_slice(&0u32.to_le_bytes());
    pcap.extend_from_slice(&65535u32.to_le_bytes());
    pcap.extend_from_slice(&1u32.to_le_bytes()); // DLT_EN10MB

    let long_domain = format!("{}.tunnel.example.test", "a".repeat(55));
    let dns_frame = eth_ipv4_udp(
        [10, 0, 0, 2],
        [8, 8, 8, 8],
        53000,
        53,
        &build_dns_query(&long_domain),
    );
    let tls_443 = eth_ipv4_tcp(
        [10, 0, 0, 2],
        [1, 1, 1, 1],
        51000,
        443,
        &build_tls_client_hello("api.binray.test"),
    );
    let tls_4444 = eth_ipv4_tcp(
        [10, 0, 0, 2],
        [198, 51, 100, 9],
        51001,
        4444,
        &build_tls_client_hello("c2.binray.test"),
    );

    push_pcap_packet(&mut pcap, &dns_frame);
    push_pcap_packet(&mut pcap, &tls_443);
    push_pcap_packet(&mut pcap, &tls_4444);

    let mut registry = AnalyzerRegistry::new();
    register_net_analyzers(&mut registry);

    let report = registry.analyze_bytes(
        &pcap,
        Some("trace.pcap".to_string()),
        StreamConfig::default(),
    );
    assert_eq!(report.overview.detected_kind, FileKind::Pcap);

    let details = &report.format_details["pcap"];
    assert_eq!(details["total_packets"], 3);
    assert_eq!(details["dns_records"][0]["query_name"], long_domain);
    assert_eq!(details["tls_sessions"][0]["sni"], "api.binray.test");
    assert_eq!(details["tls_sessions"][0]["tls_version"], "TLS 1.3");
    assert_eq!(
        details["tls_sessions"][0]["ja3_string"],
        "771,4865,0-10-11-43,29,0"
    );

    assert!(report
        .findings
        .iter()
        .any(|f| f.id == "net.suspicious_dns" && f.severity == Severity::Medium));
    assert!(report
        .findings
        .iter()
        .any(|f| f.id == "net.unusual_tls_port"));
    assert!(report
        .findings
        .iter()
        .any(|f| f.id == "net.tls_sni_summary"));
}

#[test]
fn pcapng_analyzer_parses_shb_idb_and_epb() {
    let mut ng = Vec::new();
    // SHB (28 bytes)
    ng.extend_from_slice(&0x0A0D_0D0Au32.to_le_bytes());
    ng.extend_from_slice(&28u32.to_le_bytes());
    ng.extend_from_slice(&0x1A2B_3C4Du32.to_le_bytes());
    ng.extend_from_slice(&1u16.to_le_bytes());
    ng.extend_from_slice(&0u16.to_le_bytes());
    ng.extend_from_slice(&(-1i64).to_le_bytes());
    ng.extend_from_slice(&28u32.to_le_bytes());

    // IDB (20 bytes, Ethernet)
    ng.extend_from_slice(&1u32.to_le_bytes());
    ng.extend_from_slice(&20u32.to_le_bytes());
    ng.extend_from_slice(&1u16.to_le_bytes()); // DLT_EN10MB
    ng.extend_from_slice(&0u16.to_le_bytes());
    ng.extend_from_slice(&65535u32.to_le_bytes());
    ng.extend_from_slice(&20u32.to_le_bytes());

    let dns_resp = eth_ipv4_udp(
        [8, 8, 8, 8],
        [10, 0, 0, 2],
        53,
        53000,
        &build_dns_response_a("example.com", [93, 184, 216, 34]),
    );
    let http_req = eth_ipv4_tcp(
        [10, 0, 0, 2],
        [93, 184, 216, 34],
        52000,
        80,
        b"GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n",
    );

    for frame in [&dns_resp, &http_req] {
        let pad = (4 - (frame.len() % 4)) % 4;
        let total_len = (32 + frame.len() + pad) as u32;
        ng.extend_from_slice(&6u32.to_le_bytes()); // EPB
        ng.extend_from_slice(&total_len.to_le_bytes());
        ng.extend_from_slice(&0u32.to_le_bytes()); // iface 0
        ng.extend_from_slice(&0u32.to_le_bytes()); // ts high
        ng.extend_from_slice(&0u32.to_le_bytes()); // ts low
        ng.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        ng.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        ng.extend_from_slice(frame);
        ng.extend_from_slice(&vec![0u8; pad]);
        ng.extend_from_slice(&total_len.to_le_bytes());
    }

    let mut registry = AnalyzerRegistry::new();
    register_net_analyzers(&mut registry);

    let report = registry.analyze_bytes(
        &ng,
        Some("trace.pcapng".to_string()),
        StreamConfig::default(),
    );
    assert_eq!(report.overview.detected_kind, FileKind::PcapNg);

    let details = &report.format_details["pcapng"];
    assert_eq!(details["total_packets"], 2);
    assert_eq!(details["dns_records"][0]["is_response"], true);
    assert_eq!(details["dns_records"][0]["answers"][0], "93.184.216.34");
    assert!(report.findings.iter().any(|f| f.id == "net.cleartext_http"));
}

#[test]
fn malformed_pcap_and_pcapng_degrade_gracefully_in_registry() {
    let mut registry = AnalyzerRegistry::new();
    register_net_analyzers(&mut registry);

    let bad_pcap = registry.analyze_bytes(
        &[0xD4, 0xC3, 0xB2, 0xA1, 0x02, 0x00],
        None,
        StreamConfig::default(),
    );
    assert_eq!(bad_pcap.overview.detected_kind, FileKind::Pcap);
    assert_eq!(bad_pcap.overview.sha256.len(), 64);
    assert!(bad_pcap
        .findings
        .iter()
        .any(|f| f.id == "parser.error" && f.severity == Severity::Medium));

    let bad_ng = registry.analyze_bytes(
        b"\x0a\x0d\x0d\x0a\x1c\x00\x00\x00",
        None,
        StreamConfig::default(),
    );
    assert_eq!(bad_ng.overview.detected_kind, FileKind::PcapNg);
    assert!(bad_ng
        .findings
        .iter()
        .any(|f| f.id == "parser.error" && f.severity == Severity::Medium));
}

#[test]
fn big_endian_pcapng_parses_idb_and_epb_properly() {
    let mut ng = Vec::new();
    // BE SHB (28 bytes)
    ng.extend_from_slice(&0x0A0D_0D0Au32.to_be_bytes());
    ng.extend_from_slice(&28u32.to_be_bytes());
    ng.extend_from_slice(&0x1A2B_3C4Du32.to_be_bytes());
    ng.extend_from_slice(&1u16.to_be_bytes());
    ng.extend_from_slice(&0u16.to_be_bytes());
    ng.extend_from_slice(&(-1i64).to_be_bytes());
    ng.extend_from_slice(&28u32.to_be_bytes());

    // BE IDB (20 bytes, Ethernet)
    ng.extend_from_slice(&1u32.to_be_bytes());
    ng.extend_from_slice(&20u32.to_be_bytes());
    ng.extend_from_slice(&1u16.to_be_bytes());
    ng.extend_from_slice(&0u16.to_be_bytes());
    ng.extend_from_slice(&65535u32.to_be_bytes());
    ng.extend_from_slice(&20u32.to_be_bytes());

    let dns_frame = eth_ipv4_udp(
        [10, 0, 0, 2],
        [8, 8, 8, 8],
        53000,
        53,
        &build_dns_query("be.example.test"),
    );
    let pad = (4 - (dns_frame.len() % 4)) % 4;
    let total_len = (32 + dns_frame.len() + pad) as u32;
    ng.extend_from_slice(&6u32.to_be_bytes()); // EPB
    ng.extend_from_slice(&total_len.to_be_bytes());
    ng.extend_from_slice(&0u32.to_be_bytes());
    ng.extend_from_slice(&0u32.to_be_bytes());
    ng.extend_from_slice(&0u32.to_be_bytes());
    ng.extend_from_slice(&(dns_frame.len() as u32).to_be_bytes());
    ng.extend_from_slice(&(dns_frame.len() as u32).to_be_bytes());
    ng.extend_from_slice(&dns_frame);
    ng.extend_from_slice(&vec![0u8; pad]);
    ng.extend_from_slice(&total_len.to_be_bytes());

    let mut registry = AnalyzerRegistry::new();
    register_net_analyzers(&mut registry);

    let report =
        registry.analyze_bytes(&ng, Some("be.pcapng".to_string()), StreamConfig::default());
    assert_eq!(report.overview.detected_kind, FileKind::PcapNg);
    let details = &report.format_details["pcapng"];
    assert_eq!(details["total_packets"], 1);
    assert_eq!(details["dns_records"][0]["query_name"], "be.example.test");
}
