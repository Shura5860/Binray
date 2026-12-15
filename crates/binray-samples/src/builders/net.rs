#[must_use]
pub fn build_sample_pcap() -> Vec<u8> {
    let mut pcap = Vec::new();
    pcap.extend_from_slice(&[0xD4, 0xC3, 0xB2, 0xA1]);
    pcap.extend_from_slice(&2u16.to_le_bytes());
    pcap.extend_from_slice(&4u16.to_le_bytes());
    pcap.extend_from_slice(&0i32.to_le_bytes());
    pcap.extend_from_slice(&0u32.to_le_bytes());
    pcap.extend_from_slice(&65535u32.to_le_bytes());
    pcap.extend_from_slice(&1u32.to_le_bytes());

    let tunnel_domain = format!("{}.tunnel.sample.invalid", "a".repeat(55));
    let dns_q = eth_ipv4_udp(
        [10, 0, 2, 15],
        [8, 8, 8, 8],
        53000,
        53,
        &build_dns_query(&tunnel_domain),
    );
    let tls_443 = eth_ipv4_tcp(
        [10, 0, 2, 15],
        [93, 184, 216, 34],
        51000,
        443,
        &build_tls_client_hello("api.binray.dev"),
    );
    let tls_4444 = eth_ipv4_tcp(
        [10, 0, 2, 15],
        [198, 51, 100, 9],
        51001,
        4444,
        &build_tls_client_hello("beacon.sample.invalid"),
    );
    let http_80 = eth_ipv4_tcp(
        [10, 0, 2, 15],
        [93, 184, 216, 34],
        51002,
        80,
        b"GET /sample.txt HTTP/1.1\r\nHost: sample.binray.dev\r\n\r\n",
    );

    for frame in [&dns_q, &tls_443, &tls_4444, &http_80] {
        push_pcap_packet(&mut pcap, frame);
    }
    pcap
}

fn push_pcap_packet(pcap: &mut Vec<u8>, frame: &[u8]) {
    pcap.extend_from_slice(&1_700_000_000u32.to_le_bytes());
    pcap.extend_from_slice(&0u32.to_le_bytes());
    pcap.extend_from_slice(&(frame.len() as u32).to_le_bytes());
    pcap.extend_from_slice(&(frame.len() as u32).to_le_bytes());
    pcap.extend_from_slice(frame);
}

fn eth_ipv4_l4(src_ip: [u8; 4], dst_ip: [u8; 4], proto: u8, l4: &[u8]) -> Vec<u8> {
    let mut frame = vec![0u8; 14];
    frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    let total_len = (20 + l4.len()) as u16;
    let mut ip = vec![0u8; 20];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&total_len.to_be_bytes());
    ip[8] = 64;
    ip[9] = proto;
    ip[12..16].copy_from_slice(&src_ip);
    ip[16..20].copy_from_slice(&dst_ip);
    frame.extend_from_slice(&ip);
    frame.extend_from_slice(l4);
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
    let mut udp = Vec::with_capacity(udp_len as usize);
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
    tcp[12] = 0x50;
    tcp.extend_from_slice(payload);
    eth_ipv4_l4(src_ip, dst_ip, 6, &tcp)
}

fn build_dns_query(qname: &str) -> Vec<u8> {
    let mut dns = vec![0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
    for label in qname.split('.') {
        dns.push(label.len() as u8);
        dns.extend_from_slice(label.as_bytes());
    }
    dns.push(0);
    dns.extend_from_slice(&1u16.to_be_bytes());
    dns.extend_from_slice(&1u16.to_be_bytes());
    dns
}

fn build_tls_client_hello(sni: &str) -> Vec<u8> {
    let mut sni_ext = Vec::new();
    sni_ext.extend_from_slice(&((3 + sni.len()) as u16).to_be_bytes());
    sni_ext.push(0);
    sni_ext.extend_from_slice(&(sni.len() as u16).to_be_bytes());
    sni_ext.extend_from_slice(sni.as_bytes());

    let mut exts = Vec::new();
    exts.extend_from_slice(&0x0000u16.to_be_bytes());
    exts.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
    exts.extend_from_slice(&sni_ext);
    exts.extend_from_slice(&[0x00, 0x0A, 0x00, 0x04, 0x00, 0x02, 0x00, 29]);
    exts.extend_from_slice(&[0x00, 0x0B, 0x00, 0x02, 0x01, 0x00]);
    exts.extend_from_slice(&[0x00, 0x2B, 0x00, 0x03, 0x02, 0x03, 0x04]);

    let mut hello = Vec::new();
    hello.extend_from_slice(&0x0303u16.to_be_bytes());
    hello.extend_from_slice(&[0xBB; 32]);
    hello.push(0);
    hello.extend_from_slice(&2u16.to_be_bytes());
    hello.extend_from_slice(&0x1301u16.to_be_bytes());
    hello.extend_from_slice(&[1, 0]);
    hello.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    hello.extend_from_slice(&exts);

    let hs_len = hello.len() as u32;
    let mut record = vec![0x16, 0x03, 0x01];
    record.extend_from_slice(&((4 + hello.len()) as u16).to_be_bytes());
    record.push(0x01);
    record.push(((hs_len >> 16) & 0xFF) as u8);
    record.push(((hs_len >> 8) & 0xFF) as u8);
    record.push((hs_len & 0xFF) as u8);
    record.extend_from_slice(&hello);
    record
}
