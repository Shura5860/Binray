use std::net::{Ipv4Addr, Ipv6Addr};

pub struct ParsedPacket<'a> {
    pub protocol: &'static str,
    pub src_ip: String,
    pub dst_ip: String,
    pub src_port: u16,
    pub dst_port: u16,
    pub payload: &'a [u8],
}

pub fn parse_frame(link_type: u32, frame: &[u8]) -> Option<ParsedPacket<'_>> {
    match link_type {
        1 => parse_ethernet(frame),
        101 => parse_raw_ip(frame),
        113 => {
            if frame.len() < 16 {
                return None;
            }
            let ethertype = u16::from_be_bytes([frame[14], frame[15]]);
            dispatch_ethertype(ethertype, &frame[16..])
        }
        276 => {
            if frame.len() < 20 {
                return None;
            }
            let ethertype = u16::from_be_bytes([frame[0], frame[1]]);
            dispatch_ethertype(ethertype, &frame[20..])
        }
        0 => {
            if frame.len() < 4 {
                return None;
            }
            let fam = u32::from_ne_bytes([frame[0], frame[1], frame[2], frame[3]]);
            match fam {
                2 => parse_ipv4(&frame[4..]),
                10 | 24 | 28 | 30 => parse_ipv6(&frame[4..]),
                _ => None,
            }
        }
        _ => None,
    }
}

fn parse_ethernet(frame: &[u8]) -> Option<ParsedPacket<'_>> {
    if frame.len() < 14 {
        return None;
    }
    let mut ethertype = u16::from_be_bytes([frame[12], frame[13]]);
    let mut offset = 14usize;
    for _ in 0..2 {
        if ethertype == 0x8100 || ethertype == 0x88A8 {
            if frame.len() < offset + 4 {
                return None;
            }
            ethertype = u16::from_be_bytes([frame[offset + 2], frame[offset + 3]]);
            offset += 4;
        } else {
            break;
        }
    }
    dispatch_ethertype(ethertype, &frame[offset..])
}

fn parse_raw_ip(frame: &[u8]) -> Option<ParsedPacket<'_>> {
    let version = frame.first()? >> 4;
    match version {
        4 => parse_ipv4(frame),
        6 => parse_ipv6(frame),
        _ => None,
    }
}

fn dispatch_ethertype(ethertype: u16, l3: &[u8]) -> Option<ParsedPacket<'_>> {
    match ethertype {
        0x0800 => parse_ipv4(l3),
        0x86DD => parse_ipv6(l3),
        _ => None,
    }
}

fn parse_ipv4(pkt: &[u8]) -> Option<ParsedPacket<'_>> {
    if pkt.len() < 20 || (pkt[0] >> 4) != 4 {
        return None;
    }
    let ihl = usize::from(pkt[0] & 0x0F) * 4;
    if ihl < 20 || ihl > pkt.len() {
        return None;
    }
    let total_len = usize::from(u16::from_be_bytes([pkt[2], pkt[3]]));
    let end = if total_len >= ihl {
        total_len.min(pkt.len())
    } else {
        pkt.len()
    };
    let proto = pkt[9];
    let src_ip = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]).to_string();
    let dst_ip = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]).to_string();
    parse_transport(proto, src_ip, dst_ip, &pkt[ihl..end])
}

fn parse_ipv6(pkt: &[u8]) -> Option<ParsedPacket<'_>> {
    if pkt.len() < 40 || (pkt[0] >> 4) != 6 {
        return None;
    }
    let payload_len = usize::from(u16::from_be_bytes([pkt[4], pkt[5]]));
    let end = (40 + payload_len).min(pkt.len());
    let next_hdr = pkt[6];
    let src_bytes: [u8; 16] = pkt[8..24].try_into().ok()?;
    let dst_bytes: [u8; 16] = pkt[24..40].try_into().ok()?;
    let src_ip = Ipv6Addr::from(src_bytes).to_string();
    let dst_ip = Ipv6Addr::from(dst_bytes).to_string();
    parse_transport(next_hdr, src_ip, dst_ip, &pkt[40..end])
}

fn parse_transport(
    proto: u8,
    src_ip: String,
    dst_ip: String,
    l4: &[u8],
) -> Option<ParsedPacket<'_>> {
    match proto {
        6 => {
            if l4.len() < 20 {
                return None;
            }
            let src_port = u16::from_be_bytes([l4[0], l4[1]]);
            let dst_port = u16::from_be_bytes([l4[2], l4[3]]);
            let data_off = usize::from(l4[12] >> 4) * 4;
            if data_off < 20 || data_off > l4.len() {
                return None;
            }
            Some(ParsedPacket {
                protocol: "tcp",
                src_ip,
                dst_ip,
                src_port,
                dst_port,
                payload: &l4[data_off..],
            })
        }
        17 => {
            if l4.len() < 8 {
                return None;
            }
            let src_port = u16::from_be_bytes([l4[0], l4[1]]);
            let dst_port = u16::from_be_bytes([l4[2], l4[3]]);
            Some(ParsedPacket {
                protocol: "udp",
                src_ip,
                dst_ip,
                src_port,
                dst_port,
                payload: &l4[8..],
            })
        }
        1 => Some(ParsedPacket {
            protocol: "icmp",
            src_ip,
            dst_ip,
            src_port: 0,
            dst_port: 0,
            payload: l4,
        }),
        58 => Some(ParsedPacket {
            protocol: "icmpv6",
            src_ip,
            dst_ip,
            src_port: 0,
            dst_port: 0,
            payload: l4,
        }),
        _ => Some(ParsedPacket {
            protocol: "other_ip",
            src_ip,
            dst_ip,
            src_port: 0,
            dst_port: 0,
            payload: l4,
        }),
    }
}
