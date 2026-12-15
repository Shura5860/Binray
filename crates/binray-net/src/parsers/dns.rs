use std::net::{Ipv4Addr, Ipv6Addr};

pub struct ParsedDns {
    pub query_name: String,
    pub query_type: String,
    pub is_response: bool,
    pub answers: Vec<String>,
}

pub fn parse_dns(msg: &[u8]) -> Option<ParsedDns> {
    if msg.len() < 12 {
        return None;
    }
    let flags = u16::from_be_bytes([msg[2], msg[3]]);
    let is_response = (flags & 0x8000) != 0;
    let qdcount = u16::from_be_bytes([msg[4], msg[5]]);
    let ancount = u16::from_be_bytes([msg[6], msg[7]]);
    if qdcount == 0 || qdcount > 16 {
        return None;
    }

    let (query_name, mut pos) = read_dns_name(msg, 12)?;
    if pos + 4 > msg.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([msg[pos], msg[pos + 1]]);
    pos += 4;

    for _ in 1..qdcount {
        let (_, next) = read_dns_name(msg, pos)?;
        if next + 4 > msg.len() {
            return None;
        }
        pos = next + 4;
    }

    let mut answers = Vec::new();
    for _ in 0..ancount.min(16) {
        let Ok((_, next)) = read_dns_name(msg, pos).ok_or(()) else {
            break;
        };
        if next + 10 > msg.len() {
            break;
        }
        let rtype = u16::from_be_bytes([msg[next], msg[next + 1]]);
        let rdlen = usize::from(u16::from_be_bytes([msg[next + 8], msg[next + 9]]));
        let rdata_start = next + 10;
        let rdata_end = rdata_start.checked_add(rdlen)?;
        if rdata_end > msg.len() {
            break;
        }
        if let Some(ans) = parse_rdata(msg, rtype, rdata_start, rdata_end) {
            answers.push(ans);
        }
        pos = rdata_end;
    }

    Some(ParsedDns {
        query_name,
        query_type: qtype_name(qtype),
        is_response,
        answers,
    })
}

fn parse_rdata(msg: &[u8], rtype: u16, start: usize, end: usize) -> Option<String> {
    let rdata = &msg[start..end];
    match rtype {
        1 if rdata.len() == 4 => {
            Some(Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3]).to_string())
        }
        28 if rdata.len() == 16 => {
            let arr: [u8; 16] = rdata.try_into().ok()?;
            Some(Ipv6Addr::from(arr).to_string())
        }
        2 | 5 | 12 => read_dns_name(msg, start).map(|(n, _)| n),
        16 => parse_txt_rdata(rdata),
        _ => None,
    }
}

fn parse_txt_rdata(rdata: &[u8]) -> Option<String> {
    let mut parts = Vec::new();
    let mut i = 0usize;
    while i < rdata.len() {
        let len = usize::from(rdata[i]);
        i += 1;
        if i + len > rdata.len() {
            break;
        }
        parts.push(String::from_utf8_lossy(&rdata[i..i + len]).into_owned());
        i += len;
    }
    (!parts.is_empty()).then(|| parts.join(" "))
}

fn read_dns_name(msg: &[u8], start: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut pos = start;
    let mut end_pos = None;
    let mut jumps = 0usize;

    loop {
        let len_byte = *msg.get(pos)?;
        if (len_byte & 0xC0) == 0xC0 {
            let next_byte = *msg.get(pos + 1)?;
            let ptr = usize::from(u16::from_be_bytes([len_byte & 0x3F, next_byte]));
            if ptr >= msg.len() || jumps >= 16 {
                return None;
            }
            if end_pos.is_none() {
                end_pos = Some(pos + 2);
            }
            pos = ptr;
            jumps += 1;
            continue;
        }
        if (len_byte & 0xC0) != 0 {
            return None;
        }
        let len = usize::from(len_byte);
        pos += 1;
        if len == 0 {
            if end_pos.is_none() {
                end_pos = Some(pos);
            }
            break;
        }
        if pos + len > msg.len() || labels.len() >= 128 {
            return None;
        }
        labels.push(String::from_utf8_lossy(&msg[pos..pos + len]).into_owned());
        pos += len;
    }

    let name = if labels.is_empty() {
        ".".to_string()
    } else {
        labels.join(".")
    };
    Some((name, end_pos.unwrap_or(pos)))
}

fn qtype_name(qtype: u16) -> String {
    match qtype {
        1 => "A".to_string(),
        2 => "NS".to_string(),
        5 => "CNAME".to_string(),
        6 => "SOA".to_string(),
        12 => "PTR".to_string(),
        15 => "MX".to_string(),
        16 => "TXT".to_string(),
        28 => "AAAA".to_string(),
        33 => "SRV".to_string(),
        65 => "HTTPS".to_string(),
        _ => format!("TYPE_{qtype}"),
    }
}
