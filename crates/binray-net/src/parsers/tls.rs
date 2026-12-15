pub struct ParsedTls {
    pub sni: Option<String>,
    pub tls_version: String,
    pub ja3_string: String,
}

pub fn parse_tls_client_hello(payload: &[u8]) -> Option<ParsedTls> {
    if payload.len() < 9 || payload[0] != 0x16 || payload[5] != 0x01 {
        return None;
    }
    let hs_len = ((usize::from(payload[6])) << 16)
        | ((usize::from(payload[7])) << 8)
        | usize::from(payload[8]);
    let hs_end = (9 + hs_len).min(payload.len());
    let hello = &payload[9..hs_end];
    if hello.len() < 34 {
        return None;
    }

    let client_ver = u16::from_be_bytes([hello[0], hello[1]]);
    let mut pos = 34usize; // version (2) + random (32)

    let sid_len = usize::from(*hello.get(pos)?);
    pos = pos + 1 + sid_len;
    if pos + 2 > hello.len() {
        return None;
    }

    let cs_len = usize::from(u16::from_be_bytes([hello[pos], hello[pos + 1]]));
    pos += 2;
    if pos + cs_len > hello.len() || cs_len % 2 != 0 {
        return None;
    }
    let mut ciphers = Vec::new();
    for &pair in hello[pos..pos + cs_len].as_chunks::<2>().0 {
        let val = u16::from_be_bytes(pair);
        if !is_grease(val) {
            ciphers.push(val.to_string());
        }
    }
    pos += cs_len;

    let comp_len = usize::from(*hello.get(pos)?);
    pos = pos + 1 + comp_len;

    let mut exts = Vec::new();
    let mut groups = Vec::new();
    let mut ec_formats = Vec::new();
    let mut sni = None;
    let mut offers_tls13 = false;

    if pos + 2 <= hello.len() {
        let ext_total = usize::from(u16::from_be_bytes([hello[pos], hello[pos + 1]]));
        pos += 2;
        let ext_end = (pos + ext_total).min(hello.len());
        while pos + 4 <= ext_end {
            let ext_type = u16::from_be_bytes([hello[pos], hello[pos + 1]]);
            let ext_len = usize::from(u16::from_be_bytes([hello[pos + 2], hello[pos + 3]]));
            pos += 4;
            if pos + ext_len > ext_end {
                break;
            }
            let data = &hello[pos..pos + ext_len];
            pos += ext_len;

            if is_grease(ext_type) {
                continue;
            }
            exts.push(ext_type.to_string());
            match ext_type {
                0x0000 => sni = parse_sni_extension(data),
                0x000A => parse_u16_list(data, &mut groups),
                0x000B => parse_u8_list(data, &mut ec_formats),
                0x002B => offers_tls13 = has_tls13_version(data),
                _ => {}
            }
        }
    }

    let tls_version = if offers_tls13 {
        "TLS 1.3".to_string()
    } else {
        tls_version_name(client_ver)
    };
    let ja3_string = format!(
        "{client_ver},{},{},{},{}",
        ciphers.join("-"),
        exts.join("-"),
        groups.join("-"),
        ec_formats.join("-"),
    );

    Some(ParsedTls {
        sni,
        tls_version,
        ja3_string,
    })
}

fn is_grease(val: u16) -> bool {
    (val & 0x0F0F) == 0x0A0A && ((val >> 8) == (val & 0xFF))
}

fn parse_sni_extension(data: &[u8]) -> Option<String> {
    if data.len() < 5 {
        return None;
    }
    let list_len = usize::from(u16::from_be_bytes([data[0], data[1]]));
    let end = (2 + list_len).min(data.len());
    let mut pos = 2usize;
    while pos + 3 <= end {
        let name_type = data[pos];
        let name_len = usize::from(u16::from_be_bytes([data[pos + 1], data[pos + 2]]));
        pos += 3;
        if pos + name_len > end {
            break;
        }
        if name_type == 0 {
            return std::str::from_utf8(&data[pos..pos + name_len])
                .ok()
                .map(ToString::to_string);
        }
        pos += name_len;
    }
    None
}

fn parse_u16_list(data: &[u8], out: &mut Vec<String>) {
    if data.len() < 2 {
        return;
    }
    let len = usize::from(u16::from_be_bytes([data[0], data[1]]));
    let end = (2 + len).min(data.len());
    for &pair in data[2..end].as_chunks::<2>().0 {
        let val = u16::from_be_bytes(pair);
        if !is_grease(val) {
            out.push(val.to_string());
        }
    }
}

fn parse_u8_list(data: &[u8], out: &mut Vec<String>) {
    let Some(&len) = data.first() else {
        return;
    };
    let end = (1 + usize::from(len)).min(data.len());
    for &val in &data[1..end] {
        out.push(val.to_string());
    }
}

fn has_tls13_version(data: &[u8]) -> bool {
    let Some(&len) = data.first() else {
        return false;
    };
    let end = (1 + usize::from(len)).min(data.len());
    data[1..end]
        .as_chunks::<2>()
        .0
        .iter()
        .any(|&p| u16::from_be_bytes(p) == 0x0304)
}

fn tls_version_name(ver: u16) -> String {
    match ver {
        0x0300 => "SSL 3.0".to_string(),
        0x0301 => "TLS 1.0".to_string(),
        0x0302 => "TLS 1.1".to_string(),
        0x0303 => "TLS 1.2".to_string(),
        0x0304 => "TLS 1.3".to_string(),
        _ => format!("0x{ver:04x}"),
    }
}
