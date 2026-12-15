use serde::{Deserialize, Serialize};

/// Supported file format classifications detected by magic bytes or heuristics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileKind {
    Elf,
    Pe,
    MachO,
    Wasm,
    Pdf,
    Zip,
    Tar,
    Pcap,
    PcapNg,
    Sqlite,
    Gguf,
    Safetensors,
    Parquet,
    TextScript,
    Unknown,
}

/// Detects the likely `FileKind` from the leading header bytes of a file.
///
/// Provide at least 512 bytes when available so offset-based signatures (such
/// as TAR `ustar` at byte 257) and UTF-8 script heuristics can be evaluated.
#[must_use]
pub fn detect_magic(header: &[u8]) -> FileKind {
    if header.is_empty() {
        return FileKind::Unknown;
    }

    if header.starts_with(b"\x7fELF") {
        return FileKind::Elf;
    }
    if header.starts_with(b"\0asm") {
        return FileKind::Wasm;
    }
    if header.starts_with(b"%PDF-") {
        return FileKind::Pdf;
    }
    if is_pe(header) {
        return FileKind::Pe;
    }
    if is_macho(header) {
        return FileKind::MachO;
    }
    if header.starts_with(b"PK\x03\x04")
        || header.starts_with(b"PK\x05\x06")
        || header.starts_with(b"PK\x07\x08")
    {
        return FileKind::Zip;
    }
    if header.starts_with(b"\x0a\x0d\x0d\x0a") {
        return FileKind::PcapNg;
    }
    if is_pcap(header) {
        return FileKind::Pcap;
    }
    if header.starts_with(b"SQLite format 3\0") {
        return FileKind::Sqlite;
    }
    if header.starts_with(b"GGUF") {
        return FileKind::Gguf;
    }
    if header.starts_with(b"PAR1") {
        return FileKind::Parquet;
    }
    if header.len() >= 262 && &header[257..262] == b"ustar" {
        return FileKind::Tar;
    }
    if is_safetensors(header) {
        return FileKind::Safetensors;
    }
    if is_text_script(header) {
        return FileKind::TextScript;
    }

    FileKind::Unknown
}

fn is_pe(header: &[u8]) -> bool {
    if !header.starts_with(b"MZ") {
        return false;
    }
    if header.len() >= 64 {
        return true;
    }
    header.iter().any(|&b| b == 0 || b >= 0x80)
}

fn is_macho(header: &[u8]) -> bool {
    if header.len() < 4 {
        return false;
    }
    let magic = [header[0], header[1], header[2], header[3]];
    if magic == [0xCA, 0xFE, 0xBA, 0xBE] {
        // Distinguish Universal Mach-O (nfat_arch in 1..=20) from Java .class (major >= 45).
        if header.len() >= 8 {
            let nfat = u32::from_be_bytes([header[4], header[5], header[6], header[7]]);
            return (1..=20).contains(&nfat);
        }
        return true;
    }
    matches!(
        magic,
        [0xFE, 0xED, 0xFA, 0xCE | 0xCF]
            | [0xCE | 0xCF, 0xFA, 0xED, 0xFE]
            | [0xBE, 0xBA, 0xFE, 0xCA]
            | [0xCA, 0xFE, 0xBA, 0xBF]
            | [0xBF, 0xBA, 0xFE, 0xCA]
    )
}

fn is_pcap(header: &[u8]) -> bool {
    if header.len() < 4 {
        return false;
    }
    let magic = [header[0], header[1], header[2], header[3]];
    matches!(
        magic,
        [0xA1, 0xB2, 0xC3, 0xD4]
            | [0xD4, 0xC3, 0xB2, 0xA1]
            | [0xA1, 0xB2, 0x3C, 0x4D]
            | [0x4D, 0x3C, 0xB2, 0xA1]
    )
}

fn is_safetensors(header: &[u8]) -> bool {
    if header.len() < 9 {
        return false;
    }
    let len_bytes: [u8; 8] = match header[..8].try_into() {
        Ok(b) => b,
        Err(_) => return false,
    };
    let json_len = u64::from_le_bytes(len_bytes);
    (1..=100_000_000).contains(&json_len) && header[8] == b'{'
}

fn is_text_script(header: &[u8]) -> bool {
    let text = match std::str::from_utf8(header) {
        Ok(s) => s,
        Err(err) => {
            if err.error_len().is_some() || err.valid_up_to() == 0 {
                return false;
            }
            match std::str::from_utf8(&header[..err.valid_up_to()]) {
                Ok(s) => s,
                Err(_) => return false,
            }
        }
    };

    if text.is_empty() {
        return false;
    }
    if text.starts_with("#!") {
        return true;
    }

    text.chars()
        .all(|ch| !ch.is_control() || matches!(ch, '\n' | '\r' | '\t'))
}
