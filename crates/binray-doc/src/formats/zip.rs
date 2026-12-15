use binray_core::{
    AnalysisContext, AnalysisError, FileKind, Finding, FormatAnalyzer, FormatOutput, Severity,
};

use crate::model::{
    has_path_traversal, is_suspicious_extension, read_exact_at, ArchiveDetails, ArchiveEntry,
};

const EOCD_SIG: [u8; 4] = [0x50, 0x4B, 0x05, 0x06];
const CD_SIG: [u8; 4] = [0x50, 0x4B, 0x01, 0x02];
const TAIL_READ_MAX: u64 = 65_557;
const MAX_CD_BYTES: u64 = 16 * 1024 * 1024;
const MAX_ENTRIES_STORED: usize = 500;
const MAX_SUSPICIOUS_FINDINGS: usize = 20;

pub struct ZipAnalyzer;

impl FormatAnalyzer for ZipAnalyzer {
    fn name(&self) -> &'static str {
        "zip"
    }

    fn supports(&self, kind: FileKind) -> bool {
        kind == FileKind::Zip
    }

    fn analyze(&self, ctx: &AnalysisContext<'_>) -> Result<FormatOutput, AnalysisError> {
        let file_len = ctx.source.len();
        if file_len < 22 {
            return Err(AnalysisError::new(
                "ZIP file smaller than minimum EOCD size",
            ));
        }

        let tail_len = file_len.min(TAIL_READ_MAX) as usize;
        let tail_offset = file_len - (tail_len as u64);
        let tail = read_exact_at(ctx.source, tail_offset, tail_len)?;
        let eocd = locate_eocd(&tail)
            .ok_or_else(|| AnalysisError::new("missing ZIP End of Central Directory record"))?;

        let cd_size = u64::from(read_u32_le(eocd, 12));
        let cd_offset = u64::from(read_u32_le(eocd, 16));
        if cd_size > MAX_CD_BYTES {
            return Err(AnalysisError::new(
                "ZIP central directory exceeds 16 MB safety limit",
            ));
        }
        let cd_end = cd_offset
            .checked_add(cd_size)
            .ok_or_else(|| AnalysisError::new("ZIP central directory offset overflow"))?;
        if cd_end > file_len {
            return Err(AnalysisError::new("ZIP central directory extends past EOF"));
        }

        let cd_bytes = read_exact_at(ctx.source, cd_offset, cd_size as usize)?;
        let (details, findings) = parse_central_directory(&cd_bytes)?;
        let serialized = serde_json::to_value(&details)
            .map_err(|e| AnalysisError::new(format!("failed to serialize ZIP details: {e}")))?;

        Ok(FormatOutput {
            findings,
            details: serialized,
        })
    }
}

fn locate_eocd(tail: &[u8]) -> Option<&[u8]> {
    if tail.len() < 22 {
        return None;
    }
    let max_start = tail.len() - 22;
    for pos in (0..=max_start).rev() {
        if tail[pos..pos + 4] == EOCD_SIG {
            let comment_len = usize::from(read_u16_le(tail, pos + 20));
            if pos + 22 + comment_len == tail.len() {
                return Some(&tail[pos..]);
            }
        }
    }
    None
}

fn parse_central_directory(cd: &[u8]) -> Result<(ArchiveDetails, Vec<Finding>), AnalysisError> {
    let mut pos = 0usize;
    let mut entries = Vec::new();
    let mut entry_count = 0usize;
    let mut total_compressed = 0u64;
    let mut total_uncompressed = 0u64;
    let mut max_ratio = 0.0f32;
    let mut encrypted_count = 0usize;
    let mut suspicious_count = 0usize;
    let mut bomb_flagged = false;
    let mut findings = Vec::new();

    while pos < cd.len() {
        if pos + 46 > cd.len() || cd[pos..pos + 4] != CD_SIG {
            return Err(AnalysisError::new(
                "invalid or truncated ZIP central directory entry",
            ));
        }
        let flags = read_u16_le(cd, pos + 8);
        let method = read_u16_le(cd, pos + 10);
        let mut comp_size = u64::from(read_u32_le(cd, pos + 20));
        let mut uncomp_size = u64::from(read_u32_le(cd, pos + 24));
        let name_len = usize::from(read_u16_le(cd, pos + 28));
        let extra_len = usize::from(read_u16_le(cd, pos + 30));
        let comment_len = usize::from(read_u16_le(cd, pos + 32));

        let record_len = 46 + name_len + extra_len + comment_len;
        if pos + record_len > cd.len() {
            return Err(AnalysisError::new("truncated ZIP central directory record"));
        }

        let path = String::from_utf8_lossy(&cd[pos + 46..pos + 46 + name_len]).into_owned();
        let extra = &cd[pos + 46 + name_len..pos + 46 + name_len + extra_len];
        apply_zip64_extra(extra, &mut uncomp_size, &mut comp_size);

        let is_encrypted = (flags & 1) != 0;
        let is_dir = path.ends_with('/');
        let ratio = compression_ratio(comp_size, uncomp_size);

        entry_count += 1;
        total_compressed = total_compressed.saturating_add(comp_size);
        total_uncompressed = total_uncompressed.saturating_add(uncomp_size);
        max_ratio = max_ratio.max(ratio);
        if is_encrypted {
            encrypted_count += 1;
        }

        if has_path_traversal(&path) {
            findings.push(Finding {
                id: "archive.path_traversal".to_string(),
                category: "archive".to_string(),
                severity: Severity::High,
                title: format!("ZipSlip path traversal entry: {path}"),
                detail:
                    "Archive entry contains '..' traversal or an absolute/drive-qualified path."
                        .to_string(),
                offset: None,
                evidence: Some(path.clone()),
            });
        }
        if !bomb_flagged && uncomp_size >= 10_000_000 && ratio >= 100.0 {
            bomb_flagged = true;
            findings.push(Finding {
                id: "archive.zip_bomb".to_string(),
                category: "archive".to_string(),
                severity: Severity::High,
                title: format!("Extreme compression ratio detected: {path}"),
                detail: format!("Entry expands from {comp_size} bytes to {uncomp_size} bytes ({ratio:.1}x ratio)."),
                offset: None,
                evidence: Some(format!("{ratio:.1}x")),
            });
        }
        if is_suspicious_extension(&path) && suspicious_count < MAX_SUSPICIOUS_FINDINGS {
            suspicious_count += 1;
            findings.push(Finding {
                id: "archive.suspicious_entry".to_string(),
                category: "archive".to_string(),
                severity: Severity::Medium,
                title: format!("Executable or script inside archive: {path}"),
                detail: "Archive contains a high-risk executable or script file extension."
                    .to_string(),
                offset: None,
                evidence: Some(path.clone()),
            });
        }

        if entries.len() < MAX_ENTRIES_STORED {
            entries.push(ArchiveEntry {
                path,
                compressed_size: comp_size,
                uncompressed_size: uncomp_size,
                is_dir,
                is_encrypted,
                compression_method: method_name(method),
                ratio,
            });
        }
        pos += record_len;
    }

    let overall_ratio = compression_ratio(total_compressed, total_uncompressed);
    if !bomb_flagged && total_uncompressed > (1024 * 1024 * 1024) && overall_ratio >= 50.0 {
        findings.push(Finding {
            id: "archive.zip_bomb".to_string(),
            category: "archive".to_string(),
            severity: Severity::High,
            title: "Archive total uncompressed size exceeds 1 GiB".to_string(),
            detail: format!("Archive expands from {total_compressed} bytes to {total_uncompressed} bytes ({overall_ratio:.1}x)."),
            offset: None,
            evidence: Some(format!("{overall_ratio:.1}x")),
        });
    }
    if encrypted_count > 0 {
        findings.push(Finding {
            id: "archive.encrypted_entries".to_string(),
            category: "archive".to_string(),
            severity: Severity::Low,
            title: format!("{encrypted_count} encrypted ZIP entry(s)"),
            detail: "Password-protected or encrypted archive entries cannot be statically inspected without decryption.".to_string(),
            offset: None,
            evidence: None,
        });
    }

    let details = ArchiveDetails {
        format: "zip".to_string(),
        entry_count,
        total_compressed_size: total_compressed,
        total_uncompressed_size: total_uncompressed,
        max_compression_ratio: max_ratio,
        entries,
        truncated_entries: entry_count > MAX_ENTRIES_STORED,
    };
    Ok((details, findings))
}

fn apply_zip64_extra(extra: &[u8], uncomp: &mut u64, comp: &mut u64) {
    let mut idx = 0usize;
    while idx + 4 <= extra.len() {
        let id = read_u16_le(extra, idx);
        let size = usize::from(read_u16_le(extra, idx + 2));
        idx += 4;
        if idx + size > extra.len() {
            break;
        }
        if id == 0x0001 {
            let mut field_off = idx;
            if *uncomp == u64::from(u32::MAX) && field_off + 8 <= idx + size {
                *uncomp = read_u64_le(extra, field_off);
                field_off += 8;
            }
            if *comp == u64::from(u32::MAX) && field_off + 8 <= idx + size {
                *comp = read_u64_le(extra, field_off);
            }
            break;
        }
        idx += size;
    }
}

fn compression_ratio(compressed: u64, uncompressed: u64) -> f32 {
    if compressed > 0 {
        (uncompressed as f64 / compressed as f64) as f32
    } else if uncompressed > 0 {
        uncompressed as f32
    } else {
        0.0
    }
}

fn method_name(method: u16) -> String {
    match method {
        0 => "store".to_string(),
        8 => "deflate".to_string(),
        9 => "deflate64".to_string(),
        12 => "bzip2".to_string(),
        14 => "lzma".to_string(),
        93 => "zstd".to_string(),
        _ => format!("method_{method}"),
    }
}

fn read_u16_le(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

fn read_u32_le(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn read_u64_le(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        b[off],
        b[off + 1],
        b[off + 2],
        b[off + 3],
        b[off + 4],
        b[off + 5],
        b[off + 6],
        b[off + 7],
    ])
}
