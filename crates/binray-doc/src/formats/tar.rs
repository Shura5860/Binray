use binray_core::{
    AnalysisContext, AnalysisError, FileKind, Finding, FormatAnalyzer, FormatOutput, Severity,
};

use crate::model::{has_path_traversal, is_suspicious_extension, ArchiveDetails, ArchiveEntry};

const BLOCK_SIZE: usize = 512;
const MAX_ENTRIES_STORED: usize = 500;
const MAX_SUSPICIOUS_FINDINGS: usize = 20;

pub struct TarAnalyzer;

impl FormatAnalyzer for TarAnalyzer {
    fn name(&self) -> &'static str {
        "tar"
    }

    fn supports(&self, kind: FileKind) -> bool {
        kind == FileKind::Tar
    }

    fn analyze(&self, ctx: &AnalysisContext<'_>) -> Result<FormatOutput, AnalysisError> {
        let total = ctx.source.len();
        let mut offset = 0u64;
        let mut hdr = [0u8; BLOCK_SIZE];
        let mut entries = Vec::new();
        let mut entry_count = 0usize;
        let mut total_size = 0u64;
        let mut suspicious_count = 0usize;
        let mut zero_blocks = 0usize;
        let mut findings = Vec::new();

        while offset < total {
            let n = read_block(ctx.source, offset, &mut hdr)?;
            if n == 0 {
                break;
            }
            if n < BLOCK_SIZE {
                return Err(AnalysisError::new("truncated 512-byte TAR header block"));
            }
            if hdr.iter().all(|&b| b == 0) {
                zero_blocks += 1;
                offset += BLOCK_SIZE as u64;
                if zero_blocks >= 2 {
                    break;
                }
                continue;
            }
            zero_blocks = 0;

            let path = parse_tar_path(&hdr);
            let size = parse_tar_size(&hdr[124..136])?;
            let typeflag = hdr[156] as char;
            let is_dir = typeflag == '5' || path.ends_with('/');
            let linkname = read_cstr(&hdr[157..257]);

            entry_count += 1;
            total_size = total_size.saturating_add(size);

            if has_path_traversal(&path) {
                findings.push(Finding {
                    id: "archive.path_traversal".to_string(),
                    category: "archive".to_string(),
                    severity: Severity::High,
                    title: format!("TAR path traversal entry: {path}"),
                    detail: "TAR entry contains '..' traversal or an absolute path.".to_string(),
                    offset: Some(offset),
                    evidence: Some(path.clone()),
                });
            }

            if matches!(typeflag, '1' | '2') && has_path_traversal(&linkname) {
                findings.push(Finding {
                    id: "archive.suspicious_link".to_string(),
                    category: "archive".to_string(),
                    severity: Severity::High,
                    title: format!("Suspicious link target in TAR: {path} -> {linkname}"),
                    detail: "Symlink or hardlink targets a path outside the extraction root."
                        .to_string(),
                    offset: Some(offset),
                    evidence: Some(linkname),
                });
            }

            if is_suspicious_extension(&path) && suspicious_count < MAX_SUSPICIOUS_FINDINGS {
                suspicious_count += 1;
                findings.push(Finding {
                    id: "archive.suspicious_entry".to_string(),
                    category: "archive".to_string(),
                    severity: Severity::Medium,
                    title: format!("Executable or script inside TAR: {path}"),
                    detail: "Archive contains a high-risk executable or script file extension."
                        .to_string(),
                    offset: Some(offset),
                    evidence: Some(path.clone()),
                });
            }

            if entries.len() < MAX_ENTRIES_STORED {
                entries.push(ArchiveEntry {
                    path,
                    compressed_size: size,
                    uncompressed_size: size,
                    is_dir,
                    is_encrypted: false,
                    compression_method: "tar".to_string(),
                    ratio: 1.0,
                });
            }

            let data_blocks = size.div_ceil(BLOCK_SIZE as u64);
            let step = data_blocks
                .checked_mul(BLOCK_SIZE as u64)
                .and_then(|b| b.checked_add(BLOCK_SIZE as u64))
                .ok_or_else(|| AnalysisError::new("TAR entry size overflow"))?;
            offset = offset
                .checked_add(step)
                .ok_or_else(|| AnalysisError::new("TAR offset overflow"))?;
        }

        let details = ArchiveDetails {
            format: "tar".to_string(),
            entry_count,
            total_compressed_size: total_size,
            total_uncompressed_size: total_size,
            max_compression_ratio: 1.0,
            entries,
            truncated_entries: entry_count > MAX_ENTRIES_STORED,
        };
        let serialized = serde_json::to_value(&details)
            .map_err(|e| AnalysisError::new(format!("failed to serialize TAR details: {e}")))?;

        Ok(FormatOutput {
            findings,
            details: serialized,
        })
    }
}

fn read_block(
    source: &dyn binray_core::ByteSource,
    offset: u64,
    buf: &mut [u8; BLOCK_SIZE],
) -> Result<usize, AnalysisError> {
    let mut filled = 0usize;
    while filled < BLOCK_SIZE {
        let n = source.read_at(offset + filled as u64, &mut buf[filled..])?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    Ok(filled)
}

fn read_cstr(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

fn parse_tar_path(hdr: &[u8; BLOCK_SIZE]) -> String {
    let name = read_cstr(&hdr[0..100]);
    let prefix = if &hdr[257..262] == b"ustar" {
        read_cstr(&hdr[345..500])
    } else {
        String::new()
    };
    if prefix.is_empty() {
        name
    } else {
        format!("{prefix}/{name}")
    }
}

fn parse_tar_size(field: &[u8]) -> Result<u64, AnalysisError> {
    if field.is_empty() {
        return Err(AnalysisError::new("empty TAR size field"));
    }
    if (field[0] & 0x80) != 0 {
        let mut val = u64::from(field[0] & 0x7F);
        for &b in &field[1..] {
            val = (val << 8) | u64::from(b);
        }
        return Ok(val);
    }
    let trimmed = std::str::from_utf8(field)
        .map_err(|_| AnalysisError::new("non-UTF8 TAR octal size"))?
        .trim_matches(|c: char| c == '\0' || c == ' ');
    if trimmed.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(trimmed, 8)
        .map_err(|_| AnalysisError::new(format!("invalid TAR octal size: '{trimmed}'")))
}
