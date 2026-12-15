use binray_core::{AnalysisContext, AnalysisError, FileKind, FormatAnalyzer, FormatOutput};

use crate::model::{BinaryDetails, ImportEntry, SectionInfo, SecurityFeatures};
use crate::security::{build_format_output, oversize_output, read_bounded_bytes, section_entropy};

pub struct WasmAnalyzer;

impl FormatAnalyzer for WasmAnalyzer {
    fn name(&self) -> &'static str {
        "wasm"
    }

    fn supports(&self, kind: FileKind) -> bool {
        kind == FileKind::Wasm
    }

    fn analyze(&self, ctx: &AnalysisContext<'_>) -> Result<FormatOutput, AnalysisError> {
        let Some(bytes) = read_bounded_bytes(ctx.source)? else {
            return Ok(oversize_output("WASM", ctx.source.len()));
        };

        if bytes.len() < 8 || &bytes[..4] != b"\0asm" {
            return Err(AnalysisError::new("invalid WASM magic header"));
        }
        let version = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        if version != 1 {
            return Err(AnalysisError::new(format!(
                "unsupported WASM version: {version}"
            )));
        }

        let mut cursor = 8usize;
        let mut sections = Vec::new();
        let mut imports = Vec::new();
        let mut exports = Vec::new();

        while cursor < bytes.len() {
            let sec_id = bytes[cursor];
            cursor += 1;
            let (sec_len, new_cursor) = read_varuint(&bytes, cursor)?;
            cursor = new_cursor;
            let sec_len = sec_len as usize;
            let payload_end = cursor
                .checked_add(sec_len)
                .filter(|&end| end <= bytes.len())
                .ok_or_else(|| AnalysisError::new("truncated WASM section payload"))?;
            let payload = &bytes[cursor..payload_end];

            let (name, payload_offset) = if sec_id == 0 {
                let (custom_name, _) = read_name(payload, 0)?;
                (format!("custom:{custom_name}"), cursor as u64)
            } else {
                (standard_section_name(sec_id).to_string(), cursor as u64)
            };

            if sec_id == 2 {
                parse_imports(payload, &mut imports)?;
            } else if sec_id == 7 {
                parse_exports(payload, &mut exports)?;
            }

            sections.push(SectionInfo {
                name,
                offset: payload_offset,
                size: sec_len as u64,
                virtual_address: 0,
                permissions: if sec_id == 10 { "R-X" } else { "R--" }.to_string(),
                entropy: section_entropy(&bytes, payload_offset, sec_len as u64),
            });

            cursor = payload_end;
        }

        let details = BinaryDetails {
            format: "wasm".to_string(),
            architecture: "wasm32".to_string(),
            bitness: 32,
            endianness: "little".to_string(),
            entry_point: None,
            is_pie_or_dll: false,
            security: SecurityFeatures {
                nx_or_dep: Some(true),
                pie_or_aslr: None,
                relro: None,
                stack_canary: None,
                high_entropy_sections: 0,
                rwx_sections: 0,
            },
            sections,
            imports,
            exports,
        };

        build_format_output(details)
    }
}

fn standard_section_name(id: u8) -> &'static str {
    match id {
        1 => "type",
        2 => "import",
        3 => "function",
        4 => "table",
        5 => "memory",
        6 => "global",
        7 => "export",
        8 => "start",
        9 => "element",
        10 => "code",
        11 => "data",
        12 => "data_count",
        _ => "unknown",
    }
}

fn read_varuint(bytes: &[u8], mut pos: usize) -> Result<(u32, usize), AnalysisError> {
    let mut result = 0u32;
    let mut shift = 0u32;
    for _ in 0..5 {
        let byte = *bytes
            .get(pos)
            .ok_or_else(|| AnalysisError::new("unexpected EOF reading WASM varuint"))?;
        pos += 1;
        result |= u32::from(byte & 0x7F) << shift;
        if (byte & 0x80) == 0 {
            return Ok((result, pos));
        }
        shift += 7;
    }
    Err(AnalysisError::new("WASM varuint exceeds 32 bits"))
}

fn read_name(bytes: &[u8], pos: usize) -> Result<(String, usize), AnalysisError> {
    let (len, start) = read_varuint(bytes, pos)?;
    let end = start
        .checked_add(len as usize)
        .filter(|&e| e <= bytes.len())
        .ok_or_else(|| AnalysisError::new("truncated WASM UTF-8 name"))?;
    let s = std::str::from_utf8(&bytes[start..end])
        .map_err(|_| AnalysisError::new("invalid UTF-8 in WASM name"))?;
    Ok((s.to_string(), end))
}

fn parse_imports(payload: &[u8], out: &mut Vec<ImportEntry>) -> Result<(), AnalysisError> {
    let (count, mut pos) = read_varuint(payload, 0)?;
    for _ in 0..count {
        let (module, next) = read_name(payload, pos)?;
        let (field, next) = read_name(payload, next)?;
        let kind = *payload
            .get(next)
            .ok_or_else(|| AnalysisError::new("truncated WASM import descriptor"))?;
        pos = match kind {
            0 => read_varuint(payload, next + 1)?.1,
            1 => skip_limits(payload, next + 2)?,
            2 => skip_limits(payload, next + 1)?,
            3 => {
                let end = next + 3;
                if end > payload.len() {
                    return Err(AnalysisError::new("truncated WASM global import"));
                }
                end
            }
            4 => read_varuint(payload, next + 2)?.1,
            _ => return Err(AnalysisError::new("invalid WASM import kind")),
        };
        out.push(ImportEntry {
            library: Some(module),
            symbol: field,
        });
    }
    Ok(())
}

fn skip_limits(payload: &[u8], pos: usize) -> Result<usize, AnalysisError> {
    let flags = *payload
        .get(pos)
        .ok_or_else(|| AnalysisError::new("truncated WASM limits"))?;
    let (_, next) = read_varuint(payload, pos + 1)?;
    if (flags & 1) != 0 {
        Ok(read_varuint(payload, next)?.1)
    } else {
        Ok(next)
    }
}

fn parse_exports(payload: &[u8], out: &mut Vec<String>) -> Result<(), AnalysisError> {
    let (count, mut pos) = read_varuint(payload, 0)?;
    for _ in 0..count {
        let (name, next) = read_name(payload, pos)?;
        if next >= payload.len() {
            return Err(AnalysisError::new("truncated WASM export descriptor"));
        }
        let (_, after_idx) = read_varuint(payload, next + 1)?;
        pos = after_idx;
        out.push(name);
    }
    Ok(())
}
