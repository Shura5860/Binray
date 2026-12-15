use binray_core::{
    AnalysisContext, AnalysisError, FileKind, Finding, FormatAnalyzer, FormatOutput, Severity,
};

use crate::model::{read_exact_at, ParquetColumn, ParquetDetails, ParquetRowGroup};

const MAX_FOOTER_BYTES: usize = 16 * 1024 * 1024;

pub struct ParquetAnalyzer;

impl FormatAnalyzer for ParquetAnalyzer {
    fn name(&self) -> &'static str {
        "parquet"
    }

    fn supports(&self, kind: FileKind) -> bool {
        kind == FileKind::Parquet
    }

    fn analyze(&self, ctx: &AnalysisContext<'_>) -> Result<FormatOutput, AnalysisError> {
        let total = ctx.source.len();
        if total < 12 {
            return Err(AnalysisError::new(
                "Parquet file smaller than minimum 12 bytes",
            ));
        }

        let tail = read_exact_at(ctx.source, total - 8, 8)?;
        if &tail[4..8] != b"PAR1" {
            return Err(AnalysisError::new("missing trailing PAR1 footer magic"));
        }
        let footer_len = u32::from_le_bytes([tail[0], tail[1], tail[2], tail[3]]) as usize;
        if footer_len == 0 || footer_len > MAX_FOOTER_BYTES || (footer_len as u64) + 12 > total {
            return Err(AnalysisError::new("invalid Parquet footer length"));
        }

        let footer_offset = total - 8 - (footer_len as u64);
        let footer = read_exact_at(ctx.source, footer_offset, footer_len)?;
        let details = parse_file_metadata(&footer)?;

        let findings = vec![Finding {
            id: "data.parquet_summary".to_string(),
            category: "data".to_string(),
            severity: Severity::Info,
            title: format!(
                "Parquet dataset ({} rows, {} columns, {} row group(s))",
                details.num_rows,
                details.schema.len(),
                details.row_groups.len()
            ),
            detail: details
                .created_by
                .as_deref()
                .map(|c| format!("Created by: {c}"))
                .unwrap_or_else(|| {
                    "Decoded Thrift FileMetaData footer without reading column pages.".to_string()
                }),
            offset: Some(footer_offset),
            evidence: None,
        }];

        let serialized = serde_json::to_value(&details)
            .map_err(|e| AnalysisError::new(format!("failed to serialize Parquet details: {e}")))?;

        Ok(FormatOutput {
            findings,
            details: serialized,
        })
    }
}

fn parse_file_metadata(buf: &[u8]) -> Result<ParquetDetails, AnalysisError> {
    let mut r = CompactReader {
        buf,
        pos: 0,
        budget: 100_000,
    };
    let mut version = 0i32;
    let mut schema = Vec::new();
    let mut num_rows = 0i64;
    let mut row_groups = Vec::new();
    let mut created_by = None;

    let mut last_id = 0i16;
    while let Some((fid, ftype)) = r.next_field(&mut last_id)? {
        match (fid, ftype) {
            (1, 5) => version = r.zigzag_i32()?,
            (2, 9) => {
                let (elem_type, count) = r.list_header()?;
                if elem_type == 12 {
                    for _ in 0..count.min(4096) {
                        schema.push(parse_schema_element(&mut r)?);
                    }
                } else {
                    for _ in 0..count {
                        r.skip_value(elem_type, 0)?;
                    }
                }
            }
            (3, 6) => num_rows = r.zigzag_i64()?,
            (4, 9) => {
                let (elem_type, count) = r.list_header()?;
                if elem_type == 12 {
                    for _ in 0..count.min(1024) {
                        row_groups.push(parse_row_group(&mut r)?);
                    }
                } else {
                    for _ in 0..count {
                        r.skip_value(elem_type, 0)?;
                    }
                }
            }
            (6, 8) => created_by = Some(r.string()?),
            (_, t) => r.skip_value(t, 0)?,
        }
    }

    Ok(ParquetDetails {
        version,
        num_rows,
        created_by,
        schema,
        row_groups,
    })
}

fn parse_schema_element(r: &mut CompactReader<'_>) -> Result<ParquetColumn, AnalysisError> {
    let mut last_id = 0i16;
    let mut physical_type = None;
    let mut repetition = None;
    let mut name = String::new();
    let mut num_children = None;

    while let Some((fid, ftype)) = r.next_field(&mut last_id)? {
        match (fid, ftype) {
            (1, 5) => physical_type = Some(physical_type_name(r.zigzag_i32()?).to_string()),
            (3, 5) => repetition = Some(repetition_name(r.zigzag_i32()?).to_string()),
            (4, 8) => name = r.string()?,
            (5, 5) => num_children = Some(r.zigzag_i32()?),
            (_, t) => r.skip_value(t, 0)?,
        }
    }
    Ok(ParquetColumn {
        name,
        physical_type,
        repetition,
        num_children,
    })
}

fn parse_row_group(r: &mut CompactReader<'_>) -> Result<ParquetRowGroup, AnalysisError> {
    let mut last_id = 0i16;
    let mut column_chunks = 0usize;
    let mut total_byte_size = 0i64;
    let mut num_rows = 0i64;

    while let Some((fid, ftype)) = r.next_field(&mut last_id)? {
        match (fid, ftype) {
            (1, 9) => {
                let (elem_type, count) = r.list_header()?;
                column_chunks = count;
                for _ in 0..count {
                    r.skip_value(elem_type, 0)?;
                }
            }
            (2, 6) => total_byte_size = r.zigzag_i64()?,
            (3, 6) => num_rows = r.zigzag_i64()?,
            (_, t) => r.skip_value(t, 0)?,
        }
    }
    Ok(ParquetRowGroup {
        num_rows,
        total_byte_size,
        column_chunks,
    })
}

struct CompactReader<'a> {
    buf: &'a [u8],
    pos: usize,
    budget: usize,
}

impl<'a> CompactReader<'a> {
    fn tick(&mut self) -> Result<(), AnalysisError> {
        if self.budget == 0 {
            return Err(AnalysisError::new(
                "Parquet Thrift metadata budget exceeded",
            ));
        }
        self.budget -= 1;
        Ok(())
    }

    fn byte(&mut self) -> Result<u8, AnalysisError> {
        let b = *self
            .buf
            .get(self.pos)
            .ok_or_else(|| AnalysisError::new("truncated Thrift footer"))?;
        self.pos += 1;
        Ok(b)
    }

    fn varint(&mut self) -> Result<u64, AnalysisError> {
        let (mut val, mut shift) = (0u64, 0u32);
        for _ in 0..10 {
            let b = self.byte()?;
            val |= u64::from(b & 0x7F) << shift;
            if (b & 0x80) == 0 {
                return Ok(val);
            }
            shift += 7;
        }
        Err(AnalysisError::new("Thrift varint overflow"))
    }

    fn zigzag_i32(&mut self) -> Result<i32, AnalysisError> {
        let n = self.varint()? as u32;
        Ok(((n >> 1) as i32) ^ -((n & 1) as i32))
    }

    fn zigzag_i64(&mut self) -> Result<i64, AnalysisError> {
        let n = self.varint()?;
        Ok(((n >> 1) as i64) ^ -((n & 1) as i64))
    }

    fn string(&mut self) -> Result<String, AnalysisError> {
        let len = usize::try_from(self.varint()?)
            .map_err(|_| AnalysisError::new("Thrift string length overflow"))?;
        let end = self
            .pos
            .checked_add(len)
            .filter(|&e| e <= self.buf.len())
            .ok_or_else(|| AnalysisError::new("truncated Thrift string"))?;
        let s = String::from_utf8_lossy(&self.buf[self.pos..end]).into_owned();
        self.pos = end;
        Ok(s)
    }

    fn next_field(&mut self, last_id: &mut i16) -> Result<Option<(i16, u8)>, AnalysisError> {
        self.tick()?;
        let header = self.byte()?;
        if header == 0 {
            return Ok(None);
        }
        let delta = ((header >> 4) & 0x0F) as i16;
        let ftype = header & 0x0F;
        let fid = if delta == 0 {
            let v = self.varint()? as u16;
            ((v >> 1) as i16) ^ -((v & 1) as i16)
        } else {
            *last_id + delta
        };
        *last_id = fid;
        Ok(Some((fid, ftype)))
    }

    fn list_header(&mut self) -> Result<(u8, usize), AnalysisError> {
        let h = self.byte()?;
        let size = (h >> 4) & 0x0F;
        let elem_type = h & 0x0F;
        let count = if size == 15 {
            usize::try_from(self.varint()?)
                .map_err(|_| AnalysisError::new("Thrift list length overflow"))?
        } else {
            usize::from(size)
        };
        Ok((elem_type, count))
    }

    fn skip_value(&mut self, ftype: u8, depth: usize) -> Result<(), AnalysisError> {
        if depth > 16 {
            return Err(AnalysisError::new("Thrift nesting depth exceeded"));
        }
        self.tick()?;
        match ftype {
            1 | 2 => {}
            3 => {
                self.byte()?;
            }
            4..=6 => {
                self.varint()?;
            }
            7 => {
                if self.pos + 8 > self.buf.len() {
                    return Err(AnalysisError::new("truncated Thrift double"));
                }
                self.pos += 8;
            }
            8 => {
                let len = usize::try_from(self.varint()?)
                    .map_err(|_| AnalysisError::new("Thrift binary length overflow"))?;
                let end = self
                    .pos
                    .checked_add(len)
                    .filter(|&e| e <= self.buf.len())
                    .ok_or_else(|| AnalysisError::new("truncated Thrift binary"))?;
                self.pos = end;
            }
            9 | 10 => {
                let (et, count) = self.list_header()?;
                for _ in 0..count {
                    self.skip_value(et, depth + 1)?;
                }
            }
            11 => {
                let count = usize::try_from(self.varint()?)
                    .map_err(|_| AnalysisError::new("Thrift map length overflow"))?;
                if count > 0 {
                    let kv = self.byte()?;
                    let (kt, vt) = ((kv >> 4) & 0x0F, kv & 0x0F);
                    for _ in 0..count {
                        self.skip_value(kt, depth + 1)?;
                        self.skip_value(vt, depth + 1)?;
                    }
                }
            }
            12 => {
                let mut last_id = 0i16;
                while let Some((_, t)) = self.next_field(&mut last_id)? {
                    self.skip_value(t, depth + 1)?;
                }
            }
            _ => {
                return Err(AnalysisError::new(format!(
                    "unknown Thrift compact type {ftype}"
                )))
            }
        }
        Ok(())
    }
}

fn physical_type_name(t: i32) -> &'static str {
    match t {
        0 => "BOOLEAN",
        1 => "INT32",
        2 => "INT64",
        3 => "INT96",
        4 => "FLOAT",
        5 => "DOUBLE",
        6 => "BYTE_ARRAY",
        7 => "FIXED_LEN_BYTE_ARRAY",
        _ => "UNKNOWN",
    }
}

fn repetition_name(r: i32) -> &'static str {
    match r {
        0 => "REQUIRED",
        1 => "OPTIONAL",
        2 => "REPEATED",
        _ => "UNKNOWN",
    }
}
