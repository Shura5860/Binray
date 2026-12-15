use std::collections::HashSet;

use binray_core::{
    AnalysisContext, AnalysisError, ByteSource, FileKind, Finding, FormatAnalyzer, FormatOutput,
    Severity,
};

use crate::model::{read_exact_at, SqliteDetails, SqliteSampleTable, SqliteSchemaItem};

const MAX_SCHEMA_ITEMS: usize = 500;
const MAX_SAMPLE_ROWS: usize = 20;

pub struct SqliteAnalyzer;

impl FormatAnalyzer for SqliteAnalyzer {
    fn name(&self) -> &'static str {
        "sqlite"
    }

    fn supports(&self, kind: FileKind) -> bool {
        kind == FileKind::Sqlite
    }

    fn analyze(&self, ctx: &AnalysisContext<'_>) -> Result<FormatOutput, AnalysisError> {
        if ctx.source.len() < 100 {
            return Err(AnalysisError::new("truncated SQLite 3 database header"));
        }
        let hdr = read_exact_at(ctx.source, 0, 100)?;
        if &hdr[0..16] != b"SQLite format 3\0" {
            return Err(AnalysisError::new("invalid SQLite 3 magic header"));
        }

        let raw_ps = u16::from_be_bytes([hdr[16], hdr[17]]);
        let page_size = if raw_ps == 1 {
            65_536
        } else {
            usize::from(raw_ps)
        };
        if !page_size.is_power_of_two() || !(512..=65_536).contains(&page_size) {
            return Err(AnalysisError::new(format!(
                "invalid SQLite page size: {page_size}"
            )));
        }

        let page_count = u32::from_be_bytes([hdr[28], hdr[29], hdr[30], hdr[31]]);
        let encoding = match u32::from_be_bytes([hdr[56], hdr[57], hdr[58], hdr[59]]) {
            1 => "UTF-8".to_string(),
            2 => "UTF-16le".to_string(),
            3 => "UTF-16be".to_string(),
            other => format!("unknown_{other}"),
        };
        let ver_num = u32::from_be_bytes([hdr[96], hdr[97], hdr[98], hdr[99]]);
        let sqlite_version = format!(
            "{}.{}.{}",
            ver_num / 1_000_000,
            (ver_num / 1000) % 1000,
            ver_num % 1000
        );

        let mut visited = HashSet::new();
        let schema_rows =
            read_table_rows(ctx.source, page_size, 1, MAX_SCHEMA_ITEMS, &mut visited, 0)?;
        let mut schema_items = Vec::new();
        for row in schema_rows {
            if row.len() >= 4 {
                schema_items.push(SqliteSchemaItem {
                    object_type: val_str(&row[0]),
                    name: val_str(&row[1]),
                    table_name: val_str(&row[2]),
                    root_page: row[3].as_u64().unwrap_or(0) as u32,
                    sql: row.get(4).and_then(|v| v.as_str()).map(ToString::to_string),
                });
            }
        }

        let sample_table = schema_items
            .iter()
            .find(|item| {
                item.object_type == "table"
                    && !item.name.starts_with("sqlite_")
                    && item.root_page > 1
            })
            .and_then(|tbl| {
                let mut v = HashSet::new();
                read_table_rows(
                    ctx.source,
                    page_size,
                    tbl.root_page,
                    MAX_SAMPLE_ROWS,
                    &mut v,
                    0,
                )
                .ok()
                .map(|rows| SqliteSampleTable {
                    table_name: tbl.name.clone(),
                    rows,
                })
            });

        let table_count = schema_items
            .iter()
            .filter(|i| i.object_type == "table")
            .count();
        let findings = vec![Finding {
            id: "data.sqlite_summary".to_string(),
            category: "database".to_string(),
            severity: Severity::Info,
            title: format!("SQLite 3 database ({table_count} table(s), page size {page_size})"),
            detail: format!(
                "Extracted {} schema item(s) using {encoding} encoding.",
                schema_items.len()
            ),
            offset: None,
            evidence: None,
        }];

        let details = SqliteDetails {
            page_size: page_size as u32,
            page_count,
            text_encoding: encoding,
            sqlite_version,
            schema_items,
            sample_table,
        };
        let serialized = serde_json::to_value(&details)
            .map_err(|e| AnalysisError::new(format!("failed to serialize SQLite details: {e}")))?;

        Ok(FormatOutput {
            findings,
            details: serialized,
        })
    }
}

fn read_table_rows(
    source: &dyn ByteSource,
    page_size: usize,
    page_num: u32,
    max_rows: usize,
    visited: &mut HashSet<u32>,
    depth: usize,
) -> Result<Vec<Vec<serde_json::Value>>, AnalysisError> {
    if page_num == 0 || depth > 16 || !visited.insert(page_num) {
        return Ok(Vec::new());
    }
    let page_offset = u64::from(page_num - 1) * (page_size as u64);
    if page_offset + (page_size as u64) > source.len() {
        return Err(AnalysisError::new("SQLite B-tree page extends past EOF"));
    }
    let page = read_exact_at(source, page_offset, page_size)?;
    let hdr_off = if page_num == 1 { 100 } else { 0 };
    if hdr_off + 8 > page.len() {
        return Err(AnalysisError::new("truncated SQLite B-tree page header"));
    }

    let page_type = page[hdr_off];
    let cell_count = usize::from(u16::from_be_bytes([page[hdr_off + 3], page[hdr_off + 4]]));
    let mut rows = Vec::new();

    match page_type {
        0x0D => {
            let ptrs_start = hdr_off + 8;
            for idx in 0..cell_count {
                if rows.len() >= max_rows || ptrs_start + idx * 2 + 2 > page.len() {
                    break;
                }
                let cell_off = usize::from(u16::from_be_bytes([
                    page[ptrs_start + idx * 2],
                    page[ptrs_start + idx * 2 + 1],
                ]));
                if let Some(row) = parse_leaf_cell(&page, cell_off) {
                    rows.push(row);
                }
            }
        }
        0x05 => {
            if hdr_off + 12 > page.len() {
                return Err(AnalysisError::new("truncated SQLite interior B-tree page"));
            }
            let right_child = u32::from_be_bytes([
                page[hdr_off + 8],
                page[hdr_off + 9],
                page[hdr_off + 10],
                page[hdr_off + 11],
            ]);
            let ptrs_start = hdr_off + 12;
            for idx in 0..cell_count {
                if rows.len() >= max_rows || ptrs_start + idx * 2 + 2 > page.len() {
                    break;
                }
                let cell_off = usize::from(u16::from_be_bytes([
                    page[ptrs_start + idx * 2],
                    page[ptrs_start + idx * 2 + 1],
                ]));
                if cell_off + 4 <= page.len() {
                    let left = u32::from_be_bytes([
                        page[cell_off],
                        page[cell_off + 1],
                        page[cell_off + 2],
                        page[cell_off + 3],
                    ]);
                    let sub = read_table_rows(
                        source,
                        page_size,
                        left,
                        max_rows - rows.len(),
                        visited,
                        depth + 1,
                    )?;
                    rows.extend(sub);
                }
            }
            if rows.len() < max_rows {
                let sub = read_table_rows(
                    source,
                    page_size,
                    right_child,
                    max_rows - rows.len(),
                    visited,
                    depth + 1,
                )?;
                rows.extend(sub);
            }
        }
        _ => {}
    }

    Ok(rows)
}

fn parse_leaf_cell(page: &[u8], cell_off: usize) -> Option<Vec<serde_json::Value>> {
    let (payload_len, p1) = read_varint(page, cell_off)?;
    let (_, rec_start) = read_varint(page, p1)?;
    let payload_usize = usize::try_from(payload_len).unwrap_or(usize::MAX);
    let rec_end = rec_start.saturating_add(payload_usize).min(page.len());
    let rec = page.get(rec_start..rec_end)?;
    let (hdr_len, mut hpos) = read_varint(rec, 0)?;
    let hdr_end = usize::try_from(hdr_len)
        .unwrap_or(usize::MAX)
        .min(rec.len());

    let mut serial_types = Vec::new();
    while hpos < hdr_end {
        let (st, next) = read_varint(rec, hpos)?;
        serial_types.push(st);
        hpos = next;
    }

    let mut dpos = hdr_end;
    let mut cols = Vec::with_capacity(serial_types.len());
    for st in serial_types {
        let (val, len) = decode_serial_value(rec, dpos, st)?;
        cols.push(val);
        dpos = dpos.saturating_add(len);
    }
    Some(cols)
}

fn read_varint(bytes: &[u8], pos: usize) -> Option<(u64, usize)> {
    let mut val = 0u64;
    for i in 0..9 {
        let b = *bytes.get(pos + i)?;
        if i == 8 {
            val = (val << 8) | u64::from(b);
            return Some((val, pos + 9));
        }
        val = (val << 7) | u64::from(b & 0x7F);
        if (b & 0x80) == 0 {
            return Some((val, pos + i + 1));
        }
    }
    None
}

fn decode_serial_value(rec: &[u8], pos: usize, st: u64) -> Option<(serde_json::Value, usize)> {
    match st {
        0 => Some((serde_json::Value::Null, 0)),
        1 => Some((serde_json::json!(*rec.get(pos)? as i8), 1)),
        2 => Some((
            serde_json::json!(i16::from_be_bytes(rec.get(pos..pos + 2)?.try_into().ok()?)),
            2,
        )),
        3 => {
            let b = rec.get(pos..pos + 3)?;
            let sign = if (b[0] & 0x80) != 0 { 0xFF } else { 0x00 };
            Some((
                serde_json::json!(i32::from_be_bytes([sign, b[0], b[1], b[2]])),
                3,
            ))
        }
        4 => Some((
            serde_json::json!(i32::from_be_bytes(rec.get(pos..pos + 4)?.try_into().ok()?)),
            4,
        )),
        5 => {
            let b = rec.get(pos..pos + 6)?;
            let sign = if (b[0] & 0x80) != 0 { 0xFF } else { 0x00 };
            Some((
                serde_json::json!(i64::from_be_bytes([
                    sign, sign, b[0], b[1], b[2], b[3], b[4], b[5]
                ])),
                6,
            ))
        }
        6 => Some((
            serde_json::json!(i64::from_be_bytes(rec.get(pos..pos + 8)?.try_into().ok()?)),
            8,
        )),
        7 => Some((
            serde_json::json!(f64::from_be_bytes(rec.get(pos..pos + 8)?.try_into().ok()?)),
            8,
        )),
        8 => Some((serde_json::json!(0), 0)),
        9 => Some((serde_json::json!(1), 0)),
        n if n >= 12 && n % 2 == 0 => {
            let len = usize::try_from((n - 12) / 2).ok()?;
            let slice = rec.get(pos..pos.checked_add(len)?)?;
            Some((
                serde_json::json!(format!("<blob {} bytes>", slice.len())),
                len,
            ))
        }
        n if n >= 13 && n % 2 == 1 => {
            let len = usize::try_from((n - 13) / 2).ok()?;
            let slice = rec.get(pos..pos.checked_add(len)?)?;
            Some((
                serde_json::json!(String::from_utf8_lossy(slice).into_owned()),
                len,
            ))
        }
        _ => Some((serde_json::Value::Null, 0)),
    }
}

fn val_str(v: &serde_json::Value) -> String {
    v.as_str()
        .map(ToString::to_string)
        .unwrap_or_else(|| v.to_string())
}
