use binray_core::{AnalyzerRegistry, FileKind, Severity, StreamConfig};
use binray_data::register_data_analyzers;

fn push_gguf_str(out: &mut Vec<u8>, s: &str) {
    out.extend_from_slice(&(s.len() as u64).to_le_bytes());
    out.extend_from_slice(s.as_bytes());
}

fn push_gguf_kv_str(out: &mut Vec<u8>, key: &str, val: &str) {
    push_gguf_str(out, key);
    out.extend_from_slice(&8u32.to_le_bytes());
    push_gguf_str(out, val);
}

fn push_gguf_kv_u32(out: &mut Vec<u8>, key: &str, val: u32) {
    push_gguf_str(out, key);
    out.extend_from_slice(&4u32.to_le_bytes());
    out.extend_from_slice(&val.to_le_bytes());
}

fn push_varint(out: &mut Vec<u8>, mut val: u64) {
    let mut tmp = Vec::new();
    loop {
        tmp.push((val & 0x7F) as u8);
        val >>= 7;
        if val == 0 {
            break;
        }
    }
    for (idx, b) in tmp.iter().rev().enumerate() {
        let cont = if idx + 1 < tmp.len() { 0x80 } else { 0 };
        out.push(b | cont);
    }
}

fn encode_sqlite_record(cols: &[SqliteVal<'_>]) -> Vec<u8> {
    enum Serial<'a> {
        Int1(i8),
        Text(&'a str),
    }
    let mut serials = Vec::new();
    let mut types_bytes = Vec::new();
    for c in cols {
        match c {
            SqliteVal::Int(v) => {
                push_varint(&mut types_bytes, 1);
                serials.push(Serial::Int1(*v as i8));
            }
            SqliteVal::Text(s) => {
                push_varint(&mut types_bytes, 13 + 2 * (s.len() as u64));
                serials.push(Serial::Text(s));
            }
        }
    }
    let mut hdr_bytes = Vec::new();
    let total_hdr = 1 + types_bytes.len() as u64;
    push_varint(&mut hdr_bytes, total_hdr);
    hdr_bytes.extend_from_slice(&types_bytes);

    let mut rec = hdr_bytes;
    for s in serials {
        match s {
            Serial::Int1(v) => rec.push(v as u8),
            Serial::Text(t) => rec.extend_from_slice(t.as_bytes()),
        }
    }
    rec
}

enum SqliteVal<'a> {
    Int(i64),
    Text(&'a str),
}

fn write_leaf_cell(page: &mut [u8], cell_off: usize, rowid: u64, cols: &[SqliteVal<'_>]) {
    let rec = encode_sqlite_record(cols);
    let mut cell = Vec::new();
    push_varint(&mut cell, rec.len() as u64);
    push_varint(&mut cell, rowid);
    cell.extend_from_slice(&rec);
    page[cell_off..cell_off + cell.len()].copy_from_slice(&cell);
}

#[test]
fn gguf_analyzer_parses_metadata_tensors_and_vram_table() {
    let mut gguf = Vec::new();
    gguf.extend_from_slice(b"GGUF");
    gguf.extend_from_slice(&3u32.to_le_bytes()); // v3
    gguf.extend_from_slice(&2u64.to_le_bytes()); // 2 tensors
    gguf.extend_from_slice(&5u64.to_le_bytes()); // 5 kv entries

    push_gguf_kv_str(&mut gguf, "general.architecture", "llama");
    push_gguf_kv_u32(&mut gguf, "llama.block_count", 32);
    push_gguf_kv_u32(&mut gguf, "llama.attention.head_count", 32);
    push_gguf_kv_u32(&mut gguf, "llama.attention.head_count_kv", 8);
    push_gguf_kv_u32(&mut gguf, "llama.embedding_length", 4096);

    // Tensor 0: blk.0.attn_q.weight [4096, 4096] Q4_K (type 12)
    push_gguf_str(&mut gguf, "blk.0.attn_q.weight");
    gguf.extend_from_slice(&2u32.to_le_bytes());
    gguf.extend_from_slice(&4096u64.to_le_bytes());
    gguf.extend_from_slice(&4096u64.to_le_bytes());
    gguf.extend_from_slice(&12u32.to_le_bytes());
    gguf.extend_from_slice(&0u64.to_le_bytes());

    // Tensor 1: output.weight [4096, 32000] F16 (type 1)
    push_gguf_str(&mut gguf, "output.weight");
    gguf.extend_from_slice(&2u32.to_le_bytes());
    gguf.extend_from_slice(&4096u64.to_le_bytes());
    gguf.extend_from_slice(&32000u64.to_le_bytes());
    gguf.extend_from_slice(&1u32.to_le_bytes());
    gguf.extend_from_slice(&1024u64.to_le_bytes());

    let mut registry = AnalyzerRegistry::new();
    register_data_analyzers(&mut registry);

    let report = registry.analyze_bytes(
        &gguf,
        Some("model.gguf".to_string()),
        StreamConfig::default(),
    );
    assert_eq!(report.overview.detected_kind, FileKind::Gguf);

    let details = &report.format_details["gguf"];
    assert_eq!(details["architecture"], "llama");
    assert_eq!(details["tensor_count"], 2);
    assert_eq!(details["vram_estimates"].as_array().unwrap().len(), 3);
    assert!(
        details["vram_estimates"][0]["kv_cache_mb"]
            .as_u64()
            .unwrap()
            > 0
    );
    assert!(report
        .findings
        .iter()
        .any(|f| f.id == "data.gguf_vram_summary"));
}

#[test]
fn safetensors_analyzer_parses_json_header_and_dtypes() {
    let header_json = br#"{"__metadata__":{"format":"pt"},"w1":{"dtype":"F16","shape":[1024,1024],"data_offsets":[0,2097152]},"w2":{"dtype":"F16","shape":[512],"data_offsets":[2097152,2098176]}}"#;
    let mut st = Vec::new();
    st.extend_from_slice(&(header_json.len() as u64).to_le_bytes());
    st.extend_from_slice(header_json);

    let mut registry = AnalyzerRegistry::new();
    register_data_analyzers(&mut registry);

    let report = registry.analyze_bytes(
        &st,
        Some("weights.safetensors".to_string()),
        StreamConfig::default(),
    );
    assert_eq!(report.overview.detected_kind, FileKind::Safetensors);

    let details = &report.format_details["safetensors"];
    assert_eq!(details["tensor_count"], 2);
    assert_eq!(details["parameter_count"], 1024 * 1024 + 512);
    assert_eq!(details["weights_bytes"], 2_098_176);
    assert_eq!(details["dtype_breakdown"]["F16"], 2);
}

#[test]
fn sqlite_analyzer_reads_schema_and_samples_user_table() {
    let mut db = vec![0u8; 1024];
    db[0..16].copy_from_slice(b"SQLite format 3\0");
    db[16..18].copy_from_slice(&512u16.to_be_bytes()); // page size 512
    db[28..32].copy_from_slice(&2u32.to_be_bytes()); // page count 2
    db[56..60].copy_from_slice(&1u32.to_be_bytes()); // UTF-8
    db[96..100].copy_from_slice(&3_045_000u32.to_be_bytes());

    // Page 1 (sqlite_schema) leaf B-tree header at offset 100
    db[100] = 0x0D;
    db[103..105].copy_from_slice(&1u16.to_be_bytes());
    db[108..110].copy_from_slice(&300u16.to_be_bytes());
    write_leaf_cell(
        &mut db[..512],
        300,
        1,
        &[
            SqliteVal::Text("table"),
            SqliteVal::Text("users"),
            SqliteVal::Text("users"),
            SqliteVal::Int(2),
            SqliteVal::Text("CREATE TABLE users(id INT, name TEXT)"),
        ],
    );

    // Page 2 (users) leaf B-tree header at offset 512
    db[512] = 0x0D;
    db[515..517].copy_from_slice(&2u16.to_be_bytes());
    db[520..522].copy_from_slice(&200u16.to_be_bytes());
    db[522..524].copy_from_slice(&300u16.to_be_bytes());
    write_leaf_cell(
        &mut db[512..1024],
        200,
        1,
        &[SqliteVal::Int(1), SqliteVal::Text("alice")],
    );
    write_leaf_cell(
        &mut db[512..1024],
        300,
        2,
        &[SqliteVal::Int(2), SqliteVal::Text("bob")],
    );

    let mut registry = AnalyzerRegistry::new();
    register_data_analyzers(&mut registry);

    let report =
        registry.analyze_bytes(&db, Some("app.sqlite".to_string()), StreamConfig::default());
    assert_eq!(report.overview.detected_kind, FileKind::Sqlite);

    let details = &report.format_details["sqlite"];
    assert_eq!(details["page_size"], 512);
    assert_eq!(details["schema_items"][0]["name"], "users");
    assert_eq!(details["sample_table"]["table_name"], "users");
    assert_eq!(details["sample_table"]["rows"][0][1], "alice");
    assert_eq!(details["sample_table"]["rows"][1][1], "bob");
}

#[test]
fn parquet_analyzer_decodes_thrift_footer_schema_and_row_groups() {
    let mut footer = Vec::new();
    // field 1: version = 2 (i32, zigzag=4)
    footer.extend_from_slice(&[0x15, 0x04]);
    // field 2: schema list (2 structs)
    footer.extend_from_slice(&[0x19, 0x2C]);
    // schema[0]: name="schema", num_children=1
    footer.push(0x48); // delta 4 -> fid 4, string
    footer.push(6);
    footer.extend_from_slice(b"schema");
    footer.extend_from_slice(&[0x15, 0x02]); // fid 5: num_children=1 (zigzag 2)
    footer.push(0x00);
    // schema[1]: physical_type=2 (INT64), rep=0 (REQUIRED), name="id"
    footer.extend_from_slice(&[0x15, 0x04]); // fid 1: INT64 (zigzag 4)
    footer.extend_from_slice(&[0x25, 0x00]); // fid 3: REQUIRED (zigzag 0)
    footer.push(0x18); // fid 4: string
    footer.push(2);
    footer.extend_from_slice(b"id");
    footer.push(0x00);
    // field 3: num_rows = 1000 (i64, zigzag=2000 -> 0xD0 0x0F)
    footer.extend_from_slice(&[0x16, 0xD0, 0x0F]);
    // field 4: row_groups list (1 struct)
    footer.extend_from_slice(&[0x19, 0x1C]);
    footer.extend_from_slice(&[0x19, 0x1C, 0x00]); // 1 column chunk
    footer.extend_from_slice(&[0x16, 0x80, 0x7D]); // total_byte_size = 8000 (zigzag=16000)
    footer.extend_from_slice(&[0x16, 0xD0, 0x0F]); // num_rows = 1000
    footer.push(0x00);
    // field 6 (delta 2 from 4): created_by = "binray-test"
    footer.push(0x28);
    footer.push(11);
    footer.extend_from_slice(b"binray-test");
    footer.push(0x00);

    let mut pq = Vec::new();
    pq.extend_from_slice(b"PAR1");
    pq.extend_from_slice(&footer);
    pq.extend_from_slice(&(footer.len() as u32).to_le_bytes());
    pq.extend_from_slice(b"PAR1");

    let mut registry = AnalyzerRegistry::new();
    register_data_analyzers(&mut registry);

    let report = registry.analyze_bytes(
        &pq,
        Some("events.parquet".to_string()),
        StreamConfig::default(),
    );
    assert_eq!(report.overview.detected_kind, FileKind::Parquet);

    let details = &report.format_details["parquet"];
    assert_eq!(details["version"], 2);
    assert_eq!(details["num_rows"], 1000);
    assert_eq!(details["created_by"], "binray-test");
    assert_eq!(details["schema"][1]["name"], "id");
    assert_eq!(details["schema"][1]["physical_type"], "INT64");
    assert_eq!(details["row_groups"][0]["total_byte_size"], 8000);
}

#[test]
fn malformed_sqlite_and_parquet_degrade_gracefully_in_registry() {
    let mut registry = AnalyzerRegistry::new();
    register_data_analyzers(&mut registry);

    let bad_sq = registry.analyze_bytes(b"SQLite format 3\0short", None, StreamConfig::default());
    assert_eq!(bad_sq.overview.detected_kind, FileKind::Sqlite);
    assert!(bad_sq
        .findings
        .iter()
        .any(|f| f.id == "parser.error" && f.severity == Severity::Medium));

    let bad_pq = registry.analyze_bytes(b"PAR1\x00\x00\x00\x00BAD!", None, StreamConfig::default());
    assert_eq!(bad_pq.overview.detected_kind, FileKind::Parquet);
    assert!(bad_pq
        .findings
        .iter()
        .any(|f| f.id == "parser.error" && f.severity == Severity::Medium));
}

#[test]
fn crafted_parquet_bool_list_and_gguf_nested_empty_array_fail_fast() {
    let mut registry = AnalyzerRegistry::new();
    register_data_analyzers(&mut registry);

    // Parquet footer with unknown field 15 (list of bools with count = 0xFFFF_FFFF)
    let pq_footer = vec![0xF9, 0xF1, 0xFF, 0xFF, 0xFF, 0xFF, 0x0F, 0x00];
    let mut pq = Vec::new();
    pq.extend_from_slice(b"PAR1");
    pq.extend_from_slice(&pq_footer);
    pq.extend_from_slice(&(pq_footer.len() as u32).to_le_bytes());
    pq.extend_from_slice(b"PAR1");

    let pq_report = registry.analyze_bytes(&pq, None, StreamConfig::default());
    assert!(pq_report.findings.iter().any(|f| f.id == "parser.error"));

    // GGUF with 1 KV containing an outer array of 5_000_000 empty arrays (budget = 2_000_000)
    let mut gguf = Vec::new();
    gguf.extend_from_slice(b"GGUF");
    gguf.extend_from_slice(&3u32.to_le_bytes());
    gguf.extend_from_slice(&0u64.to_le_bytes());
    gguf.extend_from_slice(&1u64.to_le_bytes());
    push_gguf_str(&mut gguf, "dos");
    gguf.extend_from_slice(&9u32.to_le_bytes()); // outer ARRAY
    gguf.extend_from_slice(&9u32.to_le_bytes()); // elem type ARRAY
    gguf.extend_from_slice(&5_000_000u64.to_le_bytes());

    let gguf_report = registry.analyze_bytes(&gguf, None, StreamConfig::default());
    assert!(gguf_report.findings.iter().any(|f| f.id == "parser.error"));
}
