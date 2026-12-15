#[must_use]
pub fn build_sample_gguf() -> Vec<u8> {
    let mut gguf = Vec::new();
    gguf.extend_from_slice(b"GGUF");
    gguf.extend_from_slice(&3u32.to_le_bytes());
    gguf.extend_from_slice(&2u64.to_le_bytes());
    gguf.extend_from_slice(&6u64.to_le_bytes());

    push_gguf_kv_str(&mut gguf, "general.architecture", "llama");
    push_gguf_kv_str(&mut gguf, "general.name", "Llama-3-8B-Sample");
    push_gguf_kv_u32(&mut gguf, "llama.block_count", 32);
    push_gguf_kv_u32(&mut gguf, "llama.attention.head_count", 32);
    push_gguf_kv_u32(&mut gguf, "llama.attention.head_count_kv", 8);
    push_gguf_kv_u32(&mut gguf, "llama.embedding_length", 4096);

    push_gguf_str(&mut gguf, "blk.0.attn_q.weight");
    gguf.extend_from_slice(&2u32.to_le_bytes());
    gguf.extend_from_slice(&4096u64.to_le_bytes());
    gguf.extend_from_slice(&4096u64.to_le_bytes());
    gguf.extend_from_slice(&12u32.to_le_bytes()); // Q4_K
    gguf.extend_from_slice(&0u64.to_le_bytes());

    push_gguf_str(&mut gguf, "output.weight");
    gguf.extend_from_slice(&2u32.to_le_bytes());
    gguf.extend_from_slice(&4096u64.to_le_bytes());
    gguf.extend_from_slice(&32000u64.to_le_bytes());
    gguf.extend_from_slice(&1u32.to_le_bytes()); // F16
    gguf.extend_from_slice(&1024u64.to_le_bytes());
    gguf
}

#[must_use]
pub fn build_sample_sqlite() -> Vec<u8> {
    let mut db = vec![0u8; 1024];
    db[0..16].copy_from_slice(b"SQLite format 3\0");
    db[16..18].copy_from_slice(&512u16.to_be_bytes());
    db[28..32].copy_from_slice(&2u32.to_be_bytes());
    db[56..60].copy_from_slice(&1u32.to_be_bytes());
    db[96..100].copy_from_slice(&3_045_000u32.to_be_bytes());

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
            SqliteVal::Text("CREATE TABLE users(id INT, handle TEXT)"),
        ],
    );

    db[512] = 0x0D;
    db[515..517].copy_from_slice(&3u16.to_be_bytes());
    db[520..522].copy_from_slice(&150u16.to_be_bytes());
    db[522..524].copy_from_slice(&240u16.to_be_bytes());
    db[524..526].copy_from_slice(&330u16.to_be_bytes());
    write_leaf_cell(
        &mut db[512..1024],
        150,
        1,
        &[SqliteVal::Int(1), SqliteVal::Text("alice")],
    );
    write_leaf_cell(
        &mut db[512..1024],
        240,
        2,
        &[SqliteVal::Int(2), SqliteVal::Text("bob")],
    );
    write_leaf_cell(
        &mut db[512..1024],
        330,
        3,
        &[SqliteVal::Int(3), SqliteVal::Text("charlie")],
    );
    db
}

#[must_use]
pub fn build_sample_parquet() -> Vec<u8> {
    let mut footer = Vec::new();
    footer.extend_from_slice(&[0x15, 0x04]); // version = 2
    footer.extend_from_slice(&[0x19, 0x2C]); // schema: 2 elements
    footer.push(0x48);
    footer.push(6);
    footer.extend_from_slice(b"schema");
    footer.extend_from_slice(&[0x15, 0x02, 0x00]);
    footer.extend_from_slice(&[0x15, 0x04, 0x25, 0x00, 0x18, 2]);
    footer.extend_from_slice(b"id");
    footer.push(0x00);
    footer.extend_from_slice(&[0x16, 0xD0, 0x0F]); // num_rows = 1000
    footer.extend_from_slice(&[
        0x19, 0x1C, 0x19, 0x1C, 0x00, 0x16, 0x80, 0x7D, 0x16, 0xD0, 0x0F, 0x00,
    ]);
    footer.push(0x28);
    footer.push(14);
    footer.extend_from_slice(b"binray-samples");
    footer.push(0x00);

    let mut pq = Vec::new();
    pq.extend_from_slice(b"PAR1");
    pq.extend_from_slice(&footer);
    pq.extend_from_slice(&(footer.len() as u32).to_le_bytes());
    pq.extend_from_slice(b"PAR1");
    pq
}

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

enum SqliteVal<'a> {
    Int(i64),
    Text(&'a str),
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

fn write_leaf_cell(page: &mut [u8], cell_off: usize, rowid: u64, cols: &[SqliteVal<'_>]) {
    let mut types = Vec::new();
    let mut body = Vec::new();
    for c in cols {
        match c {
            SqliteVal::Int(v) => {
                push_varint(&mut types, 1);
                body.push(*v as i8 as u8);
            }
            SqliteVal::Text(s) => {
                push_varint(&mut types, 13 + 2 * (s.len() as u64));
                body.extend_from_slice(s.as_bytes());
            }
        }
    }
    let mut rec = Vec::new();
    push_varint(&mut rec, 1 + types.len() as u64);
    rec.extend_from_slice(&types);
    rec.extend_from_slice(&body);

    let mut cell = Vec::new();
    push_varint(&mut cell, rec.len() as u64);
    push_varint(&mut cell, rowid);
    cell.extend_from_slice(&rec);
    page[cell_off..cell_off + cell.len()].copy_from_slice(&cell);
}
