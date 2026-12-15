use std::collections::BTreeMap;

use binray_core::{AnalysisError, ByteSource};
use serde::{Deserialize, Serialize};

const DEFAULT_OVERHEAD_MB: u64 = 512;
const CONTEXT_LENGTHS: [u64; 3] = [4096, 8192, 32768];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TensorInfo {
    pub name: String,
    pub dtype: String,
    pub shape: Vec<u64>,
    pub elements: u64,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VramEstimate {
    pub context_length: u64,
    pub weights_mb: u64,
    pub kv_cache_mb: u64,
    pub overhead_mb: u64,
    pub total_mb: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ModelDetails {
    pub format: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub architecture: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<u32>,
    pub tensor_count: usize,
    pub parameter_count: u64,
    pub weights_bytes: u64,
    pub dtype_breakdown: BTreeMap<String, usize>,
    pub metadata: BTreeMap<String, serde_json::Value>,
    pub vram_estimates: Vec<VramEstimate>,
    pub tensors: Vec<TensorInfo>,
    pub truncated_tensors: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SqliteSchemaItem {
    pub object_type: String,
    pub name: String,
    pub table_name: String,
    pub root_page: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sql: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SqliteSampleTable {
    pub table_name: String,
    pub rows: Vec<Vec<serde_json::Value>>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SqliteDetails {
    pub page_size: u32,
    pub page_count: u32,
    pub text_encoding: String,
    pub sqlite_version: String,
    pub schema_items: Vec<SqliteSchemaItem>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sample_table: Option<SqliteSampleTable>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParquetColumn {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub physical_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub repetition: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub num_children: Option<i32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParquetRowGroup {
    pub num_rows: i64,
    pub total_byte_size: i64,
    pub column_chunks: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParquetDetails {
    pub version: i32,
    pub num_rows: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created_by: Option<String>,
    pub schema: Vec<ParquetColumn>,
    pub row_groups: Vec<ParquetRowGroup>,
}

pub fn estimate_vram_table(
    weights_bytes: u64,
    n_layers: Option<u64>,
    n_kv_heads: Option<u64>,
    head_dim: Option<u64>,
) -> Vec<VramEstimate> {
    let weights_mb = weights_bytes.div_ceil(1024 * 1024);
    CONTEXT_LENGTHS
        .into_iter()
        .map(|ctx| {
            let kv_bytes = match (n_layers, n_kv_heads, head_dim) {
                (Some(l), Some(h), Some(d)) => 2u64
                    .saturating_mul(2)
                    .saturating_mul(l)
                    .saturating_mul(h)
                    .saturating_mul(d)
                    .saturating_mul(ctx),
                _ => 0,
            };
            let kv_cache_mb = kv_bytes.div_ceil(1024 * 1024);
            let total_mb = weights_mb
                .saturating_add(kv_cache_mb)
                .saturating_add(DEFAULT_OVERHEAD_MB);
            VramEstimate {
                context_length: ctx,
                weights_mb,
                kv_cache_mb,
                overhead_mb: DEFAULT_OVERHEAD_MB,
                total_mb,
            }
        })
        .collect()
}

pub fn read_exact_at(
    source: &dyn ByteSource,
    offset: u64,
    len: usize,
) -> Result<Vec<u8>, AnalysisError> {
    let mut buf = vec![0u8; len];
    let mut pos = 0usize;
    while pos < len {
        let n = source.read_at(offset + pos as u64, &mut buf[pos..])?;
        if n == 0 {
            return Err(AnalysisError::new(
                "unexpected EOF while reading data structure",
            ));
        }
        pos += n;
    }
    Ok(buf)
}
