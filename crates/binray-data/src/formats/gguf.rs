use std::collections::BTreeMap;

use binray_core::{
    AnalysisContext, AnalysisError, FileKind, Finding, FormatAnalyzer, FormatOutput, Severity,
};

use crate::model::{estimate_vram_table, read_exact_at, ModelDetails, TensorInfo};

const MAX_HEADER_READ: usize = 16 * 1024 * 1024;
const MAX_STORED_METADATA: usize = 128;
const MAX_STORED_TENSORS: usize = 200;

pub struct GgufAnalyzer;

impl FormatAnalyzer for GgufAnalyzer {
    fn name(&self) -> &'static str {
        "gguf"
    }

    fn supports(&self, kind: FileKind) -> bool {
        kind == FileKind::Gguf
    }

    fn analyze(&self, ctx: &AnalysisContext<'_>) -> Result<FormatOutput, AnalysisError> {
        let len = ctx.source.len();
        if len < 24 {
            return Err(AnalysisError::new("truncated GGUF header"));
        }
        let read_len = len.min(MAX_HEADER_READ as u64) as usize;
        let buf = read_exact_at(ctx.source, 0, read_len)?;
        if &buf[0..4] != b"GGUF" {
            return Err(AnalysisError::new("invalid GGUF magic header"));
        }

        let mut r = GgufReader {
            buf: &buf,
            pos: 4,
            budget: 2_000_000,
        };
        let version = r.u32()?;
        if !matches!(version, 2 | 3) {
            return Err(AnalysisError::new(format!(
                "unsupported GGUF version: {version}"
            )));
        }
        let tensor_count = r.u64()?;
        let kv_count = r.u64()?;
        if kv_count > 10_000 {
            return Err(AnalysisError::new(
                "GGUF metadata KV count exceeds 10,000 limit",
            ));
        }

        let mut metadata = BTreeMap::new();
        for _ in 0..kv_count {
            let key = r.string()?;
            let vtype = r.u32()?;
            let val = r.value(vtype, 0)?;
            if metadata.len() < MAX_STORED_METADATA && !val.is_null() {
                metadata.insert(key, val);
            }
        }

        let total_tensors = tensor_count as usize;
        let mut tensors = Vec::new();
        let mut dtype_breakdown = BTreeMap::new();
        let mut parameter_count = 0u64;
        let mut weights_bytes = 0u64;

        for _ in 0..tensor_count.min(20_000) {
            let name = r.string()?;
            let n_dims = r.u32()? as usize;
            if n_dims > 8 {
                return Err(AnalysisError::new("GGUF tensor exceeds 8 dimensions"));
            }
            let mut shape = Vec::with_capacity(n_dims);
            let mut elements = 1u64;
            for _ in 0..n_dims {
                let d = r.u64()?;
                elements = elements.saturating_mul(d);
                shape.push(d);
            }
            let ggml_type = r.u32()?;
            let _offset = r.u64()?;

            let (dtype, block_size, type_bytes) = ggml_type_info(ggml_type);
            let size_bytes = elements.div_ceil(block_size).saturating_mul(type_bytes);
            parameter_count = parameter_count.saturating_add(elements);
            weights_bytes = weights_bytes.saturating_add(size_bytes);
            *dtype_breakdown.entry(dtype.to_string()).or_insert(0) += 1;

            if tensors.len() < MAX_STORED_TENSORS {
                tensors.push(TensorInfo {
                    name,
                    dtype: dtype.to_string(),
                    shape,
                    elements,
                    size_bytes,
                });
            }
        }

        let arch = metadata
            .get("general.architecture")
            .and_then(|v| v.as_str())
            .map(ToString::to_string);
        let prefix = arch.as_deref().unwrap_or("llama");
        let n_layers = meta_u64(&metadata, &format!("{prefix}.block_count"));
        let n_heads = meta_u64(&metadata, &format!("{prefix}.attention.head_count"));
        let n_kv_heads =
            meta_u64(&metadata, &format!("{prefix}.attention.head_count_kv")).or(n_heads);
        let head_dim =
            meta_u64(&metadata, &format!("{prefix}.attention.key_length")).or_else(|| {
                let embd = meta_u64(&metadata, &format!("{prefix}.embedding_length"))?;
                let heads = n_heads?.max(1);
                Some(embd / heads)
            });

        let vram_estimates = estimate_vram_table(weights_bytes, n_layers, n_kv_heads, head_dim);
        let vram_4k = vram_estimates.first().map(|v| v.total_mb).unwrap_or(0);
        let vram_32k = vram_estimates.last().map(|v| v.total_mb).unwrap_or(0);

        let findings = vec![Finding {
            id: "data.gguf_vram_summary".to_string(),
            category: "model".to_string(),
            severity: Severity::Info,
            title: format!("GGUF {} ({total_tensors} tensors, ~{:.2} GiB weights)", arch.as_deref().unwrap_or("model"), weights_bytes as f64 / (1024.0 * 1024.0 * 1024.0)),
            detail: format!("Estimated total VRAM: {vram_4k} MB @ 4K ctx, {vram_32k} MB @ 32K ctx (FP16 KV cache + 512 MB overhead)."),
            offset: None,
            evidence: None,
        }];

        let details = ModelDetails {
            format: "gguf".to_string(),
            architecture: arch,
            version: Some(version),
            tensor_count: total_tensors,
            parameter_count,
            weights_bytes,
            dtype_breakdown,
            metadata,
            vram_estimates,
            tensors,
            truncated_tensors: total_tensors > MAX_STORED_TENSORS,
        };
        let serialized = serde_json::to_value(&details)
            .map_err(|e| AnalysisError::new(format!("failed to serialize GGUF details: {e}")))?;

        Ok(FormatOutput {
            findings,
            details: serialized,
        })
    }
}

struct GgufReader<'a> {
    buf: &'a [u8],
    pos: usize,
    budget: usize,
}

impl<'a> GgufReader<'a> {
    fn tick(&mut self) -> Result<(), AnalysisError> {
        if self.budget == 0 {
            return Err(AnalysisError::new(
                "GGUF metadata complexity budget exceeded",
            ));
        }
        self.budget -= 1;
        Ok(())
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], AnalysisError> {
        let end = self
            .pos
            .checked_add(n)
            .filter(|&e| e <= self.buf.len())
            .ok_or_else(|| AnalysisError::new("truncated GGUF metadata or tensor table"))?;
        let s = &self.buf[self.pos..end];
        self.pos = end;
        Ok(s)
    }

    fn take_arr<const N: usize>(&mut self) -> Result<[u8; N], AnalysisError> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }

    fn u8(&mut self) -> Result<u8, AnalysisError> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, AnalysisError> {
        Ok(u16::from_le_bytes(self.take_arr::<2>()?))
    }
    fn u32(&mut self) -> Result<u32, AnalysisError> {
        Ok(u32::from_le_bytes(self.take_arr::<4>()?))
    }
    fn i32(&mut self) -> Result<i32, AnalysisError> {
        Ok(i32::from_le_bytes(self.take_arr::<4>()?))
    }
    fn f32(&mut self) -> Result<f32, AnalysisError> {
        Ok(f32::from_le_bytes(self.take_arr::<4>()?))
    }
    fn u64(&mut self) -> Result<u64, AnalysisError> {
        Ok(u64::from_le_bytes(self.take_arr::<8>()?))
    }
    fn i64(&mut self) -> Result<i64, AnalysisError> {
        Ok(i64::from_le_bytes(self.take_arr::<8>()?))
    }
    fn f64(&mut self) -> Result<f64, AnalysisError> {
        Ok(f64::from_le_bytes(self.take_arr::<8>()?))
    }

    fn string(&mut self) -> Result<String, AnalysisError> {
        let len = usize::try_from(self.u64()?)
            .map_err(|_| AnalysisError::new("GGUF string length overflow"))?;
        if len > 1_048_576 {
            return Err(AnalysisError::new("GGUF string exceeds 1 MB limit"));
        }
        Ok(String::from_utf8_lossy(self.take(len)?).into_owned())
    }

    fn value(&mut self, vtype: u32, depth: usize) -> Result<serde_json::Value, AnalysisError> {
        if depth > 4 {
            return Err(AnalysisError::new("GGUF nested array depth exceeded"));
        }
        self.tick()?;
        Ok(match vtype {
            0 => serde_json::json!(self.u8()?),
            1 => serde_json::json!(self.u8()? as i8),
            2 => serde_json::json!(self.u16()?),
            3 => serde_json::json!(self.u16()? as i16),
            4 => serde_json::json!(self.u32()?),
            5 => serde_json::json!(self.i32()?),
            6 => serde_json::json!(self.f32()?),
            7 => serde_json::json!(self.u8()? != 0),
            8 => {
                let s = self.string()?;
                if s.len() <= 256 {
                    serde_json::json!(s)
                } else {
                    serde_json::json!(format!("[string len={}]", s.len()))
                }
            }
            9 => {
                let elem_type = self.u32()?;
                let count = self.u64()?;
                for _ in 0..count {
                    let _ = self.value(elem_type, depth + 1)?;
                }
                serde_json::json!(format!("[array len={count}]"))
            }
            10 => serde_json::json!(self.u64()?),
            11 => serde_json::json!(self.i64()?),
            12 => serde_json::json!(self.f64()?),
            _ => {
                return Err(AnalysisError::new(format!(
                    "unknown GGUF metadata type {vtype}"
                )))
            }
        })
    }
}

fn meta_u64(meta: &BTreeMap<String, serde_json::Value>, key: &str) -> Option<u64> {
    meta.get(key).and_then(|v| v.as_u64())
}

fn ggml_type_info(t: u32) -> (&'static str, u64, u64) {
    match t {
        0 => ("F32", 1, 4),
        1 => ("F16", 1, 2),
        2 => ("Q4_0", 32, 18),
        3 => ("Q4_1", 32, 20),
        6 => ("Q5_0", 32, 22),
        7 => ("Q5_1", 32, 24),
        8 => ("Q8_0", 32, 34),
        9 => ("Q8_1", 32, 36),
        10 => ("Q2_K", 256, 84),
        11 => ("Q3_K", 256, 110),
        12 => ("Q4_K", 256, 144),
        13 => ("Q5_K", 256, 176),
        14 => ("Q6_K", 256, 210),
        15 => ("Q8_K", 256, 292),
        30 => ("BF16", 1, 2),
        _ => ("UNKNOWN", 1, 2),
    }
}
