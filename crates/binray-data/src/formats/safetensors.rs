use std::collections::BTreeMap;

use binray_core::{
    AnalysisContext, AnalysisError, FileKind, Finding, FormatAnalyzer, FormatOutput, Severity,
};

use crate::model::{estimate_vram_table, read_exact_at, ModelDetails, TensorInfo};

const MAX_SAFETENSORS_HEADER: u64 = 32 * 1024 * 1024;
const MAX_STORED_TENSORS: usize = 200;

pub struct SafetensorsAnalyzer;

impl FormatAnalyzer for SafetensorsAnalyzer {
    fn name(&self) -> &'static str {
        "safetensors"
    }

    fn supports(&self, kind: FileKind) -> bool {
        kind == FileKind::Safetensors
    }

    fn analyze(&self, ctx: &AnalysisContext<'_>) -> Result<FormatOutput, AnalysisError> {
        let total = ctx.source.len();
        if total < 9 {
            return Err(AnalysisError::new("truncated Safetensors header"));
        }

        let len_buf = read_exact_at(ctx.source, 0, 8)?;
        let header_len = u64::from_le_bytes([
            len_buf[0], len_buf[1], len_buf[2], len_buf[3], len_buf[4], len_buf[5], len_buf[6],
            len_buf[7],
        ]);
        if header_len == 0 || header_len > MAX_SAFETENSORS_HEADER || 8 + header_len > total {
            return Err(AnalysisError::new("invalid Safetensors JSON header length"));
        }

        let header_bytes = read_exact_at(ctx.source, 8, header_len as usize)?;
        let json: serde_json::Value = serde_json::from_slice(&header_bytes)
            .map_err(|e| AnalysisError::new(format!("invalid Safetensors JSON header: {e}")))?;
        let obj = json
            .as_object()
            .ok_or_else(|| AnalysisError::new("Safetensors header must be a JSON object"))?;

        let mut metadata = BTreeMap::new();
        if let Some(meta_obj) = obj.get("__metadata__").and_then(|v| v.as_object()) {
            for (k, v) in meta_obj.iter().take(64) {
                metadata.insert(k.clone(), v.clone());
            }
        }

        let mut tensors = Vec::new();
        let mut dtype_breakdown = BTreeMap::new();
        let mut tensor_count = 0usize;
        let mut parameter_count = 0u64;
        let mut weights_bytes = 0u64;

        for (name, val) in obj {
            if name == "__metadata__" {
                continue;
            }
            let Some(entry) = val.as_object() else {
                continue;
            };
            let dtype = entry
                .get("dtype")
                .and_then(|v| v.as_str())
                .unwrap_or("UNKNOWN")
                .to_string();
            let shape: Vec<u64> = entry
                .get("shape")
                .and_then(|v| v.as_array())
                .map(|arr| arr.iter().filter_map(|x| x.as_u64()).collect())
                .unwrap_or_default();
            let elements = if shape.is_empty() {
                0
            } else {
                shape.iter().copied().fold(1u64, u64::saturating_mul)
            };
            let size_bytes = entry
                .get("data_offsets")
                .and_then(|v| v.as_array())
                .and_then(|arr| Some((arr.first()?.as_u64()?, arr.get(1)?.as_u64()?)))
                .map(|(s, e)| e.saturating_sub(s))
                .unwrap_or_else(|| elements.saturating_mul(dtype_elem_bytes(&dtype)));

            tensor_count += 1;
            parameter_count = parameter_count.saturating_add(elements);
            weights_bytes = weights_bytes.saturating_add(size_bytes);
            *dtype_breakdown.entry(dtype.clone()).or_insert(0) += 1;

            if tensors.len() < MAX_STORED_TENSORS {
                tensors.push(TensorInfo {
                    name: name.clone(),
                    dtype,
                    shape,
                    elements,
                    size_bytes,
                });
            }
        }

        let vram_estimates = estimate_vram_table(weights_bytes, None, None, None);
        let findings = vec![Finding {
            id: "data.safetensors_summary".to_string(),
            category: "model".to_string(),
            severity: Severity::Info,
            title: format!("Safetensors model ({tensor_count} tensors, {parameter_count} params)"),
            detail: format!(
                "Total tensor weight payload: {} bytes (~{:.2} MB).",
                weights_bytes,
                weights_bytes as f64 / (1024.0 * 1024.0)
            ),
            offset: None,
            evidence: None,
        }];

        let details = ModelDetails {
            format: "safetensors".to_string(),
            architecture: None,
            version: None,
            tensor_count,
            parameter_count,
            weights_bytes,
            dtype_breakdown,
            metadata,
            vram_estimates,
            tensors,
            truncated_tensors: tensor_count > MAX_STORED_TENSORS,
        };
        let serialized = serde_json::to_value(&details)
            .map_err(|e| AnalysisError::new(format!("failed to serialize Safetensors: {e}")))?;

        Ok(FormatOutput {
            findings,
            details: serialized,
        })
    }
}

fn dtype_elem_bytes(dtype: &str) -> u64 {
    match dtype {
        "F64" | "I64" | "U64" => 8,
        "F32" | "I32" | "U32" => 4,
        "F16" | "BF16" | "I16" | "U16" => 2,
        _ => 1,
    }
}
