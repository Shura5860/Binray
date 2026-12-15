use binray_core::{AutopsyReport, StreamConfig, StreamPipeline, SCHEMA_VERSION};
use serde::Serialize;
use wasm_bindgen::prelude::*;

use crate::js_source::JsCallbackSource;
use crate::registry::build_registry;

/// Incremental streaming session for analyzing large files from a Web Worker without full copies.
#[wasm_bindgen]
pub struct StreamingSession {
    pipeline: Option<StreamPipeline>,
    file_name: Option<String>,
    total_size: u64,
}

#[wasm_bindgen]
impl StreamingSession {
    #[wasm_bindgen(constructor)]
    pub fn new(file_name: Option<String>, total_size: f64) -> Self {
        let clamped = if total_size.is_finite() && total_size > 0.0 {
            total_size as u64
        } else {
            0
        };
        Self {
            pipeline: Some(StreamPipeline::new(StreamConfig::default())),
            file_name,
            total_size: clamped,
        }
    }

    /// Feeds the next sequential chunk of bytes into the streaming pipeline.
    pub fn feed(&mut self, chunk: &[u8]) -> Result<(), JsValue> {
        let pipeline = self
            .pipeline
            .as_mut()
            .ok_or_else(|| JsValue::from_str("StreamingSession has already finished"))?;
        pipeline.feed(chunk);
        Ok(())
    }

    /// Finalizes streaming and runs format analyzers using a JS `read_at(offset, len)` reader.
    pub fn finish_with_reader(&mut self, read_at: &js_sys::Function) -> Result<JsValue, JsValue> {
        let report = self.finalize_report(Some(read_at))?;
        to_js_value(&report)
    }

    /// Finalizes streaming with a JS reader and returns a serialized JSON string.
    pub fn finish_with_reader_json(
        &mut self,
        read_at: &js_sys::Function,
    ) -> Result<String, JsValue> {
        let report = self.finalize_report(Some(read_at))?;
        serde_json::to_string(&report)
            .map_err(|e| JsValue::from_str(&format!("JSON serialization failed: {e}")))
    }

    /// Finalizes streaming telemetry only, skipping random-access format analyzers.
    pub fn finish_stream_only(&mut self) -> Result<JsValue, JsValue> {
        let report = self.finalize_report(None)?;
        to_js_value(&report)
    }

    fn finalize_report(
        &mut self,
        reader: Option<&js_sys::Function>,
    ) -> Result<AutopsyReport, JsValue> {
        let pipeline = self
            .pipeline
            .take()
            .ok_or_else(|| JsValue::from_str("StreamingSession has already finished"))?;
        let summary = pipeline.finish(self.file_name.clone());

        match reader {
            Some(read_fn) => {
                let effective_len = self.total_size.max(summary.overview.size);
                let source = JsCallbackSource::new(effective_len, read_fn.clone());
                let registry = build_registry();
                Ok(registry.finalize_with_source(summary, &source))
            }
            None => Ok(AutopsyReport {
                schema_version: SCHEMA_VERSION,
                overview: summary.overview,
                entropy: summary.entropy,
                strings: summary.strings,
                iocs: summary.iocs,
                findings: summary.findings,
                format_details: serde_json::Value::Null,
            }),
        }
    }
}

pub(crate) fn to_js_value<T: Serialize>(value: &T) -> Result<JsValue, JsValue> {
    let serializer = serde_wasm_bindgen::Serializer::json_compatible();
    value
        .serialize(&serializer)
        .map_err(|e| JsValue::from_str(&format!("WASM value serialization failed: {e}")))
}
