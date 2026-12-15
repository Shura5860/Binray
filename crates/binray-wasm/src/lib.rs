pub mod js_source;
pub mod registry;
pub mod session;

use binray_core::{detect_magic, SCHEMA_VERSION};
use serde::Serialize;
use wasm_bindgen::prelude::*;

use registry::{analyze_slice_report, enabled_modules};
use session::to_js_value;
pub use session::StreamingSession;

#[derive(Serialize)]
struct EngineInfo {
    schema_version: u32,
    modules: Vec<&'static str>,
}

/// Returns build metadata including schema version and enabled analyzer modules.
#[wasm_bindgen]
pub fn engine_info() -> Result<JsValue, JsValue> {
    let info = EngineInfo {
        schema_version: SCHEMA_VERSION,
        modules: enabled_modules(),
    };
    to_js_value(&info)
}

/// Detects the snake_case file kind name from leading header bytes.
#[wasm_bindgen]
pub fn detect_file_kind(header: &[u8]) -> String {
    let kind = detect_magic(header);
    serde_json::to_string(&kind)
        .map(|s| s.trim_matches('"').to_string())
        .unwrap_or_else(|_| "unknown".to_string())
}

/// Analyzes a full in-memory buffer and returns the `AutopsyReport` as a JS object.
#[wasm_bindgen]
pub fn analyze_bytes(bytes: &[u8], file_name: Option<String>) -> Result<JsValue, JsValue> {
    let report = analyze_slice_report(bytes, file_name);
    to_js_value(&report)
}

/// Analyzes a full in-memory buffer and returns the `AutopsyReport` as a JSON string.
#[wasm_bindgen]
pub fn analyze_bytes_json(bytes: &[u8], file_name: Option<String>) -> Result<String, JsValue> {
    let report = analyze_slice_report(bytes, file_name);
    serde_json::to_string(&report)
        .map_err(|e| JsValue::from_str(&format!("JSON serialization failed: {e}")))
}
