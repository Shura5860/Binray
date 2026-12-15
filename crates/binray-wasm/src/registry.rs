use binray_core::{AnalyzerRegistry, AutopsyReport, StreamConfig};

/// Builds an [`AnalyzerRegistry`] populated with the feature-enabled format crates.
pub fn build_registry() -> AnalyzerRegistry {
    let mut registry = AnalyzerRegistry::new();

    #[cfg(feature = "binary")]
    binray_binary::register_binary_analyzers(&mut registry);

    #[cfg(feature = "doc")]
    binray_doc::register_doc_analyzers(&mut registry);

    #[cfg(feature = "net")]
    binray_net::register_net_analyzers(&mut registry);

    #[cfg(feature = "data")]
    binray_data::register_data_analyzers(&mut registry);

    registry
}

/// Lists the analyzer modules compiled into this WASM build.
pub fn enabled_modules() -> Vec<&'static str> {
    let mut modules = vec!["core"];

    #[cfg(feature = "binary")]
    modules.push("binary");

    #[cfg(feature = "doc")]
    modules.push("doc");

    #[cfg(feature = "net")]
    modules.push("net");

    #[cfg(feature = "data")]
    modules.push("data");

    modules
}

/// Runs the full streaming + format-specific analysis on an in-memory byte slice.
pub fn analyze_slice_report(bytes: &[u8], file_name: Option<String>) -> AutopsyReport {
    let registry = build_registry();
    registry.analyze_bytes(bytes, file_name, StreamConfig::default())
}
