use binray_binary::register_binary_analyzers;
use binray_core::{AnalyzerRegistry, StreamConfig};
use binray_data::register_data_analyzers;
use binray_doc::register_doc_analyzers;
use binray_net::register_net_analyzers;
use binray_samples::{all_samples, write_all};

#[test]
fn all_generated_samples_parse_cleanly_without_parser_errors() {
    let mut registry = AnalyzerRegistry::new();
    register_binary_analyzers(&mut registry);
    register_doc_analyzers(&mut registry);
    register_net_analyzers(&mut registry);
    register_data_analyzers(&mut registry);

    let samples = all_samples();
    assert_eq!(samples.len(), 8);

    for sample in samples {
        let report = registry.analyze_bytes(
            &sample.bytes,
            Some(sample.spec.file_name.to_string()),
            StreamConfig::default(),
        );
        assert_eq!(
            report.overview.detected_kind, sample.spec.expected_kind,
            "unexpected FileKind for {}",
            sample.spec.file_name
        );
        assert!(
            !report.findings.iter().any(|f| f.id == "parser.error"),
            "sample {} produced parser.error: {:?}",
            sample.spec.file_name,
            report.findings
        );
        assert!(
            !report.format_details.is_null(),
            "sample {} produced null format_details",
            sample.spec.file_name
        );
    }
}

#[test]
fn write_all_creates_files_and_manifest_in_temp_dir() {
    let dir = std::env::temp_dir().join(format!("binray-samples-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);

    let entries = write_all(&dir).expect("write_all should succeed");
    assert_eq!(entries.len(), 8);
    assert!(dir.join("manifest.json").exists());
    for entry in &entries {
        assert!(dir.join(&entry.file_name).exists());
        assert_eq!(entry.sha256.len(), 64);
    }

    let _ = std::fs::remove_dir_all(&dir);
}
