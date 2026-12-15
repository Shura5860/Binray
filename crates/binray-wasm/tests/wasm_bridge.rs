use binray_core::FileKind;
use binray_wasm::detect_file_kind;
use binray_wasm::registry::{analyze_slice_report, enabled_modules};

#[test]
fn enabled_modules_includes_default_features() {
    let modules = enabled_modules();
    assert!(modules.contains(&"core"));
    assert!(modules.contains(&"binary"));
    assert!(modules.contains(&"doc"));
    assert!(modules.contains(&"net"));
    assert!(modules.contains(&"data"));
}

#[test]
fn detect_file_kind_returns_snake_case_name() {
    assert_eq!(detect_file_kind(b"\x7fELF\x02\x01\x01\x00"), "elf");
    assert_eq!(detect_file_kind(b"%PDF-1.7\n"), "pdf");
    assert_eq!(detect_file_kind(b""), "unknown");
}

#[test]
fn analyze_slice_report_dispatches_binary_and_doc() {
    let wasm = b"\0asm\x01\x00\x00\x00";
    let wasm_report = analyze_slice_report(wasm, Some("tiny.wasm".to_string()));
    assert_eq!(wasm_report.overview.detected_kind, FileKind::Wasm);
    assert_eq!(wasm_report.format_details["wasm"]["format"], "wasm");
    serde_json::to_string(&wasm_report).expect("WASM report serializes cleanly");

    let pdf = b"%PDF-1.7\n1 0 obj\n<< /OpenAction 2 0 R /URI (https://example.test/x) >>\nendobj\n%%EOF\n";
    let pdf_report = analyze_slice_report(pdf, Some("sample.pdf".to_string()));
    assert_eq!(pdf_report.overview.detected_kind, FileKind::Pdf);
    assert!(pdf_report
        .findings
        .iter()
        .any(|f| f.id == "pdf.open_action"));
    serde_json::to_string(&pdf_report).expect("PDF report serializes cleanly");
}
