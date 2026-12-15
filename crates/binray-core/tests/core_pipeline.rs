use binray_core::{
    detect_magic, AnalysisContext, AnalysisError, AnalyzerRegistry, FileKind, FormatAnalyzer,
    FormatOutput, IocKind, Severity, StreamConfig, StreamPipeline,
};

struct FailingElfAnalyzer;

impl FormatAnalyzer for FailingElfAnalyzer {
    fn name(&self) -> &'static str {
        "mock_elf"
    }

    fn supports(&self, kind: FileKind) -> bool {
        kind == FileKind::Elf
    }

    fn analyze(&self, _ctx: &AnalysisContext<'_>) -> Result<FormatOutput, AnalysisError> {
        Err(AnalysisError::new("corrupted ELF section table"))
    }
}

#[test]
fn detect_magic_all_variants() {
    assert_eq!(detect_magic(b""), FileKind::Unknown);
    assert_eq!(detect_magic(b"\x01\x02\x03\x04"), FileKind::Unknown);

    assert_eq!(detect_magic(b"\x7fELF\x02\x01\x01\x00"), FileKind::Elf);
    assert_eq!(detect_magic(b"MZ\x90\x00"), FileKind::Pe);
    assert_eq!(detect_magic(&[0xFE, 0xED, 0xFA, 0xCF]), FileKind::MachO);
    assert_eq!(detect_magic(&[0xCF, 0xFA, 0xED, 0xFE]), FileKind::MachO);
    assert_eq!(detect_magic(&[0xCA, 0xFE, 0xBA, 0xBE]), FileKind::MachO);
    assert_eq!(detect_magic(b"\0asm\x01\x00\x00\x00"), FileKind::Wasm);
    assert_eq!(detect_magic(b"%PDF-1.7\n"), FileKind::Pdf);
    assert_eq!(detect_magic(b"PK\x03\x04test"), FileKind::Zip);
    assert_eq!(detect_magic(b"PK\x05\x06test"), FileKind::Zip);

    let mut tar = vec![0u8; 512];
    tar[257..262].copy_from_slice(b"ustar");
    assert_eq!(detect_magic(&tar), FileKind::Tar);

    assert_eq!(detect_magic(&[0xD4, 0xC3, 0xB2, 0xA1]), FileKind::Pcap);
    assert_eq!(detect_magic(&[0xA1, 0xB2, 0x3C, 0x4D]), FileKind::Pcap);
    assert_eq!(
        detect_magic(b"\x0a\x0d\x0d\x0a\x00\x00\x00\x00"),
        FileKind::PcapNg
    );
    assert_eq!(detect_magic(b"SQLite format 3\0extra"), FileKind::Sqlite);
    assert_eq!(detect_magic(b"GGUF\x03\x00\x00\x00"), FileKind::Gguf);
    assert_eq!(detect_magic(b"PAR1\x00\x00"), FileKind::Parquet);

    let mut safetensors = Vec::new();
    safetensors.extend_from_slice(&32u64.to_le_bytes());
    safetensors.extend_from_slice(b"{\"__metadata__\":{}}");
    assert_eq!(detect_magic(&safetensors), FileKind::Safetensors);

    assert_eq!(
        detect_magic(b"#!/usr/bin/env python3\nprint('hi')\n"),
        FileKind::TextScript
    );
    assert_eq!(detect_magic(b"echo hello\n"), FileKind::TextScript);
}

#[test]
fn entropy_scanner_zero_uniform_and_chunk_invariance() {
    let zeros = vec![0u8; 5000];
    let mut p_zero = StreamPipeline::new(StreamConfig {
        window_size: 1024,
        ..StreamConfig::default()
    });
    p_zero.feed(&zeros);
    let zero_summary = p_zero.finish(None);
    assert_eq!(zero_summary.entropy.overall, 0.0);
    assert_eq!(zero_summary.entropy.high_entropy_windows, 0);
    assert_eq!(zero_summary.entropy.windows.len(), 5);
    assert!(zero_summary
        .entropy
        .windows
        .iter()
        .all(|w| w.entropy == 0.0));

    let mut uniform = Vec::with_capacity(5120);
    for _ in 0..20 {
        for b in 0..=255u8 {
            uniform.push(b);
        }
    }

    let mut whole = StreamPipeline::new(StreamConfig {
        window_size: 1024,
        ..StreamConfig::default()
    });
    whole.feed(&uniform);
    let whole_summary = whole.finish(Some("uniform.bin".to_string()));

    let mut byte_by_byte = StreamPipeline::new(StreamConfig {
        window_size: 1024,
        ..StreamConfig::default()
    });
    for b in &uniform {
        byte_by_byte.feed(std::slice::from_ref(b));
    }
    let chunked_summary = byte_by_byte.finish(Some("uniform.bin".to_string()));

    assert!((whole_summary.entropy.overall - 8.0).abs() < 1e-4);
    assert_eq!(whole_summary.entropy, chunked_summary.entropy);
    assert_eq!(
        whole_summary.overview.sha256,
        chunked_summary.overview.sha256
    );
    assert!(whole_summary.entropy.high_entropy_windows > 0);
}

#[test]
fn string_ioc_scanner_chunk_boundaries_and_validation() {
    let mut payload = Vec::new();
    payload.extend_from_slice(b"\x00\x01");
    payload.extend_from_slice(
        b"connect https://evil.example.org/drop.bin ip=192.168.10.42 bad=999.1.2.3 mail=soc@example.com",
    );
    payload.extend_from_slice(b"\x00\xff");
    payload.extend_from_slice(b"powershell -nop CreateRemoteThread");
    payload.extend_from_slice(b"\x00");

    let mut whole = StreamPipeline::new(StreamConfig::default());
    whole.feed(&payload);
    let whole_summary = whole.finish(None);

    let mut chunked = StreamPipeline::new(StreamConfig::default());
    for chunk in payload.chunks(3) {
        chunked.feed(chunk);
    }
    let chunked_summary = chunked.finish(None);

    assert_eq!(whole_summary.strings, chunked_summary.strings);
    assert_eq!(whole_summary.iocs, chunked_summary.iocs);
    assert_eq!(whole_summary.strings.len(), 2);
    assert_eq!(whole_summary.strings[0].offset, 2);

    let has_url = whole_summary
        .iocs
        .iter()
        .any(|i| i.kind == IocKind::Url && i.value == "https://evil.example.org/drop.bin");
    let has_valid_ip = whole_summary
        .iocs
        .iter()
        .any(|i| i.kind == IocKind::Ipv4 && i.value == "192.168.10.42");
    let has_invalid_ip = whole_summary
        .iocs
        .iter()
        .any(|i| i.kind == IocKind::Ipv4 && i.value == "999.1.2.3");
    let has_email = whole_summary
        .iocs
        .iter()
        .any(|i| i.kind == IocKind::Email && i.value == "soc@example.com");
    let has_ps = whole_summary
        .iocs
        .iter()
        .any(|i| i.kind == IocKind::SuspiciousIndicator && i.value == "powershell");
    let has_api = whole_summary
        .iocs
        .iter()
        .any(|i| i.kind == IocKind::SuspiciousIndicator && i.value == "CreateRemoteThread");

    assert!(has_url);
    assert!(has_valid_ip);
    assert!(!has_invalid_ip);
    assert!(has_email);
    assert!(has_ps);
    assert!(has_api);
}

#[test]
fn analyzer_registry_best_effort_on_failing_analyzer() {
    let mut registry = AnalyzerRegistry::new();
    registry.register(Box::new(FailingElfAnalyzer));

    let mut elf_bytes = b"\x7fELF\x02\x01\x01\x00".to_vec();
    elf_bytes.extend_from_slice(&[0u8; 32]);
    elf_bytes.extend_from_slice(b"http://c2.example.test/beacon\x00");

    let report = registry.analyze_bytes(
        &elf_bytes,
        Some("sample.elf".to_string()),
        StreamConfig::default(),
    );

    assert_eq!(report.overview.detected_kind, FileKind::Elf);
    assert_eq!(report.overview.sha256.len(), 64);
    assert!(report
        .iocs
        .iter()
        .any(|i| i.kind == IocKind::Url && i.value == "http://c2.example.test/beacon"));

    let parser_err = report.findings.iter().find(|f| f.id == "parser.error");
    assert!(parser_err.is_some());
    assert_eq!(parser_err.unwrap().severity, Severity::Medium);

    let json = serde_json::to_string(&report).expect("report should serialize to JSON");
    assert!(json.contains("\"parser.error\""));
}

#[test]
fn detect_magic_distinguishes_java_class_and_plain_mz_text() {
    assert_eq!(
        detect_magic(&[0xCA, 0xFE, 0xBA, 0xBE, 0, 0, 0, 65]),
        FileKind::Unknown
    );
    assert_eq!(
        detect_magic(&[0xCA, 0xFE, 0xBA, 0xBE, 0, 0, 0, 2]),
        FileKind::MachO
    );
    assert_eq!(
        detect_magic(b"MZ notes for release\n"),
        FileKind::TextScript
    );
}

#[test]
fn entropy_downsampling_preserves_full_file_span() {
    let mut pipeline = StreamPipeline::new(StreamConfig {
        window_size: 16,
        max_windows: 4,
        ..StreamConfig::default()
    });
    pipeline.feed(&[0x41u8; 160]);
    let summary = pipeline.finish(None);
    assert!(summary.entropy.windows.len() <= 4);
    assert_eq!(summary.entropy.windows[0].offset, 0);
    let covered: usize = summary.entropy.windows.iter().map(|w| w.length).sum();
    assert_eq!(covered, 160);
}

#[test]
fn utf16le_strings_are_extracted_across_chunk_splits() {
    let mut buf = vec![0x01]; // odd-offset alignment test
    for ch in b"PowerShell" {
        buf.push(*ch);
        buf.push(0);
    }
    buf.extend_from_slice(&[0xFF, 0xFF]);

    let mut pipeline = StreamPipeline::new(StreamConfig::default());
    for chunk in buf.chunks(3) {
        pipeline.feed(chunk);
    }
    let summary = pipeline.finish(None);
    assert!(summary
        .strings
        .iter()
        .any(|s| s.encoding == binray_core::StringEncoding::Utf16Le && s.value == "PowerShell"));
    assert!(summary
        .iocs
        .iter()
        .any(|i| i.kind == IocKind::SuspiciousIndicator && i.value == "PowerShell"));
}
