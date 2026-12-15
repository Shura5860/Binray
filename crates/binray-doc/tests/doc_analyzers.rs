use binray_core::{AnalyzerRegistry, FileKind, Severity, StreamConfig};
use binray_doc::register_doc_analyzers;

fn push_zip_cd_entry(
    out: &mut Vec<u8>,
    name: &str,
    compressed_size: u32,
    uncompressed_size: u32,
    method: u16,
) {
    out.extend_from_slice(&[0x50, 0x4B, 0x01, 0x02]); // Central dir signature
    out.extend_from_slice(&20u16.to_le_bytes()); // version made by
    out.extend_from_slice(&20u16.to_le_bytes()); // version needed
    out.extend_from_slice(&0u16.to_le_bytes()); // flags
    out.extend_from_slice(&method.to_le_bytes()); // method
    out.extend_from_slice(&0u16.to_le_bytes()); // mod time
    out.extend_from_slice(&0u16.to_le_bytes()); // mod date
    out.extend_from_slice(&0u32.to_le_bytes()); // crc32
    out.extend_from_slice(&compressed_size.to_le_bytes());
    out.extend_from_slice(&uncompressed_size.to_le_bytes());
    out.extend_from_slice(&(name.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // extra len
    out.extend_from_slice(&0u16.to_le_bytes()); // comment len
    out.extend_from_slice(&0u16.to_le_bytes()); // disk start
    out.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
    out.extend_from_slice(&0u32.to_le_bytes()); // external attrs
    out.extend_from_slice(&0u32.to_le_bytes()); // local header offset
    out.extend_from_slice(name.as_bytes());
}

fn push_tar_entry(out: &mut Vec<u8>, name: &str, data: &[u8], typeflag: u8, linkname: &str) {
    let mut hdr = [0u8; 512];
    hdr[..name.len()].copy_from_slice(name.as_bytes());
    let size_octal = format!("{:011o}\0", data.len());
    hdr[124..136].copy_from_slice(size_octal.as_bytes());
    hdr[156] = typeflag;
    hdr[157..157 + linkname.len()].copy_from_slice(linkname.as_bytes());
    hdr[257..263].copy_from_slice(b"ustar\0");
    out.extend_from_slice(&hdr);

    if !data.is_empty() {
        out.extend_from_slice(data);
        let rem = data.len() % 512;
        if rem != 0 {
            out.extend_from_slice(&vec![0u8; 512 - rem]);
        }
    }
}

#[test]
fn pdf_analyzer_detects_js_obfuscation_openaction_and_uris() {
    let pdf = b"%PDF-1.7\n\
1 0 obj\n<< /Type /Catalog /OpenAction 2 0 R /Producer (BinrayGen) >>\nendobj\n\
2 0 obj\n<< /S /#4aavaScript /JS (app.alert(1)) /URI (https://phish.example.test/login) >>\nendobj\n\
%%EOF\n\
3 0 obj\n<< /Type /Page >>\nendobj\n\
%%EOF\n";

    let mut registry = AnalyzerRegistry::new();
    register_doc_analyzers(&mut registry);

    let report = registry.analyze_bytes(
        pdf,
        Some("suspicious.pdf".to_string()),
        StreamConfig::default(),
    );
    assert_eq!(report.overview.detected_kind, FileKind::Pdf);

    let details = &report.format_details["pdf"];
    assert_eq!(details["metadata"]["version"], "1.7");
    assert_eq!(details["metadata"]["producer"], "BinrayGen");
    assert_eq!(details["metadata"]["incremental_updates"], 1);
    assert_eq!(details["metadata"]["page_count_estimate"], 1);
    assert_eq!(details["uris"][0], "https://phish.example.test/login");

    assert!(report
        .findings
        .iter()
        .any(|f| f.id == "pdf.javascript" && f.severity == Severity::High));
    assert!(report
        .findings
        .iter()
        .any(|f| f.id == "pdf.open_action" && f.severity == Severity::Medium));
    assert!(report
        .findings
        .iter()
        .any(|f| f.id == "pdf.incremental_update"));
}

#[test]
fn zip_analyzer_detects_zip_bomb_and_path_traversal_without_decompressing() {
    let mut zip = Vec::new();
    zip.extend_from_slice(b"PK\x03\x04"); // local file header magic for detect_magic

    let cd_offset = zip.len() as u32;
    push_zip_cd_entry(&mut zip, "../../etc/cron.d/pwn", 100, 100, 0);
    push_zip_cd_entry(&mut zip, "bomb.bin", 1024, 200_000_000, 8);
    let cd_size = (zip.len() as u32) - cd_offset;

    // End of Central Directory (22 bytes)
    zip.extend_from_slice(&[0x50, 0x4B, 0x05, 0x06]);
    zip.extend_from_slice(&0u16.to_le_bytes()); // disk num
    zip.extend_from_slice(&0u16.to_le_bytes()); // cd start disk
    zip.extend_from_slice(&2u16.to_le_bytes()); // entries on disk
    zip.extend_from_slice(&2u16.to_le_bytes()); // total entries
    zip.extend_from_slice(&cd_size.to_le_bytes());
    zip.extend_from_slice(&cd_offset.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes()); // comment len

    let mut registry = AnalyzerRegistry::new();
    register_doc_analyzers(&mut registry);

    let report = registry.analyze_bytes(
        &zip,
        Some("archive.zip".to_string()),
        StreamConfig::default(),
    );
    assert_eq!(report.overview.detected_kind, FileKind::Zip);

    let details = &report.format_details["zip"];
    assert_eq!(details["entry_count"], 2);
    assert_eq!(details["total_uncompressed_size"], 200_000_100);

    assert!(report
        .findings
        .iter()
        .any(|f| f.id == "archive.path_traversal" && f.severity == Severity::High));
    assert!(report
        .findings
        .iter()
        .any(|f| f.id == "archive.zip_bomb" && f.severity == Severity::High));
}

#[test]
fn tar_analyzer_walks_headers_and_flags_traversal_and_symlinks() {
    let mut tar = Vec::new();
    push_tar_entry(&mut tar, "readme.txt", b"hello", b'0', "");
    push_tar_entry(&mut tar, "../evil.sh", b"#!/bin/sh\n", b'0', "");
    push_tar_entry(&mut tar, "link_to_passwd", b"", b'2', "/etc/passwd");
    tar.extend_from_slice(&[0u8; 1024]);

    let mut registry = AnalyzerRegistry::new();
    register_doc_analyzers(&mut registry);

    let report = registry.analyze_bytes(
        &tar,
        Some("bundle.tar".to_string()),
        StreamConfig::default(),
    );
    assert_eq!(report.overview.detected_kind, FileKind::Tar);

    let details = &report.format_details["tar"];
    assert_eq!(details["entry_count"], 3);

    assert!(report
        .findings
        .iter()
        .any(|f| f.id == "archive.path_traversal"));
    assert!(report
        .findings
        .iter()
        .any(|f| f.id == "archive.suspicious_link"));
    assert!(report
        .findings
        .iter()
        .any(|f| f.id == "archive.suspicious_entry"));
}

#[test]
fn malformed_zip_degrades_gracefully_in_registry() {
    let mut registry = AnalyzerRegistry::new();
    register_doc_analyzers(&mut registry);

    let report = registry.analyze_bytes(
        b"PK\x03\x04bad_truncated_zip",
        Some("corrupt.zip".to_string()),
        StreamConfig::default(),
    );

    assert_eq!(report.overview.detected_kind, FileKind::Zip);
    assert_eq!(report.overview.sha256.len(), 64);
    assert!(report
        .findings
        .iter()
        .any(|f| f.id == "parser.error" && f.severity == Severity::Medium));
}

#[test]
fn tar_base256_u64_max_size_returns_parser_error_without_overflow() {
    let mut hdr = [0u8; 512];
    hdr[0..8].copy_from_slice(b"huge.bin");
    hdr[124..136].copy_from_slice(&[0xFF; 12]); // GNU base-256 max value
    hdr[257..263].copy_from_slice(b"ustar\0");

    let mut registry = AnalyzerRegistry::new();
    register_doc_analyzers(&mut registry);

    let report = registry.analyze_bytes(
        &hdr,
        Some("overflow.tar".to_string()),
        StreamConfig::default(),
    );
    assert_eq!(report.overview.detected_kind, FileKind::Tar);
    assert!(report.findings.iter().any(|f| f.id == "parser.error"));
}
