use binray_binary::{register_binary_analyzers, ElfAnalyzer};
use binray_core::{
    AnalysisContext, AnalyzerRegistry, ByteSource, FileKind, FileOverview, FormatAnalyzer,
    Severity, SourceError, StreamConfig,
};

struct MockHugeSource(u64);

impl ByteSource for MockHugeSource {
    fn len(&self) -> u64 {
        self.0
    }

    fn read_at(&self, _offset: u64, _buf: &mut [u8]) -> Result<usize, SourceError> {
        panic!("read_at must not be called for oversize binary");
    }
}

fn push_wasm_section(out: &mut Vec<u8>, id: u8, payload: &[u8]) {
    out.push(id);
    push_uleb128(out, payload.len() as u32);
    out.extend_from_slice(payload);
}

fn push_uleb128(out: &mut Vec<u8>, mut val: u32) {
    loop {
        let mut byte = (val & 0x7F) as u8;
        val >>= 7;
        if val != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if val == 0 {
            break;
        }
    }
}

fn push_wasm_name(out: &mut Vec<u8>, s: &str) {
    push_uleb128(out, s.len() as u32);
    out.extend_from_slice(s.as_bytes());
}

#[test]
fn wasm_analyzer_extracts_sections_imports_exports_and_findings() {
    let mut wasm = Vec::new();
    wasm.extend_from_slice(b"\0asm");
    wasm.extend_from_slice(&1u32.to_le_bytes());

    // Type section: 1 func type () -> ()
    push_wasm_section(&mut wasm, 1, &[0x01, 0x60, 0x00, 0x00]);

    // Import section: wasi_snapshot_preview1::proc_exit (func type 0)
    let mut import_sec = vec![0x01];
    push_wasm_name(&mut import_sec, "wasi_snapshot_preview1");
    push_wasm_name(&mut import_sec, "proc_exit");
    import_sec.push(0x00);
    import_sec.push(0x00);
    push_wasm_section(&mut wasm, 2, &import_sec);

    // Export section: "main" -> func 0
    let mut export_sec = vec![0x01];
    push_wasm_name(&mut export_sec, "main");
    export_sec.push(0x00);
    export_sec.push(0x00);
    push_wasm_section(&mut wasm, 7, &export_sec);

    // Custom section with uniform high-entropy payload
    let mut custom_sec = Vec::new();
    push_wasm_name(&mut custom_sec, "packed_blob");
    for _ in 0..2 {
        for b in 0..=255u8 {
            custom_sec.push(b);
        }
    }
    push_wasm_section(&mut wasm, 0, &custom_sec);

    let mut registry = AnalyzerRegistry::new();
    register_binary_analyzers(&mut registry);

    let report = registry.analyze_bytes(
        &wasm,
        Some("sample.wasm".to_string()),
        StreamConfig::default(),
    );

    assert_eq!(report.overview.detected_kind, FileKind::Wasm);
    let details = &report.format_details["wasm"];
    assert_eq!(details["format"], "wasm");
    assert_eq!(details["imports"][0]["symbol"], "proc_exit");
    assert_eq!(details["exports"][0], "main");
    assert!(details["sections"]
        .as_array()
        .unwrap()
        .iter()
        .any(|s| s["name"] == "custom:packed_blob"));

    assert!(report
        .findings
        .iter()
        .any(|f| f.id == "binary.suspicious_import" && f.evidence.as_deref() == Some("proc_exit")));
    assert!(report
        .findings
        .iter()
        .any(|f| f.id == "binary.packed_section"));
}

#[test]
fn elf_analyzer_parses_minimal_elf64_and_security_flags() {
    let mut elf = vec![0u8; 401];
    // ELF64 LE magic & header
    elf[0..4].copy_from_slice(b"\x7fELF");
    elf[4] = 2; // ELFCLASS64
    elf[5] = 1; // ELFDATA2LSB
    elf[6] = 1; // EV_CURRENT
    elf[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
    elf[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    elf[20..24].copy_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
    elf[24..32].copy_from_slice(&0x1000u64.to_le_bytes()); // e_entry
    elf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    elf[40..48].copy_from_slice(&176u64.to_le_bytes()); // e_shoff
    elf[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    elf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    elf[56..58].copy_from_slice(&2u16.to_le_bytes()); // e_phnum
    elf[58..60].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize
    elf[60..62].copy_from_slice(&3u16.to_le_bytes()); // e_shnum
    elf[62..64].copy_from_slice(&2u16.to_le_bytes()); // e_shstrndx

    // Phdr 0: PT_GNU_STACK (0x6474e551) with RW (no X)
    elf[64..68].copy_from_slice(&0x6474_e551u32.to_le_bytes());
    elf[68..72].copy_from_slice(&6u32.to_le_bytes());

    // Phdr 1: PT_GNU_RELRO (0x6474e552)
    elf[120..124].copy_from_slice(&0x6474_e552u32.to_le_bytes());
    elf[124..128].copy_from_slice(&4u32.to_le_bytes());

    // Shdr 1 (.text) at offset 176 + 64 = 240
    let s1 = 240;
    elf[s1..s1 + 4].copy_from_slice(&1u32.to_le_bytes()); // sh_name
    elf[s1 + 4..s1 + 8].copy_from_slice(&1u32.to_le_bytes()); // SHT_PROGBITS
    elf[s1 + 8..s1 + 16].copy_from_slice(&6u64.to_le_bytes()); // SHF_ALLOC | SHF_EXECINSTR
    elf[s1 + 16..s1 + 24].copy_from_slice(&0x1000u64.to_le_bytes()); // sh_addr
    elf[s1 + 24..s1 + 32].copy_from_slice(&368u64.to_le_bytes()); // sh_offset
    elf[s1 + 32..s1 + 40].copy_from_slice(&16u64.to_le_bytes()); // sh_size

    // Shdr 2 (.shstrtab) at offset 176 + 128 = 304
    let s2 = 304;
    elf[s2..s2 + 4].copy_from_slice(&7u32.to_le_bytes()); // sh_name
    elf[s2 + 4..s2 + 8].copy_from_slice(&3u32.to_le_bytes()); // SHT_STRTAB
    elf[s2 + 24..s2 + 32].copy_from_slice(&384u64.to_le_bytes()); // sh_offset
    elf[s2 + 32..s2 + 40].copy_from_slice(&17u64.to_le_bytes()); // sh_size

    elf[368..384].fill(0x90);
    elf[384..401].copy_from_slice(b"\0.text\0.shstrtab\0");

    let mut registry = AnalyzerRegistry::new();
    register_binary_analyzers(&mut registry);

    let report = registry.analyze_bytes(&elf, Some("min.elf".to_string()), StreamConfig::default());
    assert_eq!(report.overview.detected_kind, FileKind::Elf);

    let details = &report.format_details["elf"];
    assert_eq!(details["bitness"], 64);
    assert_eq!(details["is_pie_or_dll"], true);
    assert_eq!(details["security"]["nx_or_dep"], true);
    assert_eq!(details["security"]["pie_or_aslr"], true);
    assert_eq!(details["security"]["relro"], "partial");

    let text_sec = details["sections"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == ".text")
        .expect(".text section should be listed");
    assert_eq!(text_sec["permissions"], "R-X");
}

#[test]
fn oversize_binary_respects_64mb_cap_without_allocating() {
    let huge_size = 70 * 1024 * 1024;
    let source = MockHugeSource(huge_size);
    let overview = FileOverview {
        file_name: Some("huge.elf".to_string()),
        size: huge_size,
        sha256: "0".repeat(64),
        detected_kind: FileKind::Elf,
    };
    let ctx = AnalysisContext {
        overview: &overview,
        source: &source,
    };

    let output = ElfAnalyzer
        .analyze(&ctx)
        .expect("oversize binary should degrade cleanly without error");

    assert_eq!(output.details["skipped_full_parse"], true);
    assert!(output.findings.iter().any(|f| f.id == "binary.size_limit"));
}

#[test]
fn malformed_pe_and_macho_degrade_gracefully_in_registry() {
    let mut registry = AnalyzerRegistry::new();
    register_binary_analyzers(&mut registry);

    let pe_report = registry.analyze_bytes(
        b"MZ\x90\x00corrupted_pe_payload",
        Some("bad.exe".to_string()),
        StreamConfig::default(),
    );
    assert_eq!(pe_report.overview.detected_kind, FileKind::Pe);
    assert_eq!(pe_report.overview.sha256.len(), 64);
    assert!(pe_report
        .findings
        .iter()
        .any(|f| f.id == "parser.error" && f.severity == Severity::Medium));

    let macho_report = registry.analyze_bytes(
        b"\xCF\xFA\xED\xFEcorrupted_macho_payload",
        Some("bad.macho".to_string()),
        StreamConfig::default(),
    );
    assert_eq!(macho_report.overview.detected_kind, FileKind::MachO);
    assert_eq!(macho_report.overview.sha256.len(), 64);
    assert!(macho_report
        .findings
        .iter()
        .any(|f| f.id == "parser.error" && f.severity == Severity::Medium));
}
