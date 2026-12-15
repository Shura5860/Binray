use binray_core::{AnalysisContext, AnalysisError, FileKind, FormatAnalyzer, FormatOutput};
use goblin::elf::{dynamic, header, program_header, section_header, sym, Elf};

use crate::model::{BinaryDetails, ImportEntry, RelroLevel, SectionInfo, SecurityFeatures};
use crate::security::{build_format_output, oversize_output, read_bounded_bytes, section_entropy};

pub struct ElfAnalyzer;

impl FormatAnalyzer for ElfAnalyzer {
    fn name(&self) -> &'static str {
        "elf"
    }

    fn supports(&self, kind: FileKind) -> bool {
        kind == FileKind::Elf
    }

    fn analyze(&self, ctx: &AnalysisContext<'_>) -> Result<FormatOutput, AnalysisError> {
        let Some(bytes) = read_bounded_bytes(ctx.source)? else {
            return Ok(oversize_output("ELF", ctx.source.len()));
        };

        let elf = Elf::parse(&bytes)
            .map_err(|e| AnalysisError::new(format!("failed to parse ELF binary: {e}")))?;

        let is_pie = elf.header.e_type == header::ET_DYN;
        let nx_or_dep = detect_nx(&elf);
        let relro = detect_relro(&elf);
        let sections = collect_sections(&elf, &bytes);
        let (imports, exports, has_canary) = collect_symbols(&elf);

        let details = BinaryDetails {
            format: "elf".to_string(),
            architecture: header::machine_to_str(elf.header.e_machine).to_string(),
            bitness: if elf.is_64 { 64 } else { 32 },
            endianness: if elf.little_endian { "little" } else { "big" }.to_string(),
            entry_point: Some(elf.entry),
            is_pie_or_dll: is_pie,
            security: SecurityFeatures {
                nx_or_dep,
                pie_or_aslr: Some(is_pie),
                relro: Some(relro),
                stack_canary: Some(has_canary),
                high_entropy_sections: 0,
                rwx_sections: 0,
            },
            sections,
            imports,
            exports,
        };

        build_format_output(details)
    }
}

fn detect_nx(elf: &Elf<'_>) -> Option<bool> {
    elf.program_headers
        .iter()
        .find(|ph| ph.p_type == program_header::PT_GNU_STACK)
        .map(|ph| (ph.p_flags & program_header::PF_X) == 0)
}

fn detect_relro(elf: &Elf<'_>) -> RelroLevel {
    let has_relro = elf
        .program_headers
        .iter()
        .any(|ph| ph.p_type == program_header::PT_GNU_RELRO);
    if !has_relro {
        return RelroLevel::None;
    }

    let has_bind_now = elf.dynamic.as_ref().is_some_and(|dyn_sec| {
        dyn_sec.dyns.iter().any(|d| {
            d.d_tag == dynamic::DT_BIND_NOW
                || (d.d_tag == dynamic::DT_FLAGS && (d.d_val & dynamic::DF_BIND_NOW) != 0)
                || (d.d_tag == dynamic::DT_FLAGS_1 && (d.d_val & dynamic::DF_1_NOW) != 0)
        })
    });

    if has_bind_now {
        RelroLevel::Full
    } else {
        RelroLevel::Partial
    }
}

fn collect_sections(elf: &Elf<'_>, bytes: &[u8]) -> Vec<SectionInfo> {
    elf.section_headers
        .iter()
        .map(|sh| {
            let name = elf
                .shdr_strtab
                .get_at(sh.sh_name)
                .filter(|s| !s.is_empty())
                .unwrap_or("<unnamed>")
                .to_string();
            let flags = sh.sh_flags as u32;
            let r = if (flags & section_header::SHF_ALLOC) != 0 {
                'R'
            } else {
                '-'
            };
            let w = if (flags & section_header::SHF_WRITE) != 0 {
                'W'
            } else {
                '-'
            };
            let x = if (flags & section_header::SHF_EXECINSTR) != 0 {
                'X'
            } else {
                '-'
            };
            let entropy = if sh.sh_type == section_header::SHT_NOBITS {
                0.0
            } else {
                section_entropy(bytes, sh.sh_offset, sh.sh_size)
            };
            SectionInfo {
                name,
                offset: sh.sh_offset,
                size: sh.sh_size,
                virtual_address: sh.sh_addr,
                permissions: format!("{r}{w}{x}"),
                entropy,
            }
        })
        .collect()
}

fn collect_symbols(elf: &Elf<'_>) -> (Vec<ImportEntry>, Vec<String>, bool) {
    let mut imports = Vec::new();
    let mut exports = Vec::new();
    let mut has_canary = false;

    for sym_entry in &elf.dynsyms {
        let Some(name) = elf.dynstrtab.get_at(sym_entry.st_name) else {
            continue;
        };
        if name.is_empty() {
            continue;
        }
        if name == "__stack_chk_fail" || name == "__stack_chk_guard" {
            has_canary = true;
        }
        if sym_entry.is_import() {
            imports.push(ImportEntry {
                library: None,
                symbol: name.to_string(),
            });
        } else if sym_entry.st_bind() != sym::STB_LOCAL && sym_entry.st_value != 0 {
            exports.push(name.to_string());
        }
    }

    (imports, exports, has_canary)
}
