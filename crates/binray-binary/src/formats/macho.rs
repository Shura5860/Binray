use binray_core::{AnalysisContext, AnalysisError, FileKind, FormatAnalyzer, FormatOutput};
use goblin::mach::{constants, header, Mach, MachO, SingleArch};

use crate::model::{BinaryDetails, ImportEntry, SectionInfo, SecurityFeatures};
use crate::security::{build_format_output, oversize_output, read_bounded_bytes, section_entropy};

const VM_PROT_READ: u32 = 1;
const VM_PROT_WRITE: u32 = 2;
const VM_PROT_EXECUTE: u32 = 4;

pub struct MachOAnalyzer;

impl FormatAnalyzer for MachOAnalyzer {
    fn name(&self) -> &'static str {
        "macho"
    }

    fn supports(&self, kind: FileKind) -> bool {
        kind == FileKind::MachO
    }

    fn analyze(&self, ctx: &AnalysisContext<'_>) -> Result<FormatOutput, AnalysisError> {
        let Some(bytes) = read_bounded_bytes(ctx.source)? else {
            return Ok(oversize_output("Mach-O", ctx.source.len()));
        };

        let mach = Mach::parse(&bytes)
            .map_err(|e| AnalysisError::new(format!("failed to parse Mach-O binary: {e}")))?;

        match mach {
            Mach::Binary(macho) => analyze_single(&macho, &bytes, None),
            Mach::Fat(fat) => {
                let arch_count = fat.narches;
                let first = fat.get(0).map_err(|e| {
                    AnalysisError::new(format!("failed to read fat Mach-O slice: {e}"))
                })?;
                match first {
                    SingleArch::MachO(macho) => analyze_single(&macho, &bytes, Some(arch_count)),
                    SingleArch::Archive(_) => Err(AnalysisError::new(
                        "universal archive slice is not a Mach-O executable",
                    )),
                }
            }
        }
    }
}

fn analyze_single(
    macho: &MachO<'_>,
    bytes: &[u8],
    fat_arches: Option<usize>,
) -> Result<FormatOutput, AnalysisError> {
    let arch_name = constants::cputype::get_arch_name_from_types(
        macho.header.cputype(),
        macho.header.cpusubtype(),
    )
    .unwrap_or("unknown");
    let architecture = match fat_arches {
        Some(n) => format!("{arch_name} (universal, {n} slices)"),
        None => arch_name.to_string(),
    };

    let is_pie = (macho.header.flags & header::MH_PIE) != 0;
    let allow_stack_exec = (macho.header.flags & header::MH_ALLOW_STACK_EXECUTION) != 0;
    let sections = collect_sections(macho, bytes);

    let mut has_canary = false;
    let imports = macho
        .imports()
        .unwrap_or_default()
        .into_iter()
        .map(|imp| {
            if imp.name == "___stack_chk_fail" || imp.name == "___stack_chk_guard" {
                has_canary = true;
            }
            ImportEntry {
                library: if imp.dylib.is_empty() {
                    None
                } else {
                    Some(imp.dylib.to_string())
                },
                symbol: imp.name.to_string(),
            }
        })
        .collect();

    let exports = macho
        .exports()
        .unwrap_or_default()
        .into_iter()
        .map(|exp| exp.name)
        .collect();

    let details = BinaryDetails {
        format: "macho".to_string(),
        architecture,
        bitness: if macho.is_64 { 64 } else { 32 },
        endianness: if macho.little_endian { "little" } else { "big" }.to_string(),
        entry_point: Some(macho.entry),
        is_pie_or_dll: is_pie,
        security: SecurityFeatures {
            nx_or_dep: Some(!allow_stack_exec),
            pie_or_aslr: Some(is_pie),
            relro: None,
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

fn collect_sections(macho: &MachO<'_>, bytes: &[u8]) -> Vec<SectionInfo> {
    let mut out = Vec::new();
    for seg in &macho.segments {
        let r = if (seg.initprot & VM_PROT_READ) != 0 {
            'R'
        } else {
            '-'
        };
        let w = if (seg.initprot & VM_PROT_WRITE) != 0 {
            'W'
        } else {
            '-'
        };
        let x = if (seg.initprot & VM_PROT_EXECUTE) != 0 {
            'X'
        } else {
            '-'
        };
        let perms = format!("{r}{w}{x}");
        if let Ok(sections) = seg.sections() {
            for (sec, _) in sections {
                let name = sec.name().unwrap_or("<non-utf8>").to_string();
                let offset = u64::from(sec.offset);
                let size = sec.size;
                out.push(SectionInfo {
                    name,
                    offset,
                    size,
                    virtual_address: sec.addr,
                    permissions: perms.clone(),
                    entropy: section_entropy(bytes, offset, size),
                });
            }
        }
    }
    out
}
