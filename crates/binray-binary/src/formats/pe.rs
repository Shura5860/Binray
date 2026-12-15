use binray_core::{AnalysisContext, AnalysisError, FileKind, FormatAnalyzer, FormatOutput};
use goblin::pe::{header, PE};

use crate::model::{BinaryDetails, ImportEntry, SectionInfo, SecurityFeatures};
use crate::security::{build_format_output, oversize_output, read_bounded_bytes, section_entropy};

const IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE: u16 = 0x0040;
const IMAGE_DLLCHARACTERISTICS_NX_COMPAT: u16 = 0x0100;
const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
const IMAGE_SCN_MEM_READ: u32 = 0x4000_0000;
const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;

pub struct PeAnalyzer;

impl FormatAnalyzer for PeAnalyzer {
    fn name(&self) -> &'static str {
        "pe"
    }

    fn supports(&self, kind: FileKind) -> bool {
        kind == FileKind::Pe
    }

    fn analyze(&self, ctx: &AnalysisContext<'_>) -> Result<FormatOutput, AnalysisError> {
        let Some(bytes) = read_bounded_bytes(ctx.source)? else {
            return Ok(oversize_output("PE", ctx.source.len()));
        };

        let pe = PE::parse(&bytes)
            .map_err(|e| AnalysisError::new(format!("failed to parse PE binary: {e}")))?;

        let dll_chars = pe
            .header
            .optional_header
            .map(|opt| opt.windows_fields.dll_characteristics);

        let nx_or_dep = dll_chars.map(|c| (c & IMAGE_DLLCHARACTERISTICS_NX_COMPAT) != 0);
        let pie_or_aslr = dll_chars.map(|c| (c & IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE) != 0);

        let sections = pe
            .sections
            .iter()
            .map(|sec| {
                let name = sec.name().unwrap_or("<non-utf8>").to_string();
                let r = if (sec.characteristics & IMAGE_SCN_MEM_READ) != 0 {
                    'R'
                } else {
                    '-'
                };
                let w = if (sec.characteristics & IMAGE_SCN_MEM_WRITE) != 0 {
                    'W'
                } else {
                    '-'
                };
                let x = if (sec.characteristics & IMAGE_SCN_MEM_EXECUTE) != 0 {
                    'X'
                } else {
                    '-'
                };
                let offset = u64::from(sec.pointer_to_raw_data);
                let size = u64::from(sec.size_of_raw_data);
                SectionInfo {
                    name,
                    offset,
                    size,
                    virtual_address: u64::from(sec.virtual_address),
                    permissions: format!("{r}{w}{x}"),
                    entropy: section_entropy(&bytes, offset, size),
                }
            })
            .collect();

        let mut has_canary = false;
        let imports = pe
            .imports
            .iter()
            .map(|imp| {
                if imp.name.contains("__security_check_cookie")
                    || imp.name.contains("__GSHandlerCheck")
                {
                    has_canary = true;
                }
                ImportEntry {
                    library: Some(imp.dll.to_string()),
                    symbol: imp.name.to_string(),
                }
            })
            .collect();

        let exports = pe
            .exports
            .iter()
            .filter_map(|exp| exp.name.map(ToString::to_string))
            .collect();

        let details = BinaryDetails {
            format: "pe".to_string(),
            architecture: header::machine_to_str(pe.header.coff_header.machine).to_string(),
            bitness: if pe.is_64 { 64 } else { 32 },
            endianness: "little".to_string(),
            entry_point: Some(pe.entry as u64),
            is_pie_or_dll: pe.is_lib,
            security: SecurityFeatures {
                nx_or_dep,
                pie_or_aslr,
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
}
