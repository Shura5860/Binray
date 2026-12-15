pub mod formats;
pub mod model;
pub mod security;

use binray_core::AnalyzerRegistry;

pub use formats::elf::ElfAnalyzer;
pub use formats::macho::MachOAnalyzer;
pub use formats::pe::PeAnalyzer;
pub use formats::wasm::WasmAnalyzer;
pub use model::{BinaryDetails, ImportEntry, RelroLevel, SectionInfo, SecurityFeatures};

/// Registers all binary format analyzers (ELF, PE, Mach-O, WASM) into the registry.
pub fn register_binary_analyzers(registry: &mut AnalyzerRegistry) {
    registry.register(Box::new(ElfAnalyzer));
    registry.register(Box::new(PeAnalyzer));
    registry.register(Box::new(MachOAnalyzer));
    registry.register(Box::new(WasmAnalyzer));
}
