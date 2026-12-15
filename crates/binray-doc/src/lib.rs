pub mod formats;
pub mod model;

use binray_core::AnalyzerRegistry;

pub use formats::pdf::PdfAnalyzer;
pub use formats::tar::TarAnalyzer;
pub use formats::zip::ZipAnalyzer;
pub use model::{ArchiveDetails, ArchiveEntry, PdfDetails, PdfMetadata};

/// Registers all document and archive analyzers (PDF, ZIP, TAR) into the registry.
pub fn register_doc_analyzers(registry: &mut AnalyzerRegistry) {
    registry.register(Box::new(PdfAnalyzer));
    registry.register(Box::new(ZipAnalyzer));
    registry.register(Box::new(TarAnalyzer));
}
