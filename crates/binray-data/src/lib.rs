pub mod formats;
pub mod model;

use binray_core::AnalyzerRegistry;

pub use formats::gguf::GgufAnalyzer;
pub use formats::parquet::ParquetAnalyzer;
pub use formats::safetensors::SafetensorsAnalyzer;
pub use formats::sqlite::SqliteAnalyzer;
pub use model::{
    ModelDetails, ParquetColumn, ParquetDetails, ParquetRowGroup, SqliteDetails, SqliteSampleTable,
    SqliteSchemaItem, TensorInfo, VramEstimate,
};

/// Registers all data & AI model analyzers (GGUF, Safetensors, SQLite, Parquet).
pub fn register_data_analyzers(registry: &mut AnalyzerRegistry) {
    registry.register(Box::new(GgufAnalyzer));
    registry.register(Box::new(SafetensorsAnalyzer));
    registry.register(Box::new(SqliteAnalyzer));
    registry.register(Box::new(ParquetAnalyzer));
}
