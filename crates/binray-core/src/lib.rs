pub mod analyzer;
pub mod magic;
pub mod report;
pub mod stream;

pub use analyzer::{
    AnalysisContext, AnalysisError, AnalyzerRegistry, ByteSource, FormatAnalyzer, FormatOutput,
    SliceSource, SourceError,
};
pub use magic::{detect_magic, FileKind};
pub use report::{
    AutopsyReport, EntropyReport, EntropyWindow, ExtractedString, FileOverview, Finding, Ioc,
    IocKind, Severity, StringEncoding, SCHEMA_VERSION,
};
pub use stream::{StreamConfig, StreamPipeline, StreamSummary};
