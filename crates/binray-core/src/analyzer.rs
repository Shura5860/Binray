use std::fmt;

use crate::magic::FileKind;
use crate::report::{AutopsyReport, FileOverview, Finding, Severity, SCHEMA_VERSION};
use crate::stream::{StreamConfig, StreamPipeline, StreamSummary};

/// Error returned while reading bytes from a [`ByteSource`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceError {
    pub message: String,
}

impl SourceError {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for SourceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for SourceError {}

/// Error returned by a [`FormatAnalyzer`] when parsing format structures fails.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnalysisError {
    pub message: String,
}

impl AnalysisError {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for AnalysisError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for AnalysisError {}

impl From<SourceError> for AnalysisError {
    fn from(err: SourceError) -> Self {
        Self::new(err.message)
    }
}

/// Random-access byte source abstraction supporting slice-based WASM `File.slice()` or memory buffers.
pub trait ByteSource {
    fn len(&self) -> u64;

    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, SourceError>;
}

/// In-memory [`ByteSource`] backed by a borrowed byte slice.
pub struct SliceSource<'a>(pub &'a [u8]);

impl ByteSource for SliceSource<'_> {
    fn len(&self) -> u64 {
        self.0.len() as u64
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, SourceError> {
        let Ok(start) = usize::try_from(offset) else {
            return Ok(0);
        };
        if start >= self.0.len() || buf.is_empty() {
            return Ok(0);
        }
        let available = self.0.len() - start;
        let to_copy = available.min(buf.len());
        buf[..to_copy].copy_from_slice(&self.0[start..start + to_copy]);
        Ok(to_copy)
    }
}

pub struct AnalysisContext<'a> {
    pub overview: &'a FileOverview,
    pub source: &'a dyn ByteSource,
}

#[derive(Debug, Clone)]
pub struct FormatOutput {
    pub findings: Vec<Finding>,
    pub details: serde_json::Value,
}

/// Modular per-format static analyzer registered in [`AnalyzerRegistry`].
pub trait FormatAnalyzer: Send + Sync {
    fn name(&self) -> &'static str;

    fn supports(&self, kind: FileKind) -> bool;

    fn analyze(&self, ctx: &AnalysisContext<'_>) -> Result<FormatOutput, AnalysisError>;
}

/// Registry coordinating streaming telemetry and modular [`FormatAnalyzer`] plugins.
#[derive(Default)]
pub struct AnalyzerRegistry {
    analyzers: Vec<Box<dyn FormatAnalyzer>>,
}

impl AnalyzerRegistry {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&mut self, analyzer: Box<dyn FormatAnalyzer>) {
        self.analyzers.push(analyzer);
    }

    pub fn finalize_with_source(
        &self,
        summary: StreamSummary,
        source: &dyn ByteSource,
    ) -> AutopsyReport {
        let mut findings = summary.findings;
        let mut details_map = serde_json::Map::new();
        let ctx = AnalysisContext {
            overview: &summary.overview,
            source,
        };

        for analyzer in &self.analyzers {
            if !analyzer.supports(summary.overview.detected_kind) {
                continue;
            }
            match analyzer.analyze(&ctx) {
                Ok(output) => {
                    findings.extend(output.findings);
                    if !output.details.is_null() {
                        details_map.insert(analyzer.name().to_string(), output.details);
                    }
                }
                Err(err) => {
                    findings.push(Finding {
                        id: "parser.error".to_string(),
                        category: "parser".to_string(),
                        severity: Severity::Medium,
                        title: format!("{} parser reported an error", analyzer.name()),
                        detail: err.to_string(),
                        offset: None,
                        evidence: None,
                    });
                }
            }
        }

        let format_details = if details_map.is_empty() {
            serde_json::Value::Null
        } else {
            serde_json::Value::Object(details_map)
        };

        AutopsyReport {
            schema_version: SCHEMA_VERSION,
            overview: summary.overview,
            entropy: summary.entropy,
            strings: summary.strings,
            iocs: summary.iocs,
            findings,
            format_details,
        }
    }

    #[must_use]
    pub fn analyze_bytes(
        &self,
        bytes: &[u8],
        file_name: Option<String>,
        config: StreamConfig,
    ) -> AutopsyReport {
        let mut pipeline = StreamPipeline::new(config);
        pipeline.feed(bytes);
        let summary = pipeline.finish(file_name);
        let source = SliceSource(bytes);
        self.finalize_with_source(summary, &source)
    }
}
