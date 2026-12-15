pub mod entropy;
pub mod strings;

use sha2::{Digest, Sha256};

use crate::magic::detect_magic;
use crate::report::{EntropyReport, ExtractedString, FileOverview, Finding, Ioc, Severity};
use entropy::{EntropyScanner, HIGH_ENTROPY_THRESHOLD};
use strings::StringIocScanner;

const HEADER_CAPTURE_LEN: usize = 512;

/// Configuration bounds for the single-pass streaming pipeline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamConfig {
    pub window_size: usize,
    pub max_windows: usize,
    pub min_string_len: usize,
    pub max_strings: usize,
    pub max_iocs: usize,
}

impl Default for StreamConfig {
    fn default() -> Self {
        Self {
            window_size: 4096,
            max_windows: 2048,
            min_string_len: 4,
            max_strings: 2000,
            max_iocs: 500,
        }
    }
}

/// Output produced by [`StreamPipeline::finish`] prior to format-specific analysis.
#[derive(Debug, Clone)]
pub struct StreamSummary {
    pub overview: FileOverview,
    pub entropy: EntropyReport,
    pub strings: Vec<ExtractedString>,
    pub iocs: Vec<Ioc>,
    pub findings: Vec<Finding>,
}

/// Single-pass streaming analyzer computing SHA-256, magic bytes, entropy, strings, and IOCs.
pub struct StreamPipeline {
    size: u64,
    header: Vec<u8>,
    hasher: Sha256,
    entropy: EntropyScanner,
    strings: StringIocScanner,
}

impl StreamPipeline {
    pub fn new(config: StreamConfig) -> Self {
        Self {
            size: 0,
            header: Vec::with_capacity(HEADER_CAPTURE_LEN),
            hasher: Sha256::new(),
            entropy: EntropyScanner::new(config.window_size, config.max_windows),
            strings: StringIocScanner::new(
                config.min_string_len,
                config.max_strings,
                config.max_iocs,
            ),
        }
    }

    pub fn feed(&mut self, chunk: &[u8]) {
        if chunk.is_empty() {
            return;
        }

        if self.header.len() < HEADER_CAPTURE_LEN {
            let remaining = HEADER_CAPTURE_LEN - self.header.len();
            let take = remaining.min(chunk.len());
            self.header.extend_from_slice(&chunk[..take]);
        }

        self.size += chunk.len() as u64;
        self.hasher.update(chunk);
        self.entropy.feed(chunk);
        self.strings.feed(chunk);
    }

    pub fn finish(self, file_name: Option<String>) -> StreamSummary {
        let digest = self.hasher.finalize();
        let sha256 = hex::encode(digest);
        let detected_kind = detect_magic(&self.header);

        let overview = FileOverview {
            file_name,
            size: self.size,
            sha256,
            detected_kind,
        };

        let entropy = self.entropy.finish();
        let (strings, iocs) = self.strings.finish();
        let mut findings = Vec::new();

        if entropy.overall >= HIGH_ENTROPY_THRESHOLD || entropy.high_entropy_windows > 0 {
            let severity = if entropy.overall >= HIGH_ENTROPY_THRESHOLD {
                Severity::Medium
            } else {
                Severity::Low
            };
            findings.push(Finding {
                id: "entropy.high".to_string(),
                category: "entropy".to_string(),
                severity,
                title: "High-entropy regions detected".to_string(),
                detail: format!(
                    "Overall entropy {:.2} bits/byte with {} window(s) >= {:.1} (possible packing, encryption, or compression).",
                    entropy.overall, entropy.high_entropy_windows, HIGH_ENTROPY_THRESHOLD
                ),
                offset: None,
                evidence: None,
            });
        }

        StreamSummary {
            overview,
            entropy,
            strings,
            iocs,
            findings,
        }
    }
}
