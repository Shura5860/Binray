pub mod builders;

use std::fs;
use std::path::Path;

use binray_core::{FileKind, StreamConfig, StreamPipeline};
use serde::Serialize;

#[derive(Debug, Clone)]
pub struct SampleSpec {
    pub file_name: &'static str,
    pub route: &'static str,
    pub expected_kind: FileKind,
    pub title: &'static str,
    pub description: &'static str,
}

#[derive(Debug, Clone)]
pub struct GeneratedSample {
    pub spec: SampleSpec,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ManifestEntry {
    pub file_name: String,
    pub route: String,
    pub expected_kind: FileKind,
    pub title: String,
    pub description: String,
    pub size_bytes: usize,
    pub sha256: String,
}

/// Builds all 8 deterministic "Try Sample" artifacts in memory.
#[must_use]
pub fn all_samples() -> Vec<GeneratedSample> {
    vec![
        GeneratedSample {
            spec: SampleSpec {
                file_name: "sample.elf",
                route: "/inspect/elf-pe-binary",
                expected_kind: FileKind::Elf,
                title: "Linux ELF64 Binary (PIE + Packed Section)",
                description: "Synthetic ELF64 executable with NX, RELRO, high-entropy section, and embedded URL.",
            },
            bytes: builders::binary::build_sample_elf(),
        },
        GeneratedSample {
            spec: SampleSpec {
                file_name: "sample.wasm",
                route: "/inspect/elf-pe-binary",
                expected_kind: FileKind::Wasm,
                title: "WebAssembly WASI Module",
                description: "Synthetic WASM v1 module importing wasi_snapshot_preview1::proc_exit with a packed custom section.",
            },
            bytes: builders::binary::build_sample_wasm(),
        },
        GeneratedSample {
            spec: SampleSpec {
                file_name: "sample-audit.pdf",
                route: "/inspect/pdf-security",
                expected_kind: FileKind::Pdf,
                title: "Suspicious PDF with Obfuscated JavaScript",
                description: "Harmless PDF fixture containing hex-obfuscated /JavaScript, /OpenAction, /URI, and incremental EOF.",
            },
            bytes: builders::doc::build_sample_pdf(),
        },
        GeneratedSample {
            spec: SampleSpec {
                file_name: "sample-archive.zip",
                route: "/inspect/pdf-security",
                expected_kind: FileKind::Zip,
                title: "ZIP Archive (ZipSlip + Ratio Anomaly)",
                description: "Synthetic ZIP Central Directory containing path traversal and high compression ratio metadata.",
            },
            bytes: builders::doc::build_sample_zip(),
        },
        GeneratedSample {
            spec: SampleSpec {
                file_name: "sample-capture.pcap",
                route: "/inspect/pcap-viewer",
                expected_kind: FileKind::Pcap,
                title: "PCAP Capture (DNS Tunnel + TLS 1.3 SNI + HTTP)",
                description: "Synthetic packet capture with long DNS query, TLS 1.3 SNI, non-standard TLS port, and cleartext HTTP.",
            },
            bytes: builders::net::build_sample_pcap(),
        },
        GeneratedSample {
            spec: SampleSpec {
                file_name: "sample-llama3.gguf",
                route: "/inspect/gguf-model",
                expected_kind: FileKind::Gguf,
                title: "GGUF v3 Llama Header (VRAM Calculator)",
                description: "Compact GGUF v3 header fixture with Llama 32-layer metadata for instant 4K/8K/32K VRAM estimation.",
            },
            bytes: builders::data::build_sample_gguf(),
        },
        GeneratedSample {
            spec: SampleSpec {
                file_name: "sample.sqlite",
                route: "/inspect/sqlite-viewer",
                expected_kind: FileKind::Sqlite,
                title: "SQLite 3 Users Database",
                description: "2-page SQLite 3 database with sqlite_schema DDL and 3 sample user rows.",
            },
            bytes: builders::data::build_sample_sqlite(),
        },
        GeneratedSample {
            spec: SampleSpec {
                file_name: "sample.parquet",
                route: "/inspect/sqlite-viewer",
                expected_kind: FileKind::Parquet,
                title: "Apache Parquet Dataset Footer",
                description: "Synthetic Parquet file with Thrift Compact Protocol FileMetaData schema and row-group stats.",
            },
            bytes: builders::data::build_sample_parquet(),
        },
    ]
}

/// Writes all generated sample files and `manifest.json` into `out_dir`.
pub fn write_all(out_dir: &Path) -> Result<Vec<ManifestEntry>, std::io::Error> {
    fs::create_dir_all(out_dir)?;
    let samples = all_samples();
    let mut manifest = Vec::with_capacity(samples.len());

    for sample in samples {
        let dest = out_dir.join(sample.spec.file_name);
        fs::write(&dest, &sample.bytes)?;

        let mut pipeline = StreamPipeline::new(StreamConfig::default());
        pipeline.feed(&sample.bytes);
        let summary = pipeline.finish(Some(sample.spec.file_name.to_string()));

        manifest.push(ManifestEntry {
            file_name: sample.spec.file_name.to_string(),
            route: sample.spec.route.to_string(),
            expected_kind: sample.spec.expected_kind,
            title: sample.spec.title.to_string(),
            description: sample.spec.description.to_string(),
            size_bytes: sample.bytes.len(),
            sha256: summary.overview.sha256,
        });
    }

    let manifest_json = serde_json::to_string_pretty(&manifest).map_err(std::io::Error::other)?;
    fs::write(out_dir.join("manifest.json"), manifest_json)?;
    Ok(manifest)
}
