use std::collections::BTreeMap;

use binray_core::{AnalysisError, ByteSource};
use serde::{Deserialize, Serialize};

const SUSPICIOUS_EXTENSIONS: &[&str] = &[
    "exe", "dll", "bat", "cmd", "ps1", "vbs", "js", "jse", "hta", "scr", "pif", "com", "sh",
    "bash", "elf", "so", "dylib", "msi", "jar", "lnk", "docm", "xlsm", "pptm",
];

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PdfMetadata {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub producer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub creator: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub author: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    pub page_count_estimate: usize,
    pub object_count: usize,
    pub stream_count: usize,
    pub is_encrypted: bool,
    pub incremental_updates: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PdfDetails {
    pub metadata: PdfMetadata,
    pub indicator_counts: BTreeMap<String, usize>,
    pub uris: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ArchiveEntry {
    pub path: String,
    pub compressed_size: u64,
    pub uncompressed_size: u64,
    pub is_dir: bool,
    pub is_encrypted: bool,
    pub compression_method: String,
    pub ratio: f32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ArchiveDetails {
    pub format: String,
    pub entry_count: usize,
    pub total_compressed_size: u64,
    pub total_uncompressed_size: u64,
    pub max_compression_ratio: f32,
    pub entries: Vec<ArchiveEntry>,
    pub truncated_entries: bool,
}

pub fn has_path_traversal(path: &str) -> bool {
    if path.starts_with('/') || path.starts_with('\\') {
        return true;
    }
    let bytes = path.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return true;
    }
    path.split(['/', '\\']).any(|comp| comp == "..")
}

pub fn is_suspicious_extension(path: &str) -> bool {
    if path.ends_with('/') || path.ends_with('\\') {
        return false;
    }
    let file_name = path.rsplit(['/', '\\']).next().unwrap_or(path);
    let Some((_, ext)) = file_name.rsplit_once('.') else {
        return false;
    };
    let lower = ext.to_ascii_lowercase();
    SUSPICIOUS_EXTENSIONS.iter().any(|&s| s == lower)
}

pub fn read_exact_at(
    source: &dyn ByteSource,
    offset: u64,
    len: usize,
) -> Result<Vec<u8>, AnalysisError> {
    let mut buf = vec![0u8; len];
    let mut pos = 0usize;
    while pos < len {
        let read = source.read_at(offset + pos as u64, &mut buf[pos..])?;
        if read == 0 {
            return Err(AnalysisError::new("unexpected EOF while reading structure"));
        }
        pos += read;
    }
    Ok(buf)
}
