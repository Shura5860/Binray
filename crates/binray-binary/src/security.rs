use std::collections::HashSet;

use binray_core::stream::entropy::{shannon_entropy, HIGH_ENTROPY_THRESHOLD};
use binray_core::{AnalysisError, ByteSource, Finding, FormatOutput, Severity};

use crate::model::BinaryDetails;

pub const MAX_FULL_PARSE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_SUSPICIOUS_IMPORT_FINDINGS: usize = 25;

const HIGH_RISK_IMPORTS: &[&str] = &[
    "virtualalloc",
    "virtualprotect",
    "createremotethread",
    "writeprocessmemory",
    "winexec",
    "shellexecute",
    "ptrace",
    "mprotect",
    "execve",
];

const MEDIUM_RISK_IMPORTS: &[&str] = &[
    "dlopen",
    "system",
    "popen",
    "proc_exit",
    "path_open",
    "sock_accept",
];

pub fn read_bounded_bytes(source: &dyn ByteSource) -> Result<Option<Vec<u8>>, AnalysisError> {
    let total = source.len();
    if total > MAX_FULL_PARSE_BYTES {
        return Ok(None);
    }

    let len = usize::try_from(total)
        .map_err(|_| AnalysisError::new("binary exceeds addressable memory size"))?;
    let mut buf = vec![0u8; len];
    let mut pos = 0usize;
    while pos < len {
        let read = source.read_at(pos as u64, &mut buf[pos..])?;
        if read == 0 {
            return Err(AnalysisError::new("unexpected EOF while reading binary"));
        }
        pos += read;
    }

    Ok(Some(buf))
}

pub fn oversize_output(format_name: &str, size: u64) -> FormatOutput {
    FormatOutput {
        findings: vec![Finding {
            id: "binary.size_limit".to_string(),
            category: "binary".to_string(),
            severity: Severity::Info,
            title: format!("{format_name} full parsing skipped (> 64 MB)"),
            detail: format!(
                "File size ({size} bytes) exceeds the {MAX_FULL_PARSE_BYTES}-byte structural parsing cap; streaming hash, entropy, strings, and IOCs were still collected."
            ),
            offset: None,
            evidence: None,
        }],
        details: serde_json::json!({
            "format": format_name,
            "skipped_full_parse": true,
            "size": size,
            "max_full_parse_bytes": MAX_FULL_PARSE_BYTES,
        }),
    }
}

pub fn section_entropy(bytes: &[u8], offset: u64, size: u64) -> f32 {
    if size == 0 {
        return 0.0;
    }
    let Ok(start) = usize::try_from(offset) else {
        return 0.0;
    };
    if start >= bytes.len() {
        return 0.0;
    }
    let len = usize::try_from(size).unwrap_or(bytes.len());
    let end = start.saturating_add(len).min(bytes.len());
    let slice = &bytes[start..end];
    if slice.is_empty() {
        return 0.0;
    }

    let mut counts = [0u64; 256];
    for &b in slice {
        counts[b as usize] += 1;
    }
    shannon_entropy(&counts, slice.len() as u64)
}

pub fn finalize_security(details: &mut BinaryDetails) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut rwx_count = 0usize;
    let mut high_entropy_count = 0usize;

    for sec in &details.sections {
        let is_rwx = sec.permissions.contains('R')
            && sec.permissions.contains('W')
            && sec.permissions.contains('X');
        if is_rwx {
            rwx_count += 1;
            findings.push(Finding {
                id: "binary.rwx_section".to_string(),
                category: "binary".to_string(),
                severity: Severity::High,
                title: format!("Writable and executable section: {}", sec.name),
                detail: format!(
                    "Section '{}' has '{}' permissions at offset {:#x}.",
                    sec.name, sec.permissions, sec.offset
                ),
                offset: Some(sec.offset),
                evidence: Some(sec.permissions.clone()),
            });
        }

        if sec.size >= 256 && sec.entropy >= HIGH_ENTROPY_THRESHOLD {
            high_entropy_count += 1;
            findings.push(Finding {
                id: "binary.packed_section".to_string(),
                category: "binary".to_string(),
                severity: Severity::Medium,
                title: format!("High-entropy section: {}", sec.name),
                detail: format!(
                    "Section '{}' ({} bytes) has Shannon entropy {:.2} bits/byte (>= {:.1}).",
                    sec.name, sec.size, sec.entropy, HIGH_ENTROPY_THRESHOLD
                ),
                offset: Some(sec.offset),
                evidence: Some(format!("{:.2}", sec.entropy)),
            });
        }
    }

    details.security.rwx_sections = rwx_count;
    details.security.high_entropy_sections = high_entropy_count;

    if details.security.nx_or_dep == Some(false) {
        findings.push(Finding {
            id: "binary.no_nx".to_string(),
            category: "binary".to_string(),
            severity: Severity::Medium,
            title: "NX / DEP protection is disabled".to_string(),
            detail: "Stack or data execution protection is not enabled in binary headers."
                .to_string(),
            offset: None,
            evidence: None,
        });
    }

    if details.security.pie_or_aslr == Some(false) {
        findings.push(Finding {
            id: "binary.no_aslr".to_string(),
            category: "binary".to_string(),
            severity: Severity::Low,
            title: "PIE / ASLR is disabled".to_string(),
            detail: "Binary is not built with position-independent / dynamic-base relocation."
                .to_string(),
            offset: None,
            evidence: None,
        });
    }

    if details.security.stack_canary == Some(false) {
        findings.push(Finding {
            id: "binary.no_canary".to_string(),
            category: "binary".to_string(),
            severity: Severity::Info,
            title: "No stack canary symbol detected".to_string(),
            detail: "Standard stack protector symbols were not observed in imports.".to_string(),
            offset: None,
            evidence: None,
        });
    }

    collect_suspicious_imports(details, &mut findings);
    findings
}

pub fn build_format_output(mut details: BinaryDetails) -> Result<FormatOutput, AnalysisError> {
    let findings = finalize_security(&mut details);
    let serialized = serde_json::to_value(&details)
        .map_err(|e| AnalysisError::new(format!("failed to serialize binary details: {e}")))?;
    Ok(FormatOutput {
        findings,
        details: serialized,
    })
}

fn collect_suspicious_imports(details: &BinaryDetails, findings: &mut Vec<Finding>) {
    let mut seen = HashSet::new();
    let mut count = 0usize;

    for imp in &details.imports {
        if count >= MAX_SUSPICIOUS_IMPORT_FINDINGS {
            break;
        }
        let normalized = imp.symbol.trim_start_matches('_').to_ascii_lowercase();
        let Some(severity) = classify_import(&normalized) else {
            continue;
        };
        if !seen.insert(imp.symbol.clone()) {
            continue;
        }
        count += 1;
        let location = imp
            .library
            .as_deref()
            .map(|lib| format!(" from '{lib}'"))
            .unwrap_or_default();
        findings.push(Finding {
            id: "binary.suspicious_import".to_string(),
            category: "binary".to_string(),
            severity,
            title: format!("Sensitive API import: {}", imp.symbol),
            detail: format!("Binary imports '{}'{}", imp.symbol, location),
            offset: None,
            evidence: Some(imp.symbol.clone()),
        });
    }
}

fn classify_import(sym: &str) -> Option<Severity> {
    if HIGH_RISK_IMPORTS
        .iter()
        .any(|api| sym == *api || (api.len() >= 8 && sym.starts_with(api)))
    {
        return Some(Severity::High);
    }
    if MEDIUM_RISK_IMPORTS
        .iter()
        .any(|api| sym == *api || (api.len() >= 8 && sym.starts_with(api)))
    {
        return Some(Severity::Medium);
    }
    None
}
