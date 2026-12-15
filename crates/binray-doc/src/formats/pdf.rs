use std::collections::{BTreeMap, HashSet};

use binray_core::{
    AnalysisContext, AnalysisError, FileKind, Finding, FormatAnalyzer, FormatOutput, Severity,
};

use crate::model::{PdfDetails, PdfMetadata};

const CHUNK_SIZE: usize = 64 * 1024;
const LOOKAHEAD: usize = 512;
const MAX_URIS: usize = 200;

pub struct PdfAnalyzer;

impl FormatAnalyzer for PdfAnalyzer {
    fn name(&self) -> &'static str {
        "pdf"
    }

    fn supports(&self, kind: FileKind) -> bool {
        kind == FileKind::Pdf
    }

    fn analyze(&self, ctx: &AnalysisContext<'_>) -> Result<FormatOutput, AnalysisError> {
        let total = ctx.source.len();
        if total < 5 {
            return Err(AnalysisError::new("truncated PDF header"));
        }

        let mut state = PdfScanState::default();
        let mut abs_cursor = 0u64;
        let mut buf = vec![0u8; CHUNK_SIZE + LOOKAHEAD];

        while abs_cursor < total {
            let max_read = (total - abs_cursor).min((CHUNK_SIZE + LOOKAHEAD) as u64) as usize;
            let n = ctx.source.read_at(abs_cursor, &mut buf[..max_read])?;
            if n == 0 {
                break;
            }
            let slice = &buf[..n];
            if abs_cursor == 0 {
                state.metadata.version = parse_pdf_version(slice);
            }

            let fresh_limit = if abs_cursor + (n as u64) >= total {
                n
            } else {
                CHUNK_SIZE.min(n)
            };
            let consumed = state.scan_chunk(slice, fresh_limit);
            abs_cursor += consumed.max(1) as u64;
        }

        state.metadata.incremental_updates = state.eof_count.saturating_sub(1);
        let findings = build_pdf_findings(&state);
        let details = PdfDetails {
            metadata: state.metadata,
            indicator_counts: state.indicator_counts,
            uris: state.uris,
        };
        let serialized = serde_json::to_value(&details)
            .map_err(|e| AnalysisError::new(format!("failed to serialize PDF details: {e}")))?;

        Ok(FormatOutput {
            findings,
            details: serialized,
        })
    }
}

#[derive(Default)]
struct PdfScanState {
    metadata: PdfMetadata,
    indicator_counts: BTreeMap<String, usize>,
    uris: Vec<String>,
    seen_uris: HashSet<String>,
    eof_count: usize,
}

impl PdfScanState {
    fn scan_chunk(&mut self, buf: &[u8], fresh_limit: usize) -> usize {
        let mut i = 0usize;
        while i < fresh_limit {
            if buf[i] == b'/' {
                let (name, name_len) = parse_pdf_name(&buf[i + 1..]);
                let mut advance = 1 + name_len;
                self.handle_name(&name, &buf[i + advance..], &mut advance);
                i += advance;
                continue;
            }
            if buf[i..].starts_with(b"%%EOF") {
                self.eof_count += 1;
                i += 5;
                continue;
            }
            if starts_keyword(buf, i, b"obj") {
                self.metadata.object_count += 1;
                i += 3;
                continue;
            }
            if starts_keyword(buf, i, b"stream") {
                self.metadata.stream_count += 1;
                i += 6;
                continue;
            }
            i += 1;
        }
        i
    }

    fn handle_name(&mut self, name: &str, rest: &[u8], advance: &mut usize) {
        let canonical = match name {
            "JS" | "JavaScript" => Some("JavaScript"),
            "Launch" => Some("Launch"),
            "RichMedia" => Some("RichMedia"),
            "XFA" => Some("XFA"),
            "OpenAction" => Some("OpenAction"),
            "AA" => Some("AA"),
            "EmbeddedFile" => Some("EmbeddedFile"),
            "JBIG2Decode" => Some("JBIG2Decode"),
            "AcroForm" => Some("AcroForm"),
            "Encrypt" => {
                self.metadata.is_encrypted = true;
                Some("Encrypt")
            }
            _ => None,
        };
        if let Some(key) = canonical {
            *self.indicator_counts.entry(key.to_string()).or_insert(0) += 1;
        }

        let ws = skip_ws(rest);
        let after_ws = &rest[ws..];
        if name == "Type" && after_ws.starts_with(b"/") {
            let (val, len) = parse_pdf_name(&after_ws[1..]);
            if val == "Page" {
                self.metadata.page_count_estimate += 1;
            }
            *advance += ws + 1 + len;
        } else if matches!(name, "URI" | "Producer" | "Creator" | "Author" | "Title")
            && after_ws.starts_with(b"(")
        {
            if let Some((text, lit_len)) = parse_literal_string(after_ws) {
                *advance += ws + lit_len;
                self.assign_literal(name, text);
            }
        }
    }

    fn assign_literal(&mut self, name: &str, text: String) {
        match name {
            "URI" => {
                if !text.is_empty()
                    && self.uris.len() < MAX_URIS
                    && self.seen_uris.insert(text.clone())
                {
                    self.uris.push(text);
                }
            }
            "Producer" if self.metadata.producer.is_none() => self.metadata.producer = Some(text),
            "Creator" if self.metadata.creator.is_none() => self.metadata.creator = Some(text),
            "Author" if self.metadata.author.is_none() => self.metadata.author = Some(text),
            "Title" if self.metadata.title.is_none() => self.metadata.title = Some(text),
            _ => {}
        }
    }
}

fn parse_pdf_version(header: &[u8]) -> Option<String> {
    let rest = header.strip_prefix(b"%PDF-")?;
    let end = rest
        .iter()
        .position(|&b| !b.is_ascii_digit() && b != b'.')
        .unwrap_or(rest.len().min(8));
    (end > 0).then(|| String::from_utf8_lossy(&rest[..end]).into_owned())
}

fn is_pdf_delimiter(b: u8) -> bool {
    b.is_ascii_whitespace()
        || b == 0
        || matches!(
            b,
            b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'{' | b'}' | b'/' | b'%'
        )
}

fn parse_pdf_name(bytes: &[u8]) -> (String, usize) {
    let mut out = String::new();
    let mut i = 0usize;
    while i < bytes.len() && i < 128 && !is_pdf_delimiter(bytes[i]) {
        if bytes[i] == b'#' && i + 2 < bytes.len() {
            if let Some(val) = std::str::from_utf8(&bytes[i + 1..i + 3])
                .ok()
                .and_then(|s| u8::from_str_radix(s, 16).ok())
            {
                out.push(val as char);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    (out, i)
}

fn skip_ws(bytes: &[u8]) -> usize {
    bytes
        .iter()
        .position(|&b| !matches!(b, b' ' | b'\t' | b'\r' | b'\n' | 0x00 | 0x0C))
        .unwrap_or(bytes.len())
}

fn parse_literal_string(bytes: &[u8]) -> Option<(String, usize)> {
    if !bytes.starts_with(b"(") {
        return None;
    }
    let (mut out, mut depth, mut i) = (Vec::new(), 0usize, 0usize);
    while i < bytes.len() && i < 512 {
        let b = bytes[i];
        if b == b'\\' && i + 1 < bytes.len() {
            out.push(bytes[i + 1]);
            i += 2;
            continue;
        }
        if b == b'(' {
            depth += 1;
            if depth > 1 {
                out.push(b);
            }
        } else if b == b')' {
            depth -= 1;
            if depth == 0 {
                return Some((String::from_utf8_lossy(&out).into_owned(), i + 1));
            }
            out.push(b);
        } else {
            out.push(b);
        }
        i += 1;
    }
    None
}

fn starts_keyword(buf: &[u8], i: usize, kw: &[u8]) -> bool {
    buf[i..].starts_with(kw)
        && (i == 0 || is_pdf_delimiter(buf[i - 1]))
        && buf.get(i + kw.len()).is_none_or(|&b| is_pdf_delimiter(b))
}

fn pdf_finding(
    id: &str,
    severity: Severity,
    title: String,
    detail: String,
    evidence: Option<String>,
) -> Finding {
    Finding {
        id: id.to_string(),
        category: "pdf".to_string(),
        severity,
        title,
        detail,
        offset: None,
        evidence,
    }
}

fn build_pdf_findings(state: &PdfScanState) -> Vec<Finding> {
    let rules = [
        (
            "JavaScript",
            "pdf.javascript",
            Severity::High,
            "Embedded JavaScript action",
        ),
        (
            "Launch",
            "pdf.launch_action",
            Severity::High,
            "External /Launch action",
        ),
        (
            "RichMedia",
            "pdf.rich_media",
            Severity::High,
            "RichMedia / Flash annotation",
        ),
        ("XFA", "pdf.xfa", Severity::High, "Dynamic XFA form payload"),
        (
            "OpenAction",
            "pdf.open_action",
            Severity::Medium,
            "Automatic /OpenAction trigger",
        ),
        (
            "AA",
            "pdf.additional_action",
            Severity::Medium,
            "Additional-Actions (/AA) trigger",
        ),
        (
            "EmbeddedFile",
            "pdf.embedded_file",
            Severity::Medium,
            "Embedded file attachment",
        ),
        (
            "JBIG2Decode",
            "pdf.jbig2",
            Severity::Medium,
            "JBIG2 image stream filter",
        ),
        (
            "AcroForm",
            "pdf.acroform",
            Severity::Medium,
            "Interactive AcroForm dictionary",
        ),
    ];
    let mut findings = Vec::new();
    for (key, id, severity, title) in rules {
        if let Some(&count) = state.indicator_counts.get(key) {
            findings.push(pdf_finding(
                id,
                severity,
                format!("{title} ({count}x)"),
                format!("Detected {count} occurrence(s) of PDF indicator '/{key}'."),
                Some(format!("/{key}")),
            ));
        }
    }
    if state.metadata.is_encrypted {
        findings.push(pdf_finding(
            "pdf.encrypted",
            Severity::Low,
            "Encrypted PDF document".to_string(),
            "Document declares an /Encrypt dictionary.".to_string(),
            Some("/Encrypt".to_string()),
        ));
    }
    if state.metadata.incremental_updates > 0 {
        findings.push(pdf_finding(
            "pdf.incremental_update",
            Severity::Low,
            "Multiple PDF EOF markers (incremental updates)".to_string(),
            format!(
                "Found {} %%EOF markers indicating {} incremental revision(s).",
                state.eof_count, state.metadata.incremental_updates
            ),
            None,
        ));
    }
    findings
}
