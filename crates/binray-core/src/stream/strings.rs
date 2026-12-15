use std::collections::HashSet;

use crate::report::{ExtractedString, Ioc, IocKind, StringEncoding};

const MAX_SINGLE_STRING_LEN: usize = 512;
const SUSPICIOUS_INDICATORS: &[&str] = &[
    "powershell",
    "cmd.exe",
    "/bin/sh",
    "virtualalloc",
    "createremotethread",
    "eval(",
];

#[derive(Default)]
struct Utf16Phase {
    pending_low: Option<u8>,
    current: Vec<u8>,
    start_offset: u64,
}

/// Streaming printable-ASCII and UTF-16LE string and IOC extractor.
pub struct StringIocScanner {
    min_len: usize,
    max_strings: usize,
    max_iocs: usize,
    total_bytes: u64,
    current: Vec<u8>,
    current_start_offset: u64,
    utf16_even: Utf16Phase,
    utf16_odd: Utf16Phase,
    strings: Vec<ExtractedString>,
    iocs: Vec<Ioc>,
    seen_iocs: HashSet<(IocKind, String)>,
}

impl StringIocScanner {
    #[must_use]
    pub fn new(min_len: usize, max_strings: usize, max_iocs: usize) -> Self {
        Self {
            min_len: min_len.max(1),
            max_strings,
            max_iocs,
            total_bytes: 0,
            current: Vec::with_capacity(128),
            current_start_offset: 0,
            utf16_even: Utf16Phase::default(),
            utf16_odd: Utf16Phase::default(),
            strings: Vec::new(),
            iocs: Vec::new(),
            seen_iocs: HashSet::new(),
        }
    }

    pub fn feed(&mut self, chunk: &[u8]) {
        for &byte in chunk {
            if (0x20..=0x7E).contains(&byte) {
                if self.current.is_empty() {
                    self.current_start_offset = self.total_bytes;
                }
                if self.current.len() < MAX_SINGLE_STRING_LEN {
                    self.current.push(byte);
                }
            } else {
                self.flush_ascii();
            }

            let offset = self.total_bytes;
            if offset.is_multiple_of(2) {
                self.advance_utf16_odd(byte, offset);
                self.utf16_even.pending_low = Some(byte);
            } else {
                self.advance_utf16_even(byte, offset);
                self.utf16_odd.pending_low = Some(byte);
            }

            self.total_bytes += 1;
        }
    }

    #[must_use]
    pub fn finish(mut self) -> (Vec<ExtractedString>, Vec<Ioc>) {
        self.flush_ascii();
        self.flush_utf16_even();
        self.flush_utf16_odd();
        (self.strings, self.iocs)
    }

    fn advance_utf16_even(&mut self, byte: u8, offset: u64) {
        if let Some(low) = self.utf16_even.pending_low.take() {
            if (0x20..=0x7E).contains(&low) && byte == 0 {
                if self.utf16_even.current.is_empty() {
                    self.utf16_even.start_offset = offset.saturating_sub(1);
                }
                if self.utf16_even.current.len() < MAX_SINGLE_STRING_LEN {
                    self.utf16_even.current.push(low);
                }
            } else {
                self.flush_utf16_even();
            }
        }
    }

    fn advance_utf16_odd(&mut self, byte: u8, offset: u64) {
        if let Some(low) = self.utf16_odd.pending_low.take() {
            if (0x20..=0x7E).contains(&low) && byte == 0 {
                if self.utf16_odd.current.is_empty() {
                    self.utf16_odd.start_offset = offset.saturating_sub(1);
                }
                if self.utf16_odd.current.len() < MAX_SINGLE_STRING_LEN {
                    self.utf16_odd.current.push(low);
                }
            } else {
                self.flush_utf16_odd();
            }
        }
    }

    fn flush_ascii(&mut self) {
        if self.current.len() < self.min_len {
            self.current.clear();
            return;
        }
        let bytes = std::mem::take(&mut self.current);
        let base_offset = self.current_start_offset;
        self.emit_run(bytes, base_offset, StringEncoding::Ascii);
    }

    fn flush_utf16_even(&mut self) {
        if self.utf16_even.current.len() < self.min_len {
            self.utf16_even.current.clear();
            return;
        }
        let bytes = std::mem::take(&mut self.utf16_even.current);
        let base_offset = self.utf16_even.start_offset;
        self.emit_run(bytes, base_offset, StringEncoding::Utf16Le);
    }

    fn flush_utf16_odd(&mut self) {
        if self.utf16_odd.current.len() < self.min_len {
            self.utf16_odd.current.clear();
            return;
        }
        let bytes = std::mem::take(&mut self.utf16_odd.current);
        let base_offset = self.utf16_odd.start_offset;
        self.emit_run(bytes, base_offset, StringEncoding::Utf16Le);
    }

    fn emit_run(&mut self, bytes: Vec<u8>, base_offset: u64, encoding: StringEncoding) {
        let value = String::from_utf8(bytes)
            .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned());
        self.extract_iocs(&value, base_offset);
        if self.strings.len() < self.max_strings {
            self.strings.push(ExtractedString {
                offset: base_offset,
                value,
                encoding,
            });
        }
    }

    fn record_ioc(&mut self, kind: IocKind, value: String, offset: u64) {
        if self.iocs.len() >= self.max_iocs {
            return;
        }
        if self.seen_iocs.insert((kind, value.clone())) {
            self.iocs.push(Ioc {
                kind,
                value,
                offset,
            });
        }
    }

    fn extract_iocs(&mut self, text: &str, base_offset: u64) {
        self.extract_urls(text, base_offset);
        self.extract_ipv4s(text, base_offset);
        self.extract_emails(text, base_offset);
        self.extract_suspicious(text, base_offset);
    }

    fn extract_urls(&mut self, text: &str, base_offset: u64) {
        for scheme in ["https://", "http://"] {
            let mut search_from = 0;
            while let Some(rel) = text[search_from..].find(scheme) {
                let start = search_from + rel;
                let rest = &text[start..];
                let end_rel = rest
                    .find(|ch: char| {
                        ch.is_whitespace()
                            || matches!(ch, '"' | '\'' | '<' | '>' | ')' | ']' | '}' | ',' | ';')
                    })
                    .unwrap_or(rest.len());
                let raw = rest[..end_rel].trim_end_matches(['.', ':']);
                if raw.len() > scheme.len() {
                    self.record_ioc(IocKind::Url, raw.to_string(), base_offset + start as u64);
                }
                search_from = start + end_rel.max(scheme.len());
            }
        }
    }

    fn extract_ipv4s(&mut self, text: &str, base_offset: u64) {
        let bytes = text.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i].is_ascii_digit() {
                let start = i;
                while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'.') {
                    i += 1;
                }
                let candidate = &text[start..i];
                if is_valid_ipv4(candidate) {
                    self.record_ioc(
                        IocKind::Ipv4,
                        candidate.to_string(),
                        base_offset + start as u64,
                    );
                }
            } else {
                i += 1;
            }
        }
    }

    fn extract_emails(&mut self, text: &str, base_offset: u64) {
        let bytes = text.as_bytes();
        for (at_idx, &b) in bytes.iter().enumerate() {
            if b != b'@' {
                continue;
            }
            let mut start = at_idx;
            while start > 0 && is_email_local(bytes[start - 1]) {
                start -= 1;
            }
            let mut end = at_idx + 1;
            while end < bytes.len() && is_email_domain(bytes[end]) {
                end += 1;
            }
            let local = &text[start..at_idx];
            let domain = text[at_idx + 1..end].trim_end_matches('.');
            if is_valid_email_parts(local, domain) {
                let email = format!("{local}@{domain}");
                self.record_ioc(IocKind::Email, email, base_offset + start as u64);
            }
        }
    }

    fn extract_suspicious(&mut self, text: &str, base_offset: u64) {
        let lower = text.to_ascii_lowercase();
        for &indicator in SUSPICIOUS_INDICATORS {
            if let Some(idx) = lower.find(indicator) {
                let matched = &text[idx..idx + indicator.len()];
                self.record_ioc(
                    IocKind::SuspiciousIndicator,
                    matched.to_string(),
                    base_offset + idx as u64,
                );
            }
        }
    }
}

fn is_valid_ipv4(candidate: &str) -> bool {
    let mut count = 0;
    for part in candidate.split('.') {
        count += 1;
        if part.is_empty() || part.len() > 3 || (part.len() > 1 && part.starts_with('0')) {
            return false;
        }
        if part.parse::<u8>().is_err() {
            return false;
        }
    }
    count == 4
}

fn is_email_local(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'%' | b'+' | b'-')
}

fn is_email_domain(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-')
}

fn is_valid_email_parts(local: &str, domain: &str) -> bool {
    if local.is_empty() || domain.is_empty() {
        return false;
    }
    if domain.starts_with('.') || domain.starts_with('-') || domain.ends_with('-') {
        return false;
    }
    let Some((_, tld)) = domain.rsplit_once('.') else {
        return false;
    };
    tld.len() >= 2 && tld.bytes().all(|b| b.is_ascii_alphabetic())
}
