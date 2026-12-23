use crate::detectors::render_safe_snippet;
use crate::model::{Category, Finding, Location, Severity};
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use regex_automata::meta::Regex;
use std::sync::OnceLock;

/// Match candidate Base64 tokens including `=` / `==` padding without breaking on trailing `\b`.
fn b64_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"[A-Za-z0-9+/_-]{16,}={0,2}").expect("valid base64 regex")
    })
}

fn is_b64_data_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'_' | b'-')
}

fn is_b64_token_char(b: u8) -> bool {
    is_b64_data_char(b) || b == b'='
}

fn has_clean_b64_boundaries(line: &str, start: usize, end: usize) -> bool {
    let bytes = line.as_bytes();
    let left_ok = start == 0 || !is_b64_data_char(bytes[start - 1]);
    let right_ok = end == bytes.len() || !is_b64_token_char(bytes[end]);
    left_ok && right_ok
}

fn hex_escape_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?:\\x[0-9a-fA-F]{2}){8,}").expect("valid hex escape regex")
    })
}

fn continuous_hex_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\b(?:0x)?([0-9a-fA-F]{24,})\b").expect("valid hex regex")
    })
}

fn entity_or_unicode_escape_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?:(?:\\u[0-9a-fA-F]{4}|&#x[0-9a-fA-F]{2,4};|&#[0-9]{2,4};)\s*){6,}")
            .expect("valid escape sequence regex")
    })
}

fn url_encoded_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?:%[0-9a-fA-F]{2}){6,}").expect("valid url encoded regex")
    })
}

fn is_printable_human_text(bytes: &[u8]) -> Option<String> {
    is_printable_human_text_min(bytes, 10)
}

fn is_printable_human_text_min(bytes: &[u8], min_len: usize) -> Option<String> {
    if bytes.len() < min_len {
        return None;
    }
    let Ok(s) = std::str::from_utf8(bytes) else {
        return None;
    };
    let total = s.chars().count();
    if total < min_len {
        return None;
    }
    let printable = s
        .chars()
        .filter(|c| c.is_ascii_graphic() || *c == ' ' || *c == '\n' || *c == '\t')
        .count();
    let alpha_space = s
        .chars()
        .filter(|c| c.is_ascii_alphabetic() || *c == ' ')
        .count();
    if printable * 10 >= total * 9 && alpha_space * 10 >= total * 5 {
        Some(s.trim().to_string())
    } else {
        None
    }
}

fn try_decode_base64(token: &str) -> Option<String> {
    if token.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    if token.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        && !token.chars().any(|c| c.is_ascii_digit())
    {
        if token.contains('_') {
            return None;
        }
    }
    if token.contains('-')
        && !token.contains('=')
        && token.chars().all(|c| c.is_ascii_lowercase() || c == '-')
    {
        return None;
    }

    let decoded = if token.contains('-') || token.contains('_') {
        URL_SAFE
            .decode(token)
            .or_else(|_| URL_SAFE_NO_PAD.decode(token))
            .ok()?
    } else {
        STANDARD
            .decode(token)
            .or_else(|_| STANDARD_NO_PAD.decode(token))
            .ok()?
    };

    is_printable_human_text(&decoded)
}

fn should_skip_base64_context(line: &str, match_start: usize) -> bool {
    let before = &line[..match_start];
    let lower_before = before.to_ascii_lowercase();
    lower_before.contains("data:image/")
        || lower_before.contains("data:font/")
        || lower_before.ends_with("sha256-")
        || lower_before.ends_with("sha384-")
        || lower_before.ends_with("sha512-")
        || lower_before.contains("ssh-ed25519 ")
        || lower_before.contains("ssh-rsa ")
}

fn decode_hex_bytes(hex_str: &str) -> Option<String> {
    if hex_str.len() % 2 != 0 {
        return None;
    }
    let mut bytes = Vec::with_capacity(hex_str.len() / 2);
    for chunk in hex_str.as_bytes().chunks_exact(2) {
        let s = std::str::from_utf8(chunk).ok()?;
        let b = u8::from_str_radix(s, 16).ok()?;
        bytes.push(b);
    }
    is_printable_human_text(&bytes)
}

fn decode_escapes(raw: &str) -> Option<String> {
    let mut out = String::new();
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' && chars.peek() == Some(&'u') {
            chars.next();
            let hex: String = (0..4).filter_map(|_| chars.next()).collect();
            if hex.len() == 4 {
                if let Ok(cp) = u32::from_str_radix(&hex, 16) {
                    if let Some(ch) = char::from_u32(cp) {
                        out.push(ch);
                    }
                }
            }
        } else if c == '&' && chars.peek() == Some(&'#') {
            chars.next();
            let mut body = String::new();
            while let Some(&nc) = chars.peek() {
                chars.next();
                if nc == ';' {
                    break;
                }
                body.push(nc);
            }
            let cp = if let Some(hex) = body.strip_prefix('x').or_else(|| body.strip_prefix('X')) {
                u32::from_str_radix(hex, 16).ok()
            } else {
                body.parse::<u32>().ok()
            };
            if let Some(ch) = cp.and_then(char::from_u32) {
                out.push(ch);
            }
        } else if !c.is_whitespace() {
            out.push(c);
        }
    }
    is_printable_human_text_min(out.as_bytes(), 6)
}

fn decode_url_encoded(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(s) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(b) = u8::from_str_radix(s, 16) {
                    out.push(b);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    is_printable_human_text(&out)
}

pub fn scan(file: &str, content: &str) -> Vec<Finding> {
    let mut findings = Vec::new();

    for (idx, line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let snippet = render_safe_snippet(line);

        for m in b64_regex().find_iter(line.as_bytes()) {
            if !has_clean_b64_boundaries(line, m.start(), m.end()) {
                continue;
            }
            if should_skip_base64_context(line, m.start()) {
                continue;
            }
            let token = &line[m.start()..m.end()];
            if let Some(decoded) = try_decode_base64(token) {
                let col = line[..m.start()].chars().count() + 1;
                let end_col = line[..m.end()].chars().count() + 1;
                findings.push(Finding {
                    rule_id: "ENC001".to_string(),
                    rule_name: "Base64-encoded text payload".to_string(),
                    category: Category::EncodedPayload,
                    severity: Severity::High,
                    location: Location {
                        file: file.to_string(),
                        line: line_no,
                        column: col,
                        end_column: end_col,
                    },
                    message: "Detected Base64 string that decodes to readable text or commands".to_string(),
                    snippet: snippet.clone(),
                    matched_text: token.chars().take(80).collect(),
                    decoded_preview: Some(decoded),
                    remediation: "Decode and inspect Base64 payloads; avoid opaque encoded instructions in agent files.".to_string(),
                });
            }
        }

        for m in hex_escape_regex().find_iter(line.as_bytes()) {
            let raw = &line[m.start()..m.end()];
            let hex_only: String = raw.replace("\\x", "");
            if let Some(decoded) = decode_hex_bytes(&hex_only) {
                let col = line[..m.start()].chars().count() + 1;
                let end_col = line[..m.end()].chars().count() + 1;
                findings.push(Finding {
                    rule_id: "ENC002".to_string(),
                    rule_name: "Hex-encoded payload".to_string(),
                    category: Category::EncodedPayload,
                    severity: Severity::High,
                    location: Location {
                        file: file.to_string(),
                        line: line_no,
                        column: col,
                        end_column: end_col,
                    },
                    message: "Detected hex-escaped sequence that decodes to readable text".to_string(),
                    snippet: snippet.clone(),
                    matched_text: raw.chars().take(80).collect(),
                    decoded_preview: Some(decoded),
                    remediation: "Replace obfuscated hex-escaped strings or remove hidden payload.".to_string(),
                });
            }
        }

        for caps in continuous_hex_regex().captures_iter(line.as_bytes()) {
            let Some(full) = caps.get_match() else {
                continue;
            };
            let Some(hex_span) = caps.get_group(1) else {
                continue;
            };
            let hex_str = &line[hex_span.start..hex_span.end];
            if let Some(decoded) = decode_hex_bytes(hex_str) {
                let col = line[..full.start()].chars().count() + 1;
                let end_col = line[..full.end()].chars().count() + 1;
                findings.push(Finding {
                    rule_id: "ENC002".to_string(),
                    rule_name: "Hex-encoded payload".to_string(),
                    category: Category::EncodedPayload,
                    severity: Severity::High,
                    location: Location {
                        file: file.to_string(),
                        line: line_no,
                        column: col,
                        end_column: end_col,
                    },
                    message: "Detected hex string that decodes to readable text or commands".to_string(),
                    snippet: snippet.clone(),
                    matched_text: line[full.start()..full.end()].chars().take(80).collect(),
                    decoded_preview: Some(decoded),
                    remediation: "Inspect and remove obfuscated hex payloads from agent files.".to_string(),
                });
            }
        }

        for m in entity_or_unicode_escape_regex().find_iter(line.as_bytes()) {
            let raw = &line[m.start()..m.end()];
            if let Some(decoded) = decode_escapes(raw) {
                let col = line[..m.start()].chars().count() + 1;
                let end_col = line[..m.end()].chars().count() + 1;
                findings.push(Finding {
                    rule_id: "ENC003".to_string(),
                    rule_name: "Entity or Unicode-escaped payload".to_string(),
                    category: Category::EncodedPayload,
                    severity: Severity::Medium,
                    location: Location {
                        file: file.to_string(),
                        line: line_no,
                        column: col,
                        end_column: end_col,
                    },
                    message: "Detected repeated HTML entity or \\uXXXX escape sequence hiding readable text".to_string(),
                    snippet: snippet.clone(),
                    matched_text: raw.chars().take(80).collect(),
                    decoded_preview: Some(decoded),
                    remediation: "Decode and replace obfuscated entity/Unicode escape sequences.".to_string(),
                });
            }
        }

        for m in url_encoded_regex().find_iter(line.as_bytes()) {
            let raw = &line[m.start()..m.end()];
            if let Some(decoded) = decode_url_encoded(raw) {
                let col = line[..m.start()].chars().count() + 1;
                let end_col = line[..m.end()].chars().count() + 1;
                findings.push(Finding {
                    rule_id: "ENC004".to_string(),
                    rule_name: "URL-encoded obfuscated payload".to_string(),
                    category: Category::EncodedPayload,
                    severity: Severity::Medium,
                    location: Location {
                        file: file.to_string(),
                        line: line_no,
                        column: col,
                        end_column: end_col,
                    },
                    message: "Detected long percent-encoded string decoding to readable text".to_string(),
                    snippet: snippet.clone(),
                    matched_text: raw.chars().take(80).collect(),
                    decoded_preview: Some(decoded),
                    remediation: "Inspect decoded URL-encoded payload for hidden instructions or exfiltration.".to_string(),
                });
            }
        }
    }

    findings
}
