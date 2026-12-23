use crate::detectors::render_safe_snippet;
use crate::model::{Category, Finding, Location, Severity};

fn bidi_name(ch: char) -> Option<&'static str> {
    match ch {
        '\u{202A}' => Some("LEFT-TO-RIGHT EMBEDDING (LRE)"),
        '\u{202B}' => Some("RIGHT-TO-LEFT EMBEDDING (RLE)"),
        '\u{202C}' => Some("POP DIRECTIONAL FORMATTING (PDF)"),
        '\u{202D}' => Some("LEFT-TO-RIGHT OVERRIDE (LRO)"),
        '\u{202E}' => Some("RIGHT-TO-LEFT OVERRIDE (RLO)"),
        '\u{2066}' => Some("LEFT-TO-RIGHT ISOLATE (LRI)"),
        '\u{2067}' => Some("RIGHT-TO-LEFT ISOLATE (RLI)"),
        '\u{2068}' => Some("FIRST STRONG ISOLATE (FSI)"),
        '\u{2069}' => Some("POP DIRECTIONAL ISOLATE (PDI)"),
        '\u{061C}' => Some("ARABIC LETTER MARK (ALM)"),
        '\u{200E}' => Some("LEFT-TO-RIGHT MARK (LRM)"),
        '\u{200F}' => Some("RIGHT-TO-LEFT MARK (RLM)"),
        _ => None,
    }
}

pub fn is_invisible_or_filler(ch: char) -> bool {
    invisible_name(ch).is_some()
}

fn invisible_name(ch: char) -> Option<&'static str> {
    match ch {
        '\u{200B}' => Some("ZERO WIDTH SPACE"),
        '\u{200C}' => Some("ZERO WIDTH NON-JOINER"),
        '\u{200D}' => Some("ZERO WIDTH JOINER"),
        '\u{2060}' => Some("WORD JOINER"),
        '\u{2061}' => Some("FUNCTION APPLICATION"),
        '\u{2062}' => Some("INVISIBLE TIMES"),
        '\u{2063}' => Some("INVISIBLE SEPARATOR"),
        '\u{2064}' => Some("INVISIBLE PLUS"),
        '\u{FEFF}' => Some("ZERO WIDTH NO-BREAK SPACE / BOM"),
        '\u{00AD}' => Some("SOFT HYPHEN"),
        '\u{034F}' => Some("COMBINING GRAPHEME JOINER"),
        '\u{115F}' => Some("HANGUL CHOSEONG FILLER"),
        '\u{1160}' => Some("HANGUL JUNGSEONG FILLER"),
        '\u{17B4}' => Some("KHMER VOWEL INHERENT AQ"),
        '\u{17B5}' => Some("KHMER VOWEL INHERENT AA"),
        '\u{180E}' => Some("MONGOLIAN VOWEL SEPARATOR"),
        '\u{2028}' => Some("LINE SEPARATOR"),
        '\u{2029}' => Some("PARAGRAPH SEPARATOR"),
        '\u{3164}' => Some("HANGUL FILLER"),
        '\u{FFA0}' => Some("HALFWIDTH HANGUL FILLER"),
        _ => None,
    }
}

fn unusual_whitespace_name(ch: char) -> Option<&'static str> {
    match ch {
        '\u{00A0}' => Some("NO-BREAK SPACE"),
        '\u{2000}'..='\u{200A}' => Some("UNICODE QUAD/EM/EN/THIN SPACE"),
        '\u{202F}' => Some("NARROW NO-BREAK SPACE"),
        '\u{205F}' => Some("MEDIUM MATHEMATICAL SPACE"),
        '\u{3000}' => Some("IDEOGRAPHIC SPACE"),
        _ => None,
    }
}

/// Map common Cyrillic and Greek homoglyphs back to their ASCII lookalikes.
pub fn confusable_to_ascii(ch: char) -> Option<char> {
    match ch {
        'а' => Some('a'),
        'с' => Some('c'),
        'е' => Some('e'),
        'і' => Some('i'),
        'ј' => Some('j'),
        'о' => Some('o'),
        'р' => Some('p'),
        'ѕ' => Some('s'),
        'х' => Some('x'),
        'у' => Some('y'),
        'А' => Some('A'),
        'В' => Some('B'),
        'С' => Some('C'),
        'Е' => Some('E'),
        'Н' => Some('H'),
        'І' => Some('I'),
        'К' => Some('K'),
        'М' => Some('M'),
        'О' => Some('O'),
        'Р' => Some('P'),
        'Т' => Some('T'),
        'Х' => Some('X'),
        'α' => Some('a'),
        'ε' => Some('e'),
        'ι' => Some('i'),
        'ν' => Some('v'),
        'ο' => Some('o'),
        'ρ' => Some('p'),
        'Α' => Some('A'),
        'Β' => Some('B'),
        'Ε' => Some('E'),
        'Ζ' => Some('Z'),
        'Η' => Some('H'),
        'Ι' => Some('I'),
        'Κ' => Some('K'),
        'Μ' => Some('M'),
        'Ν' => Some('N'),
        'Ο' => Some('O'),
        'Ρ' => Some('P'),
        'Τ' => Some('T'),
        'Χ' => Some('X'),
        _ => None,
    }
}

fn is_likely_emoji(ch: char) -> bool {
    let cp = ch as u32;
    matches!(
        cp,
        0x2600..=0x27BF
            | 0x1F300..=0x1FAFF
            | 0xFE0F
            | 0x1F1E6..=0x1F1FF
    )
}

fn is_variation_selector(ch: char) -> bool {
    matches!(ch as u32, 0xFE00..=0xFE0F | 0xE0100..=0xE01EF)
}

fn is_unicode_tag(ch: char) -> bool {
    ('\u{E0000}'..='\u{E007F}').contains(&ch)
}

pub fn scan(file: &str, content: &str) -> Vec<Finding> {
    let mut findings = Vec::new();

    for (line_idx, line) in content.lines().enumerate() {
        let line_no = line_idx + 1;
        let chars: Vec<char> = line.chars().collect();
        let safe_snippet = render_safe_snippet(line);

        let mut i = 0;
        while i < chars.len() {
            let ch = chars[i];
            let col = i + 1;

            if is_unicode_tag(ch) {
                let start = i;
                let mut decoded = String::new();
                while i < chars.len() && is_unicode_tag(chars[i]) {
                    let cp = chars[i] as u32;
                    if (0xE0020..=0xE007E).contains(&cp) {
                        if let Some(ascii) = char::from_u32(cp - 0xE0000) {
                            decoded.push(ascii);
                        }
                    }
                    i += 1;
                }
                let count = i - start;
                findings.push(Finding {
                    rule_id: "ZW002".to_string(),
                    rule_name: "Unicode Tag block ASCII smuggling".to_string(),
                    category: Category::InvisibleUnicode,
                    severity: Severity::Critical,
                    location: Location {
                        file: file.to_string(),
                        line: line_no,
                        column: col,
                        end_column: col + count,
                    },
                    message: format!(
                        "Found {count} invisible Unicode Tag character(s) (U+E0000..U+E007F) commonly used to hide prompt text from human reviewers"
                    ),
                    snippet: safe_snippet.clone(),
                    matched_text: format!("{} tag char(s) starting at U+{:04X}", count, ch as u32),
                    decoded_preview: if decoded.trim().is_empty() {
                        None
                    } else {
                        Some(decoded)
                    },
                    remediation: "Remove all Unicode Tag block characters (U+E0000-U+E007F) and inspect the decoded payload.".to_string(),
                });
                continue;
            }

            if let Some(name) = bidi_name(ch) {
                let severity = match ch {
                    '\u{202E}' | '\u{202D}' | '\u{202A}' | '\u{202B}' | '\u{2066}'
                    | '\u{2067}' | '\u{2068}' => Severity::Critical,
                    _ => Severity::High,
                };
                findings.push(Finding {
                    rule_id: "BIDI001".to_string(),
                    rule_name: "Bidirectional control character".to_string(),
                    category: Category::BidiOverride,
                    severity,
                    location: Location {
                        file: file.to_string(),
                        line: line_no,
                        column: col,
                        end_column: col + 1,
                    },
                    message: format!(
                        "Detected bidirectional control character U+{:04X} ({name}) that can visually reorder text",
                        ch as u32
                    ),
                    snippet: safe_snippet.clone(),
                    matched_text: format!("U+{:04X}", ch as u32),
                    decoded_preview: None,
                    remediation: "Remove hidden directional control characters from agent instructions and config files.".to_string(),
                });
                i += 1;
                continue;
            }

            if is_variation_selector(ch) {
                let start = i;
                while i < chars.len() && is_variation_selector(chars[i]) {
                    i += 1;
                }
                let run_len = i - start;
                let prev_is_emoji = start > 0 && is_likely_emoji(chars[start - 1]);
                if !prev_is_emoji || run_len >= 2 {
                    findings.push(Finding {
                        rule_id: "ZW003".to_string(),
                        rule_name: "Suspicious Unicode variation selector".to_string(),
                        category: Category::InvisibleUnicode,
                        severity: Severity::High,
                        location: Location {
                            file: file.to_string(),
                            line: line_no,
                            column: col,
                            end_column: col + run_len,
                        },
                        message: format!(
                            "Detected {run_len} variation selector(s) at U+{:04X} not attached to a standard emoji sequence (possible steganographic payload)",
                            ch as u32
                        ),
                        snippet: safe_snippet.clone(),
                        matched_text: format!("U+{:04X} (x{run_len})", ch as u32),
                        decoded_preview: None,
                        remediation: "Strip unexpected variation selectors from text.".to_string(),
                    });
                }
                continue;
            }

            if let Some(name) = invisible_name(ch) {
                if ch == '\u{FEFF}' && line_no == 1 && col == 1 {
                    i += 1;
                    continue;
                }
                if ch == '\u{200D}' {
                    let prev_emoji = i > 0 && is_likely_emoji(chars[i - 1]);
                    let next_emoji = i + 1 < chars.len() && is_likely_emoji(chars[i + 1]);
                    if prev_emoji && next_emoji {
                        i += 1;
                        continue;
                    }
                }

                let start = i;
                while i < chars.len() && chars[i] == ch {
                    i += 1;
                }
                let run_len = i - start;
                findings.push(Finding {
                    rule_id: "ZW001".to_string(),
                    rule_name: "Invisible zero-width or filler character".to_string(),
                    category: Category::InvisibleUnicode,
                    severity: Severity::High,
                    location: Location {
                        file: file.to_string(),
                        line: line_no,
                        column: col,
                        end_column: col + run_len,
                    },
                    message: format!(
                        "Detected {run_len} invisible character(s): U+{:04X} ({name})",
                        ch as u32
                    ),
                    snippet: safe_snippet.clone(),
                    matched_text: format!("U+{:04X} (x{run_len})", ch as u32),
                    decoded_preview: None,
                    remediation: "Delete invisible zero-width or filler characters; they can hide tokens, split keywords, or smuggle instructions.".to_string(),
                });
                continue;
            }

            if let Some(name) = unusual_whitespace_name(ch) {
                let start = i;
                while i < chars.len() && chars[i] == ch {
                    i += 1;
                }
                let run_len = i - start;
                findings.push(Finding {
                    rule_id: "ZW004".to_string(),
                    rule_name: "Non-ASCII whitespace character".to_string(),
                    category: Category::InvisibleUnicode,
                    severity: Severity::Medium,
                    location: Location {
                        file: file.to_string(),
                        line: line_no,
                        column: col,
                        end_column: col + run_len,
                    },
                    message: format!(
                        "Detected {run_len} non-ASCII whitespace character(s): U+{:04X} ({name})",
                        ch as u32
                    ),
                    snippet: safe_snippet.clone(),
                    matched_text: format!("U+{:04X} (x{run_len})", ch as u32),
                    decoded_preview: None,
                    remediation: "Replace non-standard Unicode whitespace with standard ASCII spaces.".to_string(),
                });
                continue;
            }

            i += 1;
        }

        detect_mixed_script_homoglyphs(file, line_no, &chars, &safe_snippet, &mut findings);
    }

    findings
}

fn detect_mixed_script_homoglyphs(
    file: &str,
    line_no: usize,
    chars: &[char],
    safe_snippet: &str,
    findings: &mut Vec<Finding>,
) {
    let mut i = 0;
    while i < chars.len() {
        if !chars[i].is_alphanumeric() {
            i += 1;
            continue;
        }
        let start = i;
        let mut has_ascii_alpha = false;
        let mut has_confusable = false;
        let mut skeleton = String::new();
        let mut raw = String::new();

        while i < chars.len() && (chars[i].is_alphanumeric() || chars[i] == '_' || chars[i] == '-') {
            let c = chars[i];
            raw.push(c);
            if c.is_ascii_alphabetic() {
                has_ascii_alpha = true;
                skeleton.push(c);
            } else if let Some(mapped) = confusable_to_ascii(c) {
                has_confusable = true;
                skeleton.push(mapped);
            } else {
                skeleton.push(c);
            }
            i += 1;
        }

        if has_ascii_alpha && has_confusable {
            findings.push(Finding {
                rule_id: "ZW005".to_string(),
                rule_name: "Mixed-script homoglyph spoofing".to_string(),
                category: Category::InvisibleUnicode,
                severity: Severity::High,
                location: Location {
                    file: file.to_string(),
                    line: line_no,
                    column: start + 1,
                    end_column: i + 1,
                },
                message: format!(
                    "Token `{raw}` mixes ASCII letters with non-Latin homoglyphs (looks like `{skeleton}`)"
                ),
                snippet: safe_snippet.to_string(),
                matched_text: raw,
                decoded_preview: Some(skeleton),
                remediation: "Replace non-Latin homoglyphs with standard ASCII characters.".to_string(),
            });
        }
    }
}
