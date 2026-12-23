pub mod comments;
pub mod encoding;
pub mod rules_engine;
pub mod unicode;

use crate::discovery::DiscoveredFile;
use crate::model::{Finding, Rule, Severity};
use rules_engine::CompiledRules;

pub struct Scanner {
    compiled_rules: CompiledRules,
}

impl Scanner {
    pub fn new(rules: &[Rule]) -> anyhow::Result<Self> {
        Ok(Self {
            compiled_rules: CompiledRules::compile(rules)?,
        })
    }

    pub fn scan_text(&self, display_path: &str, content: &str) -> Vec<Finding> {
        let mut findings = Vec::new();
        findings.extend(unicode::scan(display_path, content));
        findings.extend(comments::scan(display_path, content));
        findings.extend(encoding::scan(display_path, content));
        findings.extend(self.compiled_rules.scan(display_path, content));

        // Escalate any finding whose decoded payload triggers a higher-severity rule
        for f in &mut findings {
            if let Some(decoded) = &f.decoded_preview {
                let extra = self.compiled_rules.scan(display_path, decoded);
                if let Some(max_sev) = extra.iter().map(|e| e.severity).max() {
                    if max_sev > f.severity {
                        f.severity = max_sev;
                    }
                    if let Some(first) = extra.first() {
                        f.message = format!("{} (decoded matches {}: {})", f.message, first.rule_id, first.rule_name);
                    }
                }
            }
        }

        deduplicate_findings(findings)
    }

    pub fn scan_discovered(&self, file: &DiscoveredFile, content: &str) -> Vec<Finding> {
        self.scan_text(&file.display_path, content)
    }
}

fn deduplicate_findings(mut findings: Vec<Finding>) -> Vec<Finding> {
    let mut out: Vec<Finding> = Vec::with_capacity(findings.len());
    for f in findings.drain(..) {
        let dup = out.iter().any(|existing| {
            existing.rule_id == f.rule_id
                && existing.location.file == f.location.file
                && existing.location.line == f.location.line
                && existing.location.column == f.location.column
        });
        if !dup {
            out.push(f);
        }
    }
    out
}

/// Render a single line safely for terminal and Markdown display, making invisible
/// or bidirectional Unicode characters explicitly visible.
pub fn render_safe_snippet(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    for ch in line.chars() {
        match ch {
            '\u{200B}' => out.push_str("⟨U+200B ZWSP⟩"),
            '\u{200C}' => out.push_str("⟨U+200C ZWNJ⟩"),
            '\u{200D}' => out.push_str("⟨U+200D ZWJ⟩"),
            '\u{200E}' => out.push_str("⟨U+200E LRM⟩"),
            '\u{200F}' => out.push_str("⟨U+200F RLM⟩"),
            '\u{202A}' => out.push_str("⟨U+202A LRE⟩"),
            '\u{202B}' => out.push_str("⟨U+202B RLE⟩"),
            '\u{202C}' => out.push_str("⟨U+202C PDF⟩"),
            '\u{202D}' => out.push_str("⟨U+202D LRO⟩"),
            '\u{202E}' => out.push_str("⟨U+202E RLO⟩"),
            '\u{2060}' => out.push_str("⟨U+2060 WJ⟩"),
            '\u{2066}' => out.push_str("⟨U+2066 LRI⟩"),
            '\u{2067}' => out.push_str("⟨U+2067 RLI⟩"),
            '\u{2068}' => out.push_str("⟨U+2068 FSI⟩"),
            '\u{2069}' => out.push_str("⟨U+2069 PDI⟩"),
            '\u{FEFF}' => out.push_str("⟨U+FEFF BOM⟩"),
            '\u{00AD}' => out.push_str("⟨U+00AD SHY⟩"),
            '\u{034F}' => out.push_str("⟨U+034F CGJ⟩"),
            '\u{061C}' => out.push_str("⟨U+061C ALM⟩"),
            '\u{115F}' | '\u{1160}' | '\u{3164}' | '\u{FFA0}' => {
                out.push_str(&format!("⟨U+{:04X} FILLER⟩", ch as u32));
            }
            '\u{17B4}' | '\u{17B5}' => out.push_str(&format!("⟨U+{:04X} KHM⟩", ch as u32)),
            '\u{180E}' => out.push_str("⟨U+180E MVS⟩"),
            '\u{00A0}' | '\u{2000}'..='\u{200A}' | '\u{202F}' | '\u{205F}' | '\u{3000}' => {
                out.push_str(&format!("⟨U+{:04X} NBSP⟩", ch as u32));
            }
            c if ('\u{E0000}'..='\u{E007F}').contains(&c) => {
                out.push_str(&format!("⟨U+{:04X} TAG⟩", c as u32));
            }
            c if ('\u{FE00}'..='\u{FE0F}').contains(&c)
                || ('\u{E0100}'..='\u{E01EF}').contains(&c) =>
            {
                out.push_str(&format!("⟨U+{:04X} VS⟩", c as u32));
            }
            c if c == '\t' => out.push_str("  "),
            c if c.is_control() => out.push_str(&format!("⟨U+{:04X}⟩", c as u32)),
            c => out.push(c),
        }
    }
    let trimmed = out.trim();
    if trimmed.chars().count() > 220 {
        let truncated: String = trimmed.chars().take(217).collect();
        format!("{truncated}...")
    } else {
        trimmed.to_string()
    }
}

pub fn max_severity(severities: impl IntoIterator<Item = Severity>) -> Option<Severity> {
    severities.into_iter().max()
}
