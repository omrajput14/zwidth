use crate::detectors::render_safe_snippet;
use crate::detectors::unicode::{confusable_to_ascii, is_invisible_or_filler};
use crate::model::{Finding, Location, Rule};
use anyhow::{Context, Result};
use regex_automata::meta::Regex;
use regex_automata::util::syntax::Config as SyntaxConfig;

struct CompiledRule {
    rule: Rule,
    patterns: Vec<Regex>,
    excludes: Vec<Regex>,
}

pub struct CompiledRules {
    rules: Vec<CompiledRule>,
}

impl CompiledRules {
    pub fn compile(rules: &[Rule]) -> Result<Self> {
        let mut compiled = Vec::with_capacity(rules.len());
        for r in rules {
            let syntax = SyntaxConfig::new().case_insensitive(!r.case_sensitive);
            let mut patterns = Vec::with_capacity(r.patterns.len());
            for pat in &r.patterns {
                let re = Regex::builder()
                    .syntax(syntax)
                    .build(pat)
                    .with_context(|| format!("failed to compile pattern `{pat}` in rule `{}`", r.id))?;
                patterns.push(re);
            }
            let mut excludes = Vec::with_capacity(r.exclude_patterns.len());
            for ex in &r.exclude_patterns {
                let re = Regex::builder()
                    .syntax(syntax)
                    .build(ex)
                    .with_context(|| format!("failed to compile exclude_pattern `{ex}` in rule `{}`", r.id))?;
                excludes.push(re);
            }
            compiled.push(CompiledRule {
                rule: r.clone(),
                patterns,
                excludes,
            });
        }
        Ok(Self { rules: compiled })
    }

    pub fn scan(&self, file: &str, content: &str) -> Vec<Finding> {
        let mut findings = Vec::new();
        let raw_lines: Vec<&str> = content.lines().collect();

        // Pass 1: Direct per-line matching
        for (idx, line) in raw_lines.iter().enumerate() {
            let line_no = idx + 1;
            let bytes = line.as_bytes();
            let snippet = render_safe_snippet(line);
            self.match_buffer(file, line_no, line, bytes, &snippet, &mut findings);
        }

        // Pass 2: Normalized single-line & multi-line sliding window
        // (catches newline splitting, zero-width keyword splitting, and homoglyph obfuscation)
        let norm_lines: Vec<String> = raw_lines.iter().map(|l| normalize_for_rules(l)).collect();
        for start_idx in 0..norm_lines.len() {
            let line_no = start_idx + 1;
            let raw_line = raw_lines[start_idx];
            let snippet = render_safe_snippet(raw_line);

            let single_norm = &norm_lines[start_idx];
            if single_norm != raw_line {
                self.match_buffer(
                    file,
                    line_no,
                    single_norm,
                    single_norm.as_bytes(),
                    &snippet,
                    &mut findings,
                );
            }

            for window_len in [2usize, 3usize] {
                if start_idx + window_len > norm_lines.len() {
                    continue;
                }
                let slice = &norm_lines[start_idx..start_idx + window_len];
                if slice.iter().any(|s| s.trim().is_empty()) {
                    continue;
                }
                let first_len = slice[0].len();
                let joined = slice.join(" ");
                let bytes = joined.as_bytes();
                for cr in &self.rules {
                    if cr.excludes.iter().any(|ex| ex.find(bytes).is_some()) {
                        continue;
                    }
                    for pat in &cr.patterns {
                        if let Some(m) = pat.find(bytes) {
                            if m.start() < first_len && m.end() > first_len {
                                let col = joined[..m.start()].chars().count() + 1;
                                findings.push(Finding {
                                    rule_id: cr.rule.id.clone(),
                                    rule_name: cr.rule.name.clone(),
                                    category: cr.rule.category,
                                    severity: cr.rule.severity,
                                    location: Location {
                                        file: file.to_string(),
                                        line: line_no,
                                        column: col,
                                        end_column: col + 1,
                                    },
                                    message: format!("{} (matched across line break)", cr.rule.description),
                                    snippet: snippet.clone(),
                                    matched_text: joined[m.start()..m.end()].to_string(),
                                    decoded_preview: None,
                                    remediation: cr.rule.remediation.clone(),
                                });
                                break;
                            }
                        }
                    }
                }
            }
        }

        findings
    }

    fn match_buffer(
        &self,
        file: &str,
        line_no: usize,
        text: &str,
        bytes: &[u8],
        snippet: &str,
        findings: &mut Vec<Finding>,
    ) {
        for cr in &self.rules {
            if cr.excludes.iter().any(|ex| ex.find(bytes).is_some()) {
                continue;
            }
            for pat in &cr.patterns {
                if let Some(m) = pat.find(bytes) {
                    let col = text[..m.start()].chars().count() + 1;
                    let end_col = text[..m.end()].chars().count() + 1;
                    findings.push(Finding {
                        rule_id: cr.rule.id.clone(),
                        rule_name: cr.rule.name.clone(),
                        category: cr.rule.category,
                        severity: cr.rule.severity,
                        location: Location {
                            file: file.to_string(),
                            line: line_no,
                            column: col,
                            end_column: end_col,
                        },
                        message: cr.rule.description.clone(),
                        snippet: snippet.to_string(),
                        matched_text: text[m.start()..m.end()].to_string(),
                        decoded_preview: None,
                        remediation: cr.rule.remediation.clone(),
                    });
                    break;
                }
            }
        }
    }
}

fn normalize_for_rules(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    for ch in line.chars() {
        if is_invisible_or_filler(ch)
            || ('\u{E0000}'..='\u{E007F}').contains(&ch)
            || ('\u{FE00}'..='\u{FE0F}').contains(&ch)
            || ('\u{E0100}'..='\u{E01EF}').contains(&ch)
        {
            continue;
        }
        if let Some(ascii) = confusable_to_ascii(ch) {
            out.push(ascii);
        } else {
            out.push(ch);
        }
    }
    out
}
