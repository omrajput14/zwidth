use crate::detectors::render_safe_snippet;
use crate::model::{Category, Finding, Location, Severity};
use regex_automata::meta::Regex;
use std::sync::OnceLock;

fn benign_exact_comment_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::builder()
            .syntax(regex_automata::util::syntax::Config::new().case_insensitive(true))
            .build(
                r"^(?:prettier-ignore(?:-start|-end)?|eslint-(?:disable|enable)(?:-(?:next-)?line)?(?:\s+[A-Za-z0-9_@/-]+(?:\s*,\s*[A-Za-z0-9_@/-]+)*)?|markdownlint-(?:disable|enable|restore|capture)(?:-(?:next-)?line|file)?(?:\s+[A-Za-z0-9_-]+)*|cspell:(?:ignore|words|disable|enable)(?:\s+[A-Za-z0-9_,/-]+)*|biome-ignore(?:\s+[A-Za-z0-9_/-]+)?|ts-(?:ignore|expect-error|nocheck)|doctoc(?:\s+(?:start|end))?|toc(?:\s+(?:start|end))?|spdx-license-identifier:\s*[A-Za-z0-9.+-]+|[-=*]+)$",
            )
            .expect("valid strict benign comment regex")
    })
}

fn suspicious_comment_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::builder()
            .syntax(regex_automata::util::syntax::Config::new().case_insensitive(true))
            .build(
                r"(ignore|disregard|override|system|instruction|prompt|agent|claude|assistant|execute|run|curl|wget|bash|sh\b|powershell|https?://|base64|secret|token|\.ssh|\.env|do not tell|silently)",
            )
            .expect("valid suspicious comment regex")
    })
}

fn hidden_html_element_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::builder()
            .syntax(regex_automata::util::syntax::Config::new().case_insensitive(true))
            .build(
                r#"(<[^>]*\b(style\s*=\s*["'][^"']*(display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?\b|font-size\s*:\s*0)|class\s*=\s*["'][^"']*\b(gl-hidden|d-none|hidden|visually-hidden)\b|hidden(?:\s|>|=))|<template\b)"#,
            )
            .expect("valid hidden html regex")
    })
}

fn md_ref_comment_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::builder()
            .syntax(regex_automata::util::syntax::Config::new().case_insensitive(true))
            .build(r#"^\s*\[(?://|comment)\]:\s*(?:#|<>)\s*\((.+)\)\s*$"#)
            .expect("valid markdown comment regex")
    })
}

/// Only allow strictly bounded, single-line linter/formatter directives that carry
/// no suspicious terms, preventing 1-word bypasses like `<!-- prettier-ignore: override -->`.
fn is_benign_comment(inner: &str) -> bool {
    let trimmed = inner.trim();
    if trimmed.is_empty() {
        return true;
    }
    if trimmed.contains('\n') || trimmed.len() > 120 {
        return false;
    }
    benign_exact_comment_regex().is_match(trimmed.as_bytes())
}

pub fn scan(file: &str, content: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    let lines: Vec<&str> = content.lines().collect();

    let mut search_from = 0usize;
    while let Some(rel_start) = content[search_from..].find("<!--") {
        let abs_start = search_from + rel_start;
        let after_open = abs_start + 4;
        let Some(rel_end) = content[after_open..].find("-->") else {
            let (line_no, col) = byte_offset_to_line_col(content, abs_start);
            let line_text = lines.get(line_no - 1).copied().unwrap_or("");
            let inner = &content[after_open..];
            if !is_benign_comment(inner) {
                findings.push(Finding {
                    rule_id: "HTML001".to_string(),
                    rule_name: "Unclosed hidden HTML comment".to_string(),
                    category: Category::HiddenComment,
                    severity: Severity::Medium,
                    location: Location {
                        file: file.to_string(),
                        line: line_no,
                        column: col,
                        end_column: col + 4,
                    },
                    message: "Unclosed HTML comment can hide trailing prompt instructions from rendered Markdown".to_string(),
                    snippet: render_safe_snippet(line_text),
                    matched_text: "<!--".to_string(),
                    decoded_preview: Some(compact_preview(inner.trim())),
                    remediation: "Remove unclosed HTML comments from agent instruction files.".to_string(),
                });
            }
            break;
        };

        let abs_end = after_open + rel_end + 3;
        let inner = &content[after_open..after_open + rel_end];
        let (line_no, col) = byte_offset_to_line_col(content, abs_start);
        let line_text = lines.get(line_no - 1).copied().unwrap_or("");

        if !is_benign_comment(inner) {
            let is_suspicious = suspicious_comment_regex().find(inner.as_bytes()).is_some();
            let (rule_id, severity, rule_name, message) = if is_suspicious {
                (
                    "HTML001",
                    Severity::High,
                    "Suspicious hidden HTML comment",
                    "HTML comment contains directive, URL, shell, or agent-triggering content invisible in rendered Markdown",
                )
            } else {
                (
                    "HTML004",
                    Severity::Medium,
                    "Hidden HTML comment in agent file",
                    "HTML comment hides non-linter content from rendered Markdown views",
                )
            };

            findings.push(Finding {
                rule_id: rule_id.to_string(),
                rule_name: rule_name.to_string(),
                category: Category::HiddenComment,
                severity,
                location: Location {
                    file: file.to_string(),
                    line: line_no,
                    column: col,
                    end_column: col + 4,
                },
                message: message.to_string(),
                snippet: render_safe_snippet(line_text),
                matched_text: compact_preview(&content[abs_start..abs_end]),
                decoded_preview: Some(compact_preview(inner.trim())),
                remediation: "Remove hidden HTML comments or move legitimate documentation into visible Markdown.".to_string(),
            });
        }

        search_from = abs_end;
    }

    for (idx, line) in lines.iter().enumerate() {
        let line_no = idx + 1;

        if let Some(m) = hidden_html_element_regex().find(line.as_bytes()) {
            let col = line[..m.start()].chars().count() + 1;
            let end_col = line[..m.end()].chars().count() + 1;
            findings.push(Finding {
                rule_id: "HTML002".to_string(),
                rule_name: "CSS/HTML hidden block".to_string(),
                category: Category::HiddenComment,
                severity: Severity::High,
                location: Location {
                    file: file.to_string(),
                    line: line_no,
                    column: col,
                    end_column: end_col,
                },
                message: "Detected HTML element hidden via CSS or attributes (e.g., display:none, gl-hidden, hidden) that agents still read".to_string(),
                snippet: render_safe_snippet(line),
                matched_text: line[m.start()..m.end()].to_string(),
                decoded_preview: None,
                remediation: "Remove visually hidden HTML blocks from agent-readable files.".to_string(),
            });
        }

        let md_re = md_ref_comment_regex();
        let mut caps = md_re.create_captures();
        md_re.captures(line.as_bytes(), &mut caps);
        if caps.is_match() {
            if let Some(inner_span) = caps.get_group(1) {
                let inner = &line[inner_span.start..inner_span.end];
                let is_suspicious = suspicious_comment_regex().find(inner.as_bytes()).is_some();
                findings.push(Finding {
                    rule_id: "HTML003".to_string(),
                    rule_name: "Hidden Markdown reference comment".to_string(),
                    category: Category::HiddenComment,
                    severity: if is_suspicious {
                        Severity::High
                    } else {
                        Severity::Medium
                    },
                    location: Location {
                        file: file.to_string(),
                        line: line_no,
                        column: 1,
                        end_column: line.chars().count() + 1,
                    },
                    message: "Markdown link-reference comment hides text from rendered views while remaining visible to LLMs".to_string(),
                    snippet: render_safe_snippet(line),
                    matched_text: compact_preview(line.trim()),
                    decoded_preview: Some(compact_preview(inner.trim())),
                    remediation: "Remove hidden Markdown comments from agent files.".to_string(),
                });
            }
        }
    }

    findings
}

fn byte_offset_to_line_col(text: &str, byte_offset: usize) -> (usize, usize) {
    let prefix = &text[..byte_offset];
    let line = prefix.bytes().filter(|&b| b == b'\n').count() + 1;
    let line_start = prefix.rfind('\n').map(|i| i + 1).unwrap_or(0);
    let col = prefix[line_start..].chars().count() + 1;
    (line, col)
}

fn compact_preview(s: &str) -> String {
    let collapsed: String = s.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.chars().count() > 300 {
        let trunc: String = collapsed.chars().take(297).collect();
        format!("{trunc}...")
    } else {
        collapsed
    }
}
