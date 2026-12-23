use crate::model::{Finding, ScanReport};

pub const PR_COMMENT_MARKER: &str = "<!-- zwidth-scan-report -->";

pub fn render_markdown(report: &ScanReport) -> String {
    let mut out = String::new();
    out.push_str(PR_COMMENT_MARKER);
    out.push('\n');

    if report.findings.is_empty() {
        out.push_str(&format!(
            "### ✅ zwidth: No hidden injections found\n\nScanned **{}** agent file(s) in `{}` with 0 findings.\n",
            report.summary.total_files, report.target
        ));
        return out;
    }

    out.push_str(&format!(
        "### 🚨 zwidth flagged **{}** potential prompt injection(s)\n\n",
        report.summary.total_findings
    ));
    out.push_str(&format!(
        "Scanned **{}** agent file(s) — **{} critical**, **{} high**, **{} medium**, **{} low**.\n\n",
        report.summary.total_files,
        report.summary.critical,
        report.summary.high,
        report.summary.medium,
        report.summary.low
    ));

    out.push_str("| Severity | Rule | Location | Finding |\n");
    out.push_str("| --- | --- | --- | --- |\n");
    for f in &report.findings {
        let loc = format!("`{}:{}`", f.location.file, f.location.line);
        let msg = escape_md_table(&f.rule_name);
        out.push_str(&format!(
            "| `{}` | `{}` | {} | {} |\n",
            f.severity.as_str().to_uppercase(),
            f.rule_id,
            loc,
            msg
        ));
    }

    out.push_str("\n<details>\n<summary>Flagged lines & remediation details</summary>\n\n");
    for f in &report.findings {
        out.push_str(&render_single_finding_block(f));
        out.push('\n');
    }
    out.push_str("</details>\n");
    out
}

pub fn render_inline_comment(f: &Finding) -> String {
    let mut out = format!(
        "**[zwidth]** `{}` (`{}` — **{}**) at line {}:\n\n{}",
        f.rule_id,
        f.rule_name,
        f.severity.as_str().to_uppercase(),
        f.location.line,
        f.message
    );
    out.push_str(&format!("\n\n```text\n{}\n```", f.snippet));
    if let Some(decoded) = &f.decoded_preview {
        out.push_str(&format!("\n\n**Decoded payload:** `{}`", decoded.replace('`', "'")));
    }
    out.push_str(&format!("\n\n**Fix:** {}", f.remediation));
    out
}

fn render_single_finding_block(f: &Finding) -> String {
    let mut block = format!(
        "#### `{}:{}` (col {}) — `[{}]` {}\n- **Severity:** `{}`\n- **Detail:** {}\n- **Line {}:** `{}`\n",
        f.location.file,
        f.location.line,
        f.location.column,
        f.rule_id,
        f.rule_name,
        f.severity.as_str().to_uppercase(),
        f.message,
        f.location.line,
        f.snippet.replace('`', "'")
    );
    if let Some(decoded) = &f.decoded_preview {
        block.push_str(&format!("- **Decoded:** `{}`\n", decoded.replace('`', "'")));
    }
    block.push_str(&format!("- **Fix:** {}\n", f.remediation));
    block
}

fn escape_md_table(s: &str) -> String {
    s.replace('|', "\\|").replace('\n', " ")
}
