use crate::model::{ScanReport, Severity};
use std::io::IsTerminal;

pub fn render(report: &ScanReport, force_no_color: bool) -> String {
    let color = !force_no_color
        && std::env::var_os("NO_COLOR").is_none()
        && std::io::stdout().is_terminal();

    let bold = if color { "\x1b[1m" } else { "" };
    let dim = if color { "\x1b[2m" } else { "" };
    let reset = if color { "\x1b[0m" } else { "" };
    let green = if color { "\x1b[32m" } else { "" };
    let cyan = if color { "\x1b[36m" } else { "" };

    let mut out = String::new();
    out.push_str(&format!(
        "{bold}zwidth{reset} v{} — scanning `{}` ({} agent file(s))\n",
        report.tool_version, report.target, report.summary.total_files
    ));

    if report.findings.is_empty() {
        out.push_str(&format!(
            "\n{green}✓ No hidden prompt injections or suspicious rules detected.{reset}\n"
        ));
        return out;
    }

    let mut last_file: Option<&str> = None;
    for f in &report.findings {
        if last_file != Some(f.location.file.as_str()) {
            out.push_str(&format!("\n{bold}{cyan}{}{reset}\n", f.location.file));
            last_file = Some(&f.location.file);
        }

        let badge = severity_badge(f.severity, color);
        out.push_str(&format!(
            "  {badge} {bold}[{}]{reset} {} {dim}(line {}, col {}){reset}\n",
            f.rule_id, f.rule_name, f.location.line, f.location.column
        ));
        out.push_str(&format!("    {}\n", f.message));
        out.push_str(&format!(
            "    {dim}line {:>4} |{reset} {}\n",
            f.location.line, f.snippet
        ));
        if let Some(decoded) = &f.decoded_preview {
            out.push_str(&format!("    {dim}decoded   |{reset} {}\n", decoded));
        }
        out.push_str(&format!("    {dim}fix       |{reset} {}\n", f.remediation));
    }

    out.push_str(&format!(
        "\n{bold}Summary:{reset} {} finding(s) across {} file(s) — critical: {}, high: {}, medium: {}, low: {}, info: {}\n",
        report.summary.total_findings,
        report.summary.total_files,
        report.summary.critical,
        report.summary.high,
        report.summary.medium,
        report.summary.low,
        report.summary.info
    ));

    out
}

fn severity_badge(sev: Severity, color: bool) -> &'static str {
    if !color {
        return match sev {
            Severity::Critical => "[CRITICAL]",
            Severity::High => "[HIGH]",
            Severity::Medium => "[MEDIUM]",
            Severity::Low => "[LOW]",
            Severity::Info => "[INFO]",
        };
    }
    match sev {
        Severity::Critical => "\x1b[1;31m[CRITICAL]\x1b[0m",
        Severity::High => "\x1b[31m[HIGH]\x1b[0m",
        Severity::Medium => "\x1b[33m[MEDIUM]\x1b[0m",
        Severity::Low => "\x1b[36m[LOW]\x1b[0m",
        Severity::Info => "\x1b[2m[INFO]\x1b[0m",
    }
}
