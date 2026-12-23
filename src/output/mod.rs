pub mod pr_comment;
pub mod pretty;
pub mod sarif;

use crate::model::ScanReport;
use anyhow::Result;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputFormat {
    Pretty,
    Json,
    Sarif,
    Markdown,
}

impl OutputFormat {
    pub fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "pretty" | "text" | "cli" => Ok(Self::Pretty),
            "json" => Ok(Self::Json),
            "sarif" => Ok(Self::Sarif),
            "md" | "markdown" | "pr" => Ok(Self::Markdown),
            other => anyhow::bail!("unsupported output format `{other}` (expected: pretty, json, sarif, markdown)"),
        }
    }
}

pub fn render(report: &ScanReport, format: OutputFormat, no_color: bool) -> Result<String> {
    match format {
        OutputFormat::Pretty => Ok(pretty::render(report, no_color)),
        OutputFormat::Json => Ok(serde_json::to_string_pretty(report)?),
        OutputFormat::Sarif => sarif::render(report),
        OutputFormat::Markdown => Ok(pr_comment::render_markdown(report)),
    }
}
