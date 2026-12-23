use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn from_str_loose(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "info" | "note" => Some(Self::Info),
            "low" => Some(Self::Low),
            "medium" | "med" | "warn" | "warning" => Some(Self::Medium),
            "high" => Some(Self::High),
            "critical" | "crit" | "error" => Some(Self::Critical),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    pub fn sarif_level(&self) -> &'static str {
        match self {
            Self::Critical | Self::High => "error",
            Self::Medium => "warning",
            Self::Low | Self::Info => "note",
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    InvisibleUnicode,
    BidiOverride,
    HiddenComment,
    EncodedPayload,
    InstructionOverride,
    Exfiltration,
    McpRisk,
}

impl Category {
    pub fn from_str_loose(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().replace('-', "_").as_str() {
            "invisible_unicode" | "unicode" => Some(Self::InvisibleUnicode),
            "bidi_override" | "bidi" => Some(Self::BidiOverride),
            "hidden_comment" | "comment" | "html_comment" => Some(Self::HiddenComment),
            "encoded_payload" | "encoding" | "encoded" => Some(Self::EncodedPayload),
            "instruction_override" | "override" => Some(Self::InstructionOverride),
            "exfiltration" | "exfil" => Some(Self::Exfiltration),
            "mcp_risk" | "mcp" | "supply_chain" => Some(Self::McpRisk),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::InvisibleUnicode => "invisible_unicode",
            Self::BidiOverride => "bidi_override",
            Self::HiddenComment => "hidden_comment",
            Self::EncodedPayload => "encoded_payload",
            Self::InstructionOverride => "instruction_override",
            Self::Exfiltration => "exfiltration",
            Self::McpRisk => "mcp_risk",
        }
    }
}

impl fmt::Display for Category {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileKind {
    AgentsMd,
    ClaudeMd,
    RulesFile,
    SkillFile,
    McpConfig,
    Custom,
}

impl FileKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::AgentsMd => "agents_md",
            Self::ClaudeMd => "claude_md",
            Self::RulesFile => "rules_file",
            Self::SkillFile => "skill_file",
            Self::McpConfig => "mcp_config",
            Self::Custom => "custom",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Location {
    pub file: String,
    pub line: usize,
    pub column: usize,
    pub end_column: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub rule_id: String,
    pub rule_name: String,
    pub category: Category,
    pub severity: Severity,
    pub location: Location,
    pub message: String,
    pub snippet: String,
    pub matched_text: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decoded_preview: Option<String>,
    pub remediation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScannedFile {
    pub path: String,
    pub kind: FileKind,
    pub bytes: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScanSummary {
    pub total_files: usize,
    pub total_findings: usize,
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    pub info: usize,
}

impl ScanSummary {
    pub fn from_results(files: &[ScannedFile], findings: &[Finding]) -> Self {
        let mut s = Self {
            total_files: files.len(),
            total_findings: findings.len(),
            ..Default::default()
        };
        for f in findings {
            match f.severity {
                Severity::Critical => s.critical += 1,
                Severity::High => s.high += 1,
                Severity::Medium => s.medium += 1,
                Severity::Low => s.low += 1,
                Severity::Info => s.info += 1,
            }
        }
        s
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub tool_name: String,
    pub tool_version: String,
    pub target: String,
    pub scanned_files: Vec<ScannedFile>,
    pub findings: Vec<Finding>,
    pub summary: ScanSummary,
}

impl ScanReport {
    pub fn new(target: impl Into<String>, scanned_files: Vec<ScannedFile>, mut findings: Vec<Finding>) -> Self {
        findings.sort_by(|a, b| {
            a.location
                .file
                .cmp(&b.location.file)
                .then(a.location.line.cmp(&b.location.line))
                .then(a.location.column.cmp(&b.location.column))
                .then(b.severity.cmp(&a.severity))
                .then(a.rule_id.cmp(&b.rule_id))
        });
        let summary = ScanSummary::from_results(&scanned_files, &findings);
        Self {
            tool_name: "zwidth".to_string(),
            tool_version: env!("CARGO_PKG_VERSION").to_string(),
            target: target.into(),
            scanned_files,
            findings,
            summary,
        }
    }

    pub fn has_findings_at_or_above(&self, threshold: Severity) -> bool {
        self.findings.iter().any(|f| f.severity >= threshold)
    }
}

#[derive(Debug, Clone)]
pub struct Rule {
    pub id: String,
    pub name: String,
    pub category: Category,
    pub severity: Severity,
    pub description: String,
    pub remediation: String,
    pub patterns: Vec<String>,
    pub exclude_patterns: Vec<String>,
    pub case_sensitive: bool,
}
