pub mod detectors;
pub mod discovery;
pub mod fetch;
pub mod github;
pub mod model;
pub mod output;
pub mod yaml;

use anyhow::{Context, Result};
use detectors::Scanner;
use model::{Rule, ScanReport, ScannedFile};
use std::fs;
use std::path::Path;

pub const DEFAULT_RULES_YAML: &str = include_str!("../rules/default.yaml");

pub fn load_rules(custom_rules_path: Option<&Path>) -> Result<Vec<Rule>> {
    let mut rules = yaml::parse_rules_yaml(DEFAULT_RULES_YAML)
        .context("failed parsing built-in default rules")?;

    if let Some(path) = custom_rules_path {
        let custom_yaml = fs::read_to_string(path)
            .with_context(|| format!("failed reading custom rules file {}", path.display()))?;
        let custom = yaml::parse_rules_yaml(&custom_yaml)
            .with_context(|| format!("failed parsing custom rules file {}", path.display()))?;
        rules.extend(custom);
    }

    Ok(rules)
}

pub fn scan_path(target: &Path, scan_all: bool, rules: &[Rule]) -> Result<ScanReport> {
    let scanner = Scanner::new(rules)?;
    let discovered = discovery::discover_targets(target, scan_all)?;

    let mut scanned_files = Vec::new();
    let mut all_findings = Vec::new();

    for file in discovered {
        let Ok(bytes) = fs::read(&file.path) else {
            continue;
        };
        // Skip binary files containing NUL bytes
        if bytes.contains(&0) {
            continue;
        }
        let Ok(content) = String::from_utf8(bytes) else {
            continue;
        };
        scanned_files.push(ScannedFile {
            path: file.display_path.clone(),
            kind: file.kind,
            bytes: content.len(),
        });
        all_findings.extend(scanner.scan_discovered(&file, &content));
    }

    Ok(ScanReport::new(
        target.to_string_lossy().to_string(),
        scanned_files,
        all_findings,
    ))
}

pub fn scan_url(url: &str, scan_all: bool, rules: &[Rule]) -> Result<ScanReport> {
    let scanner = Scanner::new(rules)?;
    let fetched = fetch::fetch_url_targets(url, scan_all)?;

    let mut scanned_files = Vec::new();
    let mut all_findings = Vec::new();

    for f in fetched {
        scanned_files.push(ScannedFile {
            path: f.display_path.clone(),
            kind: f.kind,
            bytes: f.content.len(),
        });
        all_findings.extend(scanner.scan_text(&f.display_path, &f.content));
    }

    Ok(ScanReport::new(url.to_string(), scanned_files, all_findings))
}
