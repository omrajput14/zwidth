use crate::model::{Finding, ScanReport};
use anyhow::Result;
use serde_json::{json, Value};
use std::collections::BTreeMap;

const SARIF_SCHEMA: &str =
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json";

pub fn render(report: &ScanReport) -> Result<String> {
    let mut rules_map: BTreeMap<&str, &Finding> = BTreeMap::new();
    for f in &report.findings {
        rules_map.entry(&f.rule_id).or_insert(f);
    }

    let rules_json: Vec<Value> = rules_map
        .into_iter()
        .map(|(id, f)| {
            json!({
                "id": id,
                "name": f.rule_name,
                "shortDescription": { "text": f.rule_name },
                "fullDescription": { "text": f.message },
                "help": { "text": f.remediation },
                "defaultConfiguration": { "level": f.severity.sarif_level() },
                "properties": {
                    "category": f.category.as_str(),
                    "severity": f.severity.as_str(),
                    "tags": ["security", "prompt-injection", "ai-agents"]
                }
            })
        })
        .collect();

    let results_json: Vec<Value> = report
        .findings
        .iter()
        .map(|f| {
            let mut msg = f.message.clone();
            if let Some(decoded) = &f.decoded_preview {
                msg.push_str(&format!(" | Decoded payload: {decoded}"));
            }
            json!({
                "ruleId": f.rule_id,
                "level": f.severity.sarif_level(),
                "message": { "text": msg },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": normalize_uri(&f.location.file),
                            "uriBaseId": "%SRCROOT%"
                        },
                        "region": {
                            "startLine": f.location.line.max(1),
                            "startColumn": f.location.column.max(1),
                            "endColumn": f.location.end_column.max(f.location.column + 1),
                            "snippet": { "text": f.snippet }
                        }
                    }
                }]
            })
        })
        .collect();

    let sarif = json!({
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": report.tool_name,
                    "version": report.tool_version,
                    "informationUri": "https://github.com/0mrajput/zwidth",
                    "rules": rules_json
                }
            },
            "results": results_json
        }]
    });

    Ok(serde_json::to_string_pretty(&sarif)?)
}

fn normalize_uri(path: &str) -> String {
    path.trim_start_matches("./").replace('\\', "/")
}
