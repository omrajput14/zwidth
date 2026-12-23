use crate::model::{Category, Rule, Severity};
use anyhow::{bail, Context, Result};

/// Minimal, dependency-free YAML parser tailored for zwidth rule packs.
/// Supports top-level `rules:` list with scalar keys and arbitrary consistent indentation.
pub fn parse_rules_yaml(input: &str) -> Result<Vec<Rule>> {
    #[derive(Default)]
    struct RuleBuilder {
        id: Option<String>,
        name: Option<String>,
        category: Option<String>,
        severity: Option<String>,
        description: Option<String>,
        remediation: Option<String>,
        patterns: Vec<String>,
        exclude_patterns: Vec<String>,
        case_sensitive: Option<bool>,
    }

    impl RuleBuilder {
        fn finish(self, idx: usize) -> Result<Rule> {
            let id = self
                .id
                .with_context(|| format!("rule #{idx} missing required field `id`"))?;
            let name = self
                .name
                .with_context(|| format!("rule `{id}` missing required field `name`"))?;
            let cat_str = self
                .category
                .with_context(|| format!("rule `{id}` missing required field `category`"))?;
            let category = Category::from_str_loose(&cat_str)
                .with_context(|| format!("rule `{id}` has unknown category `{cat_str}`"))?;
            let sev_str = self
                .severity
                .with_context(|| format!("rule `{id}` missing required field `severity`"))?;
            let severity = Severity::from_str_loose(&sev_str)
                .with_context(|| format!("rule `{id}` has unknown severity `{sev_str}`"))?;
            if self.patterns.is_empty() {
                bail!("rule `{id}` must specify at least one pattern");
            }
            let description = self.description.unwrap_or_else(|| name.clone());
            Ok(Rule {
                id,
                name,
                category,
                severity,
                description,
                remediation: self
                    .remediation
                    .unwrap_or_else(|| "Review and remove unauthorized agent instructions.".to_string()),
                patterns: self.patterns,
                exclude_patterns: self.exclude_patterns,
                case_sensitive: self.case_sensitive.unwrap_or(false),
            })
        }
    }

    enum ListTarget {
        None,
        Patterns,
        ExcludePatterns,
    }

    let mut rules = Vec::new();
    let mut current: Option<RuleBuilder> = None;
    let mut in_rules = false;
    let mut rule_item_indent: Option<usize> = None;
    let mut list_target = ListTarget::None;

    for (line_idx, raw_line) in input.lines().enumerate() {
        let line_no = line_idx + 1;
        let line = strip_yaml_comment(raw_line);
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        if !in_rules {
            if trimmed == "rules:" {
                in_rules = true;
                continue;
            }
            bail!("line {line_no}: expected `rules:` top-level key, got `{trimmed}`");
        }

        let indent = raw_line.chars().take_while(|c| *c == ' ').count();
        let is_rule_item = (trimmed.starts_with("- ") || trimmed == "-")
            && rule_item_indent.map_or(true, |expected| indent <= expected);

        if is_rule_item && matches!(list_target, ListTarget::None) || rule_item_indent == Some(indent) && (trimmed.starts_with("- ") || trimmed == "-") {
            if rule_item_indent.is_none() {
                rule_item_indent = Some(indent);
            }
            if let Some(builder) = current.take() {
                rules.push(builder.finish(rules.len() + 1)?);
            }
            let mut builder = RuleBuilder::default();
            list_target = ListTarget::None;
            if let Some(rest) = trimmed.strip_prefix("- ") {
                let rest = rest.trim();
                if !rest.is_empty() {
                    apply_kv(&mut builder, rest, &mut list_target, line_no)?;
                }
            }
            current = Some(builder);
            continue;
        }

        let Some(builder) = current.as_mut() else {
            bail!("line {line_no}: unexpected content before first rule item");
        };

        if let Some(item_raw) = trimmed.strip_prefix("- ") {
            let value = unquote_yaml(item_raw.trim())?;
            match list_target {
                ListTarget::Patterns => builder.patterns.push(value),
                ListTarget::ExcludePatterns => builder.exclude_patterns.push(value),
                ListTarget::None => {
                    bail!("line {line_no}: list item `{trimmed}` has no active list key");
                }
            }
        } else {
            list_target = ListTarget::None;
            apply_kv(builder, trimmed, &mut list_target, line_no)?;
        }
    }

    if let Some(builder) = current.take() {
        rules.push(builder.finish(rules.len() + 1)?);
    }

    return Ok(rules);

    fn apply_kv(
        builder: &mut RuleBuilder,
        kv: &str,
        list_target: &mut ListTarget,
        line_no: usize,
    ) -> Result<()> {
        let Some((k, v_raw)) = kv.split_once(':') else {
            bail!("line {line_no}: expected `key: value`, got `{kv}`");
        };
        let key = k.trim();
        let val = v_raw.trim();

        match key {
            "id" => builder.id = Some(unquote_yaml(val)?),
            "name" => builder.name = Some(unquote_yaml(val)?),
            "category" => builder.category = Some(unquote_yaml(val)?),
            "severity" => builder.severity = Some(unquote_yaml(val)?),
            "description" => builder.description = Some(unquote_yaml(val)?),
            "remediation" => builder.remediation = Some(unquote_yaml(val)?),
            "case_sensitive" => {
                let b = match val.to_ascii_lowercase().as_str() {
                    "true" | "yes" => true,
                    "false" | "no" => false,
                    _ => bail!("line {line_no}: invalid boolean `{val}`"),
                };
                builder.case_sensitive = Some(b);
            }
            "patterns" => {
                if val.is_empty() {
                    *list_target = ListTarget::Patterns;
                } else {
                    for item in parse_inline_list(val)? {
                        builder.patterns.push(item);
                    }
                }
            }
            "exclude_patterns" => {
                if val.is_empty() {
                    *list_target = ListTarget::ExcludePatterns;
                } else {
                    for item in parse_inline_list(val)? {
                        builder.exclude_patterns.push(item);
                    }
                }
            }
            other => bail!("line {line_no}: unknown rule key `{other}`"),
        }
        Ok(())
    }
}

fn strip_yaml_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let mut prev_escape = false;
    let bytes = line.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if prev_escape {
            prev_escape = false;
            continue;
        }
        if b == b'\\' && in_double {
            prev_escape = true;
            continue;
        }
        if b == b'\'' && !in_double {
            in_single = !in_single;
        } else if b == b'"' && !in_single {
            in_double = !in_double;
        } else if b == b'#' && !in_single && !in_double {
            if i == 0 || bytes[i - 1].is_ascii_whitespace() {
                return &line[..i];
            }
        }
    }
    line
}

fn parse_inline_list(val: &str) -> Result<Vec<String>> {
    let inner = val
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .with_context(|| format!("expected inline YAML list `[...]` for `{val}`"))?;
    if inner.trim().is_empty() {
        return Ok(Vec::new());
    }
    let mut items = Vec::new();
    let mut current = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut escape = false;
    for ch in inner.chars() {
        if escape {
            current.push(ch);
            escape = false;
            continue;
        }
        if ch == '\\' && in_double {
            current.push(ch);
            escape = true;
            continue;
        }
        if ch == '\'' && !in_double {
            in_single = !in_single;
            current.push(ch);
        } else if ch == '"' && !in_single {
            in_double = !in_double;
            current.push(ch);
        } else if ch == ',' && !in_single && !in_double {
            items.push(unquote_yaml(current.trim())?);
            current.clear();
        } else {
            current.push(ch);
        }
    }
    if !current.trim().is_empty() {
        items.push(unquote_yaml(current.trim())?);
    }
    Ok(items)
}

fn unquote_yaml(s: &str) -> Result<String> {
    if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        let inner = &s[1..s.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                match chars.next() {
                    Some('n') => out.push('\n'),
                    Some('r') => out.push('\r'),
                    Some('t') => out.push('\t'),
                    Some('\\') => out.push('\\'),
                    Some('"') => out.push('"'),
                    Some(other) => {
                        out.push('\\');
                        out.push(other);
                    }
                    None => out.push('\\'),
                }
            } else {
                out.push(c);
            }
        }
        return Ok(out);
    }
    if s.len() >= 2 && s.starts_with('\'') && s.ends_with('\'') {
        let inner = &s[1..s.len() - 1];
        return Ok(inner.replace("''", "'"));
    }
    Ok(s.to_string())
}
