use crate::model::{Finding, ScanReport};
use crate::output::pr_comment::{render_inline_comment, render_markdown, PR_COMMENT_MARKER};
use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;

#[derive(Debug, Clone)]
pub struct PrContext {
    pub repo: String,
    pub pr_number: u64,
    pub head_sha: String,
    pub token: String,
}

impl PrContext {
    pub fn from_env() -> Result<Self> {
        let token = std::env::var("GITHUB_TOKEN")
            .context("GITHUB_TOKEN environment variable is required to post PR comments")?;
        let repo = std::env::var("GITHUB_REPOSITORY")
            .context("GITHUB_REPOSITORY environment variable is required")?;
        let event_path = std::env::var("GITHUB_EVENT_PATH")
            .context("GITHUB_EVENT_PATH environment variable is required")?;
        let event_raw = fs::read_to_string(&event_path)
            .with_context(|| format!("failed reading GITHUB_EVENT_PATH at {event_path}"))?;
        let event: Value = serde_json::from_str(&event_raw)?;

        let pr = event
            .get("pull_request")
            .context("GitHub event does not contain a `pull_request` payload")?;
        let pr_number = pr
            .get("number")
            .and_then(|v| v.as_u64())
            .context("pull_request.number missing in GitHub event")?;
        let head_sha = pr
            .get("head")
            .and_then(|h| h.get("sha"))
            .and_then(|s| s.as_str())
            .context("pull_request.head.sha missing in GitHub event")?
            .to_string();

        Ok(Self {
            repo,
            pr_number,
            head_sha,
            token,
        })
    }
}

/// Parse a unified diff patch header (`@@ -old,count +new,count @@`) into added/modified right-side line numbers.
pub fn parse_added_lines_from_patch(patch: &str) -> HashSet<usize> {
    let mut lines = HashSet::new();
    let mut cur_right: usize = 0;
    let mut in_hunk = false;

    for raw in patch.lines() {
        if raw.starts_with("@@") {
            if let Some(plus_part) = raw.split('+').nth(1) {
                let num_str = plus_part
                    .split(|c: char| c == ',' || c == ' ')
                    .next()
                    .unwrap_or("1");
                cur_right = num_str.parse::<usize>().unwrap_or(1);
                in_hunk = true;
            }
            continue;
        }
        if !in_hunk {
            continue;
        }
        if raw.starts_with('+') && !raw.starts_with("+++") {
            lines.insert(cur_right);
            cur_right += 1;
        } else if raw.starts_with('-') && !raw.starts_with("---") {
            // deleted line on left side; right line does not advance
        } else if raw.starts_with('\\') {
            // "\ No newline at end of file"
        } else {
            lines.insert(cur_right);
            cur_right += 1;
        }
    }
    lines
}

/// Normalize a finding path against a scanned target prefix so `zwidth scan ./docs`
/// matches `docs/AGENTS.md` in GitHub's `/pulls/{pr}/files` response.
pub fn repo_relative_path(file: &str, target_prefix: Option<&str>) -> String {
    let clean = file.trim_start_matches("./").replace('\\', "/");
    let Some(prefix) = target_prefix else {
        return clean;
    };
    let clean_prefix = prefix.trim_matches(|c| c == '.' || c == '/').replace('\\', "/");
    if clean_prefix.is_empty() || clean.starts_with(&format!("{clean_prefix}/")) || clean == clean_prefix {
        clean
    } else {
        format!("{clean_prefix}/{clean}")
    }
}

pub fn select_inline_comments<'a>(
    findings: &'a [Finding],
    diff_lines_by_file: &HashMap<String, HashSet<usize>>,
    target_prefix: Option<&str>,
) -> Vec<(String, &'a Finding, String)> {
    findings
        .iter()
        .filter_map(|f| {
            let rel = repo_relative_path(&f.location.file, target_prefix);
            let in_diff = diff_lines_by_file
                .get(&rel)
                .is_some_and(|set| set.contains(&f.location.line));
            if in_diff {
                Some((rel, f, render_inline_comment(f)))
            } else {
                None
            }
        })
        .take(25)
        .collect()
}

pub fn post_pr_comments(ctx: &PrContext, report: &ScanReport, target_path: &Path) -> Result<()> {
    let api_base = std::env::var("GITHUB_API_URL")
        .unwrap_or_else(|_| "https://api.github.com".to_string());
    let target_prefix = compute_target_prefix(target_path);

    // 1. Fetch PR files (up to 3 pages) to locate exact diff lines for inline review comments
    let mut diff_map: HashMap<String, HashSet<usize>> = HashMap::new();
    for page in 1..=3 {
        let files_url = format!(
            "{api_base}/repos/{}/pulls/{}/files?per_page=100&page={page}",
            ctx.repo, ctx.pr_number
        );
        let files_json = gh_api_request("GET", &files_url, &ctx.token, None)?;
        let Value::Array(items) = serde_json::from_str::<Value>(&files_json)? else {
            break;
        };
        let count = items.len();
        for item in items {
            if let Some(filename) = item.get("filename").and_then(|v| v.as_str()) {
                let patch = item.get("patch").and_then(|v| v.as_str()).unwrap_or("");
                diff_map.insert(
                    filename.trim_start_matches("./").to_string(),
                    parse_added_lines_from_patch(patch),
                );
            }
        }
        if count < 100 {
            break;
        }
    }

    // 2. Post inline review comments on exact flagged lines in the PR diff
    let inline = select_inline_comments(&report.findings, &diff_map, target_prefix.as_deref());
    if !inline.is_empty() {
        let review_comments: Vec<Value> = inline
            .into_iter()
            .map(|(path, f, body)| {
                json!({
                    "path": path,
                    "line": f.location.line,
                    "side": "RIGHT",
                    "body": body
                })
            })
            .collect();

        let review_url = format!(
            "{api_base}/repos/{}/pulls/{}/reviews",
            ctx.repo, ctx.pr_number
        );
        let payload = json!({
            "commit_id": ctx.head_sha,
            "event": "COMMENT",
            "body": format!("zwidth flagged {} line(s) in this PR.", review_comments.len()),
            "comments": review_comments
        });
        if let Err(err) = gh_api_request("POST", &review_url, &ctx.token, Some(&payload.to_string())) {
            eprintln!("zwidth warning: could not post inline PR review comments: {err}");
        }
    }

    // 3. Upsert summary PR comment (updates previous zwidth comment instead of spamming)
    let comments_url = format!(
        "{api_base}/repos/{}/issues/{}/comments?per_page=100",
        ctx.repo, ctx.pr_number
    );
    let existing_id = gh_api_request("GET", &comments_url, &ctx.token, None)
        .ok()
        .and_then(|body| serde_json::from_str::<Value>(&body).ok())
        .and_then(|val| match val {
            Value::Array(arr) => arr.into_iter().find_map(|c| {
                let body = c.get("body").and_then(|b| b.as_str())?;
                if body.contains(PR_COMMENT_MARKER) {
                    c.get("id").and_then(|id| id.as_u64())
                } else {
                    None
                }
            }),
            _ => None,
        });

    let md = render_markdown(report);
    let summary_payload = json!({ "body": md }).to_string();

    if let Some(comment_id) = existing_id {
        let patch_url = format!(
            "{api_base}/repos/{}/issues/comments/{comment_id}",
            ctx.repo,
        );
        gh_api_request("PATCH", &patch_url, &ctx.token, Some(&summary_payload))?;
    } else if !report.findings.is_empty() {
        let post_url = format!(
            "{api_base}/repos/{}/issues/{}/comments",
            ctx.repo, ctx.pr_number
        );
        gh_api_request("POST", &post_url, &ctx.token, Some(&summary_payload))?;
    }

    Ok(())
}

fn compute_target_prefix(target: &Path) -> Option<String> {
    let s = target.to_string_lossy();
    let trimmed = s.trim_matches(|c| c == '.' || c == '/');
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

/// Call GitHub REST API without leaking `GITHUB_TOKEN` or request bodies in process `argv`.
fn gh_api_request(method: &str, url: &str, token: &str, body: Option<&str>) -> Result<String> {
    let mut temp_guard: Option<TempBodyFile> = None;

    let mut config = format!(
        "header = \"Authorization: Bearer {}\"\nurl = \"{}\"\n",
        escape_curl_cfg(token),
        escape_curl_cfg(url)
    );
    if let Some(b) = body {
        let tf = TempBodyFile::write(b)?;
        config.push_str(&format!("data-binary = \"@{}\"\n", escape_curl_cfg(&tf.path_str)));
        temp_guard = Some(tf);
    }

    let mut child = Command::new("curl")
        .args([
            "-fsSL",
            "--max-time",
            "15",
            "-X",
            method,
            "-K",
            "-",
            "-H",
            "Accept: application/vnd.github+json",
            "-H",
            "X-GitHub-Api-Version: 2022-11-28",
            "-H",
            "User-Agent: zwidth-action/0.1",
            "-H",
            "Content-Type: application/json",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("failed spawning curl for GitHub API")?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(config.as_bytes())?;
    }

    let out = child.wait_with_output().context("failed waiting on curl")?;
    drop(temp_guard);

    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        bail!("GitHub API {method} {url} failed: {}", err.trim());
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

fn escape_curl_cfg(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

struct TempBodyFile {
    path: std::path::PathBuf,
    path_str: String,
}

impl TempBodyFile {
    fn write(content: &str) -> Result<Self> {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = std::env::temp_dir().join(format!("zwidth_gh_{}_{}.json", std::process::id(), nanos));
        let mut opts = OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        opts.mode(0o600);
        let mut file = opts
            .open(&path)
            .with_context(|| format!("failed creating temp body file {}", path.display()))?;
        file.write_all(content.as_bytes())?;
        let path_str = path.to_string_lossy().to_string();
        Ok(Self { path, path_str })
    }
}

impl Drop for TempBodyFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}
