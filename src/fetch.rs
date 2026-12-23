use crate::discovery::classify_path;
use crate::model::FileKind;
use anyhow::{bail, Context, Result};
use serde_json::Value;
use std::collections::BTreeSet;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone)]
pub struct FetchedFile {
    pub display_path: String,
    pub kind: FileKind,
    pub content: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GitHubTarget {
    RepoRoot {
        owner: String,
        repo: String,
        git_ref: Option<String>,
    },
    TreeSubpath {
        owner: String,
        repo: String,
        git_ref: String,
        subpath: String,
    },
}

pub fn fetch_url_targets(raw_url: &str, scan_all: bool) -> Result<Vec<FetchedFile>> {
    if let Some(local_path) = raw_url.strip_prefix("file://") {
        let path = PathBuf::from(local_path);
        if path.is_dir() {
            let discovered = crate::discovery::discover_targets(&path, scan_all)?;
            let mut out = Vec::new();
            for d in discovered {
                if let Ok(content) = fs::read_to_string(&d.path) {
                    out.push(FetchedFile {
                        display_path: d.display_path,
                        kind: d.kind,
                        content,
                    });
                }
            }
            return Ok(out);
        }
        let content = fs::read_to_string(&path)
            .with_context(|| format!("failed to read local file:// target {}", path.display()))?;
        let kind = classify_path(&path).unwrap_or(FileKind::SkillFile);
        return Ok(vec![FetchedFile {
            display_path: raw_url.to_string(),
            kind,
            content,
        }]);
    }

    validate_public_http_url(raw_url)?;

    if let Some(target) = parse_github_target(raw_url) {
        return fetch_github_target(&target, scan_all);
    }

    let resolved = github_blob_to_raw(raw_url).unwrap_or_else(|| raw_url.to_string());
    let content = curl_get_text(&resolved)?;
    let path_hint = resolved.split('?').next().unwrap_or(&resolved);
    let kind = classify_path(Path::new(path_hint)).unwrap_or(FileKind::SkillFile);

    Ok(vec![FetchedFile {
        display_path: raw_url.to_string(),
        kind,
        content,
    }])
}

fn fetch_github_target(target: &GitHubTarget, scan_all: bool) -> Result<Vec<FetchedFile>> {
    match target {
        GitHubTarget::RepoRoot {
            owner,
            repo,
            git_ref,
        } => {
            let branch = match git_ref {
                Some(r) => r.clone(),
                None => fetch_github_default_branch(owner, repo)?,
            };
            let tree_url = format!(
                "https://api.github.com/repos/{owner}/{repo}/git/trees/{branch}?recursive=1"
            );
            let tree_json = curl_get_text(&tree_url)?;
            let val: Value = serde_json::from_str(&tree_json)
                .with_context(|| format!("invalid GitHub tree JSON from {tree_url}"))?;

            if val.get("truncated").and_then(|v| v.as_bool()) == Some(true) {
                let api_url = format!(
                    "https://api.github.com/repos/{owner}/{repo}/contents?ref={branch}"
                );
                let mut files = Vec::new();
                fetch_github_contents(&api_url, "", &mut files, 0, scan_all, false)?;
                return Ok(files);
            }

            let blob_paths: Vec<String> = val
                .get("tree")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|item| {
                            if item.get("type").and_then(|t| t.as_str()) != Some("blob") {
                                return None;
                            }
                            let size = item.get("size").and_then(|s| s.as_u64()).unwrap_or(0);
                            if size > 512 * 1024 {
                                return None;
                            }
                            item.get("path")
                                .and_then(|p| p.as_str())
                                .map(ToString::to_string)
                        })
                        .collect()
                })
                .unwrap_or_default();

            let selected = filter_github_tree_paths(&blob_paths, scan_all);
            let mut out = Vec::with_capacity(selected.len());
            for (rel_path, kind) in selected.into_iter().take(40) {
                let raw_url = format!(
                    "https://raw.githubusercontent.com/{owner}/{repo}/{branch}/{rel_path}"
                );
                let content = curl_get_text(&raw_url)
                    .with_context(|| format!("failed fetching remote file `{rel_path}`"))?;
                out.push(FetchedFile {
                    display_path: rel_path,
                    kind,
                    content,
                });
            }
            Ok(out)
        }
        GitHubTarget::TreeSubpath {
            owner,
            repo,
            git_ref,
            subpath,
        } => {
            let api_url = format!(
                "https://api.github.com/repos/{owner}/{repo}/contents/{subpath}?ref={git_ref}"
            );
            let mut files = Vec::new();
            // A targeted `/tree/<ref>/<subpath>` URL explicitly points at a skill/rules subfolder.
            fetch_github_contents(&api_url, subpath, &mut files, 0, true, true)?;
            if files.is_empty() {
                bail!("no scannable text files found at GitHub subpath `{subpath}`");
            }
            Ok(files)
        }
    }
}

fn fetch_github_default_branch(owner: &str, repo: &str) -> Result<String> {
    let repo_url = format!("https://api.github.com/repos/{owner}/{repo}");
    let json_text = curl_get_text(&repo_url)?;
    let val: Value = serde_json::from_str(&json_text)
        .with_context(|| format!("invalid GitHub repo JSON from {repo_url}"))?;
    Ok(val
        .get("default_branch")
        .and_then(|v| v.as_str())
        .unwrap_or("main")
        .to_string())
}

/// Filter repository-wide paths so `check-url` on a repo root only scans known agent files,
/// rules directories, MCP configs, and `SKILL.md` directories (unless `scan_all` is true).
pub fn filter_github_tree_paths(paths: &[String], scan_all: bool) -> Vec<(String, FileKind)> {
    let mut skill_dirs: BTreeSet<PathBuf> = BTreeSet::new();
    for p in paths {
        let path = Path::new(p);
        if path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.eq_ignore_ascii_case("skill.md"))
        {
            if let Some(parent) = path.parent() {
                skill_dirs.insert(parent.to_path_buf());
            }
        }
    }

    let mut out = Vec::new();
    for p in paths {
        if has_skipped_vendor_component(p) {
            continue;
        }
        let path = Path::new(p);
        let in_skill_dir = skill_dirs
            .iter()
            .any(|sd| !sd.as_os_str().is_empty() && path.starts_with(sd));

        let kind = if let Some(k) = classify_path(path) {
            Some(k)
        } else if in_skill_dir && is_candidate_remote_file(p) {
            Some(FileKind::SkillFile)
        } else if scan_all && is_candidate_remote_file(p) {
            Some(FileKind::Custom)
        } else {
            None
        };

        if let Some(k) = kind {
            out.push((p.clone(), k));
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

fn has_skipped_vendor_component(path: &str) -> bool {
    path.split('/').any(|seg| {
        matches!(
            seg,
            ".git" | "node_modules" | "target" | "dist" | "build" | ".venv" | "venv" | "__pycache__"
        )
    })
}

pub fn parse_github_target(url: &str) -> Option<GitHubTarget> {
    let trimmed = url.trim_end_matches('/');
    let rest = trimmed.strip_prefix("https://github.com/")?;
    let parts: Vec<&str> = rest.split('/').collect();
    if parts.len() == 2 {
        return Some(GitHubTarget::RepoRoot {
            owner: parts[0].to_string(),
            repo: parts[1].trim_end_matches(".git").to_string(),
            git_ref: None,
        });
    }
    if parts.len() == 4 && parts[2] == "tree" {
        return Some(GitHubTarget::RepoRoot {
            owner: parts[0].to_string(),
            repo: parts[1].to_string(),
            git_ref: Some(parts[3].to_string()),
        });
    }
    if parts.len() > 4 && parts[2] == "tree" {
        return Some(GitHubTarget::TreeSubpath {
            owner: parts[0].to_string(),
            repo: parts[1].to_string(),
            git_ref: parts[3].to_string(),
            subpath: parts[4..].join("/"),
        });
    }
    None
}

/// Validate scheme, host, and resolved IP addresses to prevent SSRF against loopback,
/// link-local metadata services (169.254.169.254), and RFC1918/ULA private ranges.
pub fn validate_public_http_url(url: &str) -> Result<(String, u16, IpAddr)> {
    let (scheme, rest) = if let Some(r) = url.strip_prefix("https://") {
        ("https", r)
    } else if let Some(r) = url.strip_prefix("http://") {
        ("http", r)
    } else {
        bail!("unsupported URL scheme (expected https://, http://, or file://): {url}");
    };

    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        bail!("invalid URL authority in `{url}`");
    }

    let (host, port) = parse_host_port(authority, if scheme == "https" { 443 } else { 80 })?;
    let lower_host = host.to_ascii_lowercase();
    if lower_host == "localhost"
        || lower_host.ends_with(".localhost")
        || lower_host.ends_with(".local")
        || lower_host.ends_with(".internal")
    {
        bail!("refusing to fetch local/internal hostname `{host}`");
    }

    if let Ok(ip) = host.parse::<IpAddr>() {
        if is_disallowed_ip(ip) {
            bail!("refusing to fetch non-public IP address `{ip}`");
        }
        return Ok((host, port, ip));
    }

    let addrs: Vec<_> = (host.as_str(), port)
        .to_socket_addrs()
        .with_context(|| format!("failed resolving host `{host}`"))?
        .collect();
    if addrs.is_empty() {
        bail!("DNS resolution returned no addresses for `{host}`");
    }

    let mut chosen: Option<IpAddr> = None;
    for addr in addrs {
        let ip = addr.ip();
        if is_disallowed_ip(ip) {
            bail!("refusing `{host}`: resolved to non-public IP `{ip}`");
        }
        if chosen.is_none() {
            chosen = Some(ip);
        }
    }

    Ok((host, port, chosen.unwrap()))
}

fn parse_host_port(authority: &str, default_port: u16) -> Result<(String, u16)> {
    if let Some(bracketed) = authority.strip_prefix('[') {
        let (ip_part, after) = bracketed
            .split_once(']')
            .context("invalid IPv6 host in URL")?;
        let port = if let Some(p) = after.strip_prefix(':') {
            p.parse::<u16>().context("invalid port in URL")?
        } else if after.is_empty() {
            default_port
        } else {
            bail!("invalid authority `{authority}`");
        };
        return Ok((ip_part.to_string(), port));
    }
    if let Some((h, p)) = authority.rsplit_once(':') {
        let port = p.parse::<u16>().context("invalid port in URL")?;
        return Ok((h.to_string(), port));
    }
    Ok((authority.to_string(), default_port))
}

pub fn is_disallowed_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_disallowed_v4(v4),
        IpAddr::V6(v6) => is_disallowed_v6(v6),
    }
}

fn is_disallowed_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        || (o[0] == 100 && (o[1] & 0b1100_0000) == 64)
}

fn is_disallowed_v6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_disallowed_v4(v4);
    }
    let seg0 = ip.segments()[0];
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || (seg0 & 0xfe00) == 0xfc00
        || (seg0 & 0xffc0) == 0xfe80
}

/// Convert `https://github.com/<owner>/<repo>/blob/<ref>/<path>` to `raw.githubusercontent.com`.
pub fn github_blob_to_raw(url: &str) -> Option<String> {
    let rest = url.strip_prefix("https://github.com/")?;
    let parts: Vec<&str> = rest.split('/').collect();
    if parts.len() >= 5 && parts[2] == "blob" {
        let owner = parts[0];
        let repo = parts[1];
        let git_ref = parts[3];
        let file_path = parts[4..].join("/");
        return Some(format!(
            "https://raw.githubusercontent.com/{owner}/{repo}/{git_ref}/{file_path}"
        ));
    }
    None
}

/// Convert `https://github.com/<owner>/<repo>` or `/tree/<ref>/<path>` into GitHub Contents API URL.
pub fn github_tree_to_api_url(url: &str) -> Option<String> {
    match parse_github_target(url)? {
        GitHubTarget::RepoRoot {
            owner,
            repo,
            git_ref: None,
        } => Some(format!("https://api.github.com/repos/{owner}/{repo}/contents")),
        GitHubTarget::RepoRoot {
            owner,
            repo,
            git_ref: Some(r),
        } => Some(format!(
            "https://api.github.com/repos/{owner}/{repo}/contents?ref={r}"
        )),
        GitHubTarget::TreeSubpath {
            owner,
            repo,
            git_ref,
            subpath,
        } => Some(format!(
            "https://api.github.com/repos/{owner}/{repo}/contents/{subpath}?ref={git_ref}"
        )),
    }
}

fn fetch_github_contents(
    api_url: &str,
    prefix: &str,
    out: &mut Vec<FetchedFile>,
    depth: usize,
    scan_all: bool,
    parent_in_skill_dir: bool,
) -> Result<()> {
    if depth > 4 || out.len() >= 40 {
        return Ok(());
    }
    let json_text = curl_get_text(api_url)?;
    let val: Value = serde_json::from_str(&json_text)
        .with_context(|| format!("invalid GitHub API JSON from {api_url}"))?;

    let items = match val {
        Value::Array(arr) => arr,
        Value::Object(_) => vec![val],
        _ => return Ok(()),
    };

    let dir_has_skill_md = items.iter().any(|item| {
        item.get("type").and_then(|t| t.as_str()) == Some("file")
            && item
                .get("name")
                .and_then(|n| n.as_str())
                .is_some_and(|n| n.eq_ignore_ascii_case("skill.md"))
    });
    let in_skill_dir = parent_in_skill_dir || dir_has_skill_md;

    for item in items {
        if out.len() >= 40 {
            break;
        }
        let kind_str = item.get("type").and_then(|v| v.as_str()).unwrap_or("");
        let name = item.get("name").and_then(|v| v.as_str()).unwrap_or("");
        let rel_path = if prefix.is_empty() {
            name.to_string()
        } else {
            format!("{prefix}/{name}")
        };

        if kind_str == "dir" {
            if matches!(name, ".git" | "node_modules" | "target" | "dist") {
                continue;
            }
            if let Some(sub_url) = item.get("url").and_then(|v| v.as_str()) {
                fetch_github_contents(sub_url, &rel_path, out, depth + 1, scan_all, in_skill_dir)?;
            }
        } else if kind_str == "file" {
            let size = item.get("size").and_then(|v| v.as_u64()).unwrap_or(0);
            if size > 512 * 1024 {
                continue;
            }
            let classified = classify_path(Path::new(&rel_path));
            let should_scan = classified.is_some()
                || ((in_skill_dir || scan_all) && is_candidate_remote_file(&rel_path));
            if !should_scan {
                continue;
            }
            if let Some(dl_url) = item.get("download_url").and_then(|v| v.as_str()) {
                let content = curl_get_text(dl_url)
                    .with_context(|| format!("failed fetching remote file `{rel_path}`"))?;
                let file_kind = classified.unwrap_or(if in_skill_dir {
                    FileKind::SkillFile
                } else {
                    FileKind::Custom
                });
                out.push(FetchedFile {
                    display_path: rel_path,
                    kind: file_kind,
                    content,
                });
            }
        }
    }

    Ok(())
}

fn is_candidate_remote_file(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    let ext = lower.rsplit('.').next().unwrap_or("");
    matches!(
        ext,
        "md" | "markdown" | "mdc" | "txt" | "json" | "yaml" | "yml" | "toml" | "sh" | "py" | "js" | "ts"
    )
}

pub fn curl_get_text(initial_url: &str) -> Result<String> {
    let mut current_url = initial_url.to_string();
    for _hop in 0..5 {
        let (host, port, ip) = validate_public_http_url(&current_url)?;
        let resolve_arg = match ip {
            IpAddr::V6(_) => format!("{host}:{port}:[{ip}]"),
            IpAddr::V4(_) => format!("{host}:{port}:{ip}"),
        };

        let output = Command::new("curl")
            .args([
                "-fsS",
                "--max-time",
                "15",
                "--max-filesize",
                "2097152",
                "--proto",
                "=https,http",
                "--resolve",
                &resolve_arg,
                "-D",
                "-",
                "-H",
                "User-Agent: zwidth-scanner/0.1",
                "-H",
                "Accept: application/vnd.github+json, text/plain, */*",
                &current_url,
            ])
            .output()
            .context("failed to execute `curl` to fetch remote URL")?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            bail!("failed fetching `{current_url}`: {}", stderr.trim());
        }

        let raw = String::from_utf8(output.stdout)
            .with_context(|| format!("remote target `{current_url}` is not valid UTF-8 text"))?;
        let (headers, body) = split_http_headers_body(&raw);
        if let Some(next_loc) = extract_redirect_location(headers) {
            current_url = resolve_redirect(&current_url, &next_loc)?;
            continue;
        }
        return Ok(body.to_string());
    }

    bail!("too many HTTP redirects while fetching `{initial_url}`")
}

fn split_http_headers_body(raw: &str) -> (&str, &str) {
    if let Some((h, b)) = raw.split_once("\r\n\r\n") {
        return (h, b);
    }
    if let Some((h, b)) = raw.split_once("\n\n") {
        return (h, b);
    }
    ("", raw)
}

fn extract_redirect_location(headers: &str) -> Option<String> {
    let mut lines = headers.lines();
    let status = lines.next()?;
    let code: u16 = status.split_whitespace().nth(1)?.parse().ok()?;
    if !(300..400).contains(&code) {
        return None;
    }
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("location") {
                return Some(v.trim().to_string());
            }
        }
    }
    None
}

fn resolve_redirect(base: &str, location: &str) -> Result<String> {
    if location.starts_with("https://") || location.starts_with("http://") {
        return Ok(location.to_string());
    }
    let (scheme, rest) = base
        .split_once("://")
        .context("invalid base URL for redirect")?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if location.starts_with('/') {
        Ok(format!("{scheme}://{authority}{location}"))
    } else {
        bail!("unsupported relative redirect `{location}` from `{base}`")
    }
}
