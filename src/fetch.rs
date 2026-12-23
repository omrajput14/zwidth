use crate::model::FileKind;
use anyhow::{bail, Context, Result};
use serde_json::Value;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, ToSocketAddrs};
use std::path::PathBuf;
use std::process::Command;

#[derive(Debug, Clone)]
pub struct FetchedFile {
    pub display_path: String,
    pub kind: FileKind,
    pub content: String,
}

pub fn fetch_url_targets(raw_url: &str) -> Result<Vec<FetchedFile>> {
    if let Some(local_path) = raw_url.strip_prefix("file://") {
        let path = PathBuf::from(local_path);
        if path.is_dir() {
            let discovered = crate::discovery::discover_targets(&path, true)?;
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
        let kind = crate::discovery::classify_path(&path).unwrap_or(FileKind::SkillFile);
        return Ok(vec![FetchedFile {
            display_path: raw_url.to_string(),
            kind,
            content,
        }]);
    }

    validate_public_http_url(raw_url)?;

    if let Some(api_url) = github_tree_to_api_url(raw_url) {
        let mut files = Vec::new();
        fetch_github_contents(&api_url, "", &mut files, 0)?;
        if files.is_empty() {
            bail!("no scannable text files found at GitHub URL: {raw_url}");
        }
        return Ok(files);
    }

    let resolved = github_blob_to_raw(raw_url).unwrap_or_else(|| raw_url.to_string());
    let content = curl_get_text(&resolved)?;
    let path_hint = resolved.split('?').next().unwrap_or(&resolved);
    let kind = crate::discovery::classify_path(std::path::Path::new(path_hint))
        .unwrap_or(FileKind::SkillFile);

    Ok(vec![FetchedFile {
        display_path: raw_url.to_string(),
        kind,
        content,
    }])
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
        // 100.64.0.0/10 CGNAT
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
        // Unique local (fc00::/7) or link-local unicast (fe80::/10)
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
    let trimmed = url.trim_end_matches('/');
    let rest = trimmed.strip_prefix("https://github.com/")?;
    let parts: Vec<&str> = rest.split('/').collect();
    if parts.len() == 2 {
        let (owner, repo) = (parts[0], parts[1].trim_end_matches(".git"));
        return Some(format!("https://api.github.com/repos/{owner}/{repo}/contents"));
    }
    if parts.len() >= 4 && parts[2] == "tree" {
        let owner = parts[0];
        let repo = parts[1];
        let git_ref = parts[3];
        let subpath = if parts.len() > 4 {
            format!("/{}", parts[4..].join("/"))
        } else {
            String::new()
        };
        return Some(format!(
            "https://api.github.com/repos/{owner}/{repo}/contents{subpath}?ref={git_ref}"
        ));
    }
    None
}

fn fetch_github_contents(
    api_url: &str,
    prefix: &str,
    out: &mut Vec<FetchedFile>,
    depth: usize,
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
                fetch_github_contents(sub_url, &rel_path, out, depth + 1)?;
            }
        } else if kind_str == "file" {
            let size = item.get("size").and_then(|v| v.as_u64()).unwrap_or(0);
            if size > 512 * 1024 {
                continue;
            }
            if !is_candidate_remote_file(&rel_path) {
                continue;
            }
            if let Some(dl_url) = item.get("download_url").and_then(|v| v.as_str()) {
                let content = curl_get_text(dl_url)
                    .with_context(|| format!("failed fetching remote file `{rel_path}`"))?;
                let file_kind = crate::discovery::classify_path(std::path::Path::new(&rel_path))
                    .unwrap_or(FileKind::SkillFile);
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

        // Do not pass `-L` directly; inspect redirects manually so every hop is SSRF-checked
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
