# zwidth

A fast, offline single-binary Rust CLI, agent skill, and GitHub Action that flags hidden prompt injections in `AGENTS.md`, `CLAUDE.md`, rules files, third-party skills, and MCP configs before an AI coding agent reads them.

## What It Does

- **Discovers agent files automatically**: `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `CODEX.md`, `.cursor/rules/**`, `.claude/rules/**`, `.github/instructions/**`, `skills/**/SKILL.md`, and MCP configs (`.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `.claude/settings.json`).
- **Detects invisible & obfuscated payloads**:
  - Invisible zero-width & filler characters (`U+200B`, `U+200C`, `U+200D`, `U+FEFF`, `U+2060`, `U+3164`, `U+FFA0`, etc.) while allowing legitimate leading UTF-8 BOMs and emoji ZWJ sequences
  - Bidirectional / Trojan Source override characters (`U+202E`, `U+202A..202D`, `U+2066..2069`)
  - Unicode Tag block (`U+E0000..U+E007F`) ASCII smuggling (with decoded payload preview), variation-selector clusters, and mixed-script homoglyphs
  - Hidden HTML comments (`<!-- ... -->`), CSS/HTML hidden blocks (`display:none`, `gl-hidden`, `hidden`), and Markdown reference comments (`[//]: # (...)`)
  - Encoded payloads (Base64 including `=`/`==` padding, `\xHH` / continuous hex, HTML entities / `\uXXXX`, URL `%XX` encoding) with decoded inspection against the rule pack
- **YAML rule pack** ([rules/default.yaml](rules/default.yaml)): Detects instruction overrides (including newline-split and homoglyph-obfuscated variants), covert/silent execution directives, credential exfiltration, Markdown image beacons, DNS tunneling, pipe-to-shell MCP risks, and unpinned `ref=HEAD` instruction fetches. Extendable via `--rules <path>`.
- **Pre-install URL scanning**: Inspect a remote skill or agent file (`raw` URL, GitHub `blob`/`tree`/repo URL, or `file://`) before adding it to your repository. Repo-root URLs automatically scope to agent/skill files unless `--all` is passed.
- **CI outputs**: Terminal UI, **SARIF 2.1.0** for GitHub Code Scanning, JSON, and **GitHub Action** PR review comments flagging the exact line in the diff.

## How to Run It

### Install Binary
```bash
cargo install --path .
```
Or build and test locally:
```bash
cargo build --release
cargo test
```

### 1. CLI (Terminal / Pre-Commit)
```bash
# Scan known agent/skill/MCP files in the current repo
zwidth scan .

# Pre-install check: scan a remote skill or repo before adding it
zwidth check-url https://github.com/<owner>/<repo>/tree/main/skills/<skill-name>
zwidth check-url https://github.com/<owner>/<repo>

# Output SARIF 2.1.0 for GitHub Code Scanning
zwidth scan . --format sarif --sarif-out zwidth.sarif

# Extend with a custom YAML rule pack
zwidth scan . --rules ./my-rules.yaml
```

### 2. Agent Skill (`/zwidth`)
A skill wrapper is included at [skills/zwidth/SKILL.md](skills/zwidth/SKILL.md). Install `zwidth` on your `PATH` (`cargo install --path .`), then copy `skills/zwidth` into your agent's skills directory:
```bash
# Claude Code
cp -r skills/zwidth ~/.claude/skills/zwidth
# Cursor / Codex / Antigravity
cp -r skills/zwidth ~/.agents/skills/zwidth
```
Then invoke it in chat as `/zwidth .` or `/zwidth https://github.com/<owner>/<repo>/tree/main/skills/<skill-name>`.

> **Security note:** For untrusted third-party URLs, running `zwidth check-url <url>` directly in your terminal (or via CI) before the coding agent loads anything is safest, because an unverified file cannot influence the agent before it runs the scanner.

### 3. GitHub Action (Automatic on PRs)
```yaml
name: Agent File Security
on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read
  pull-requests: write
  security-events: write

jobs:
  zwidth:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: omrajput14/zwidth@main
        with:
          fail-on: medium
          sarif-file: zwidth.sarif
          comment-pr: "true"
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: zwidth.sarif
```

## Exit Codes
- `0`: No findings at or above `--fail-on` threshold
- `1`: One or more findings met or exceeded `--fail-on`
- `2`: Invalid usage or runtime error

## What Is Next
- Tune false positives across a wider corpus of public skill repositories
- Add optional diff-only scanning mode for large monorepos
- Support org-wide baseline policy files and signed skill attestation checks
