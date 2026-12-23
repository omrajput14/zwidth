# zwidth

A fast, offline single-binary Rust CLI and GitHub Action that flags hidden prompt injections in `AGENTS.md`, `CLAUDE.md`, rules files, third-party skills, and MCP configs before an AI coding agent reads them.

## What It Does

- **Discovers agent files automatically**: `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `CODEX.md`, `.cursor/rules/**`, `.claude/rules/**`, `.github/instructions/**`, `skills/**/SKILL.md`, and MCP configs (`.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `.claude/settings.json`).
- **Detects invisible & obfuscated payloads**:
  - Invisible zero-width characters (`U+200B`, `U+200C`, `U+200D`, `U+FEFF`, `U+2060`, etc.) while allowing legitimate leading UTF-8 BOMs and emoji ZWJ sequences
  - Bidirectional / Trojan Source override characters (`U+202E`, `U+202A..202D`, `U+2066..2069`)
  - Unicode Tag block (`U+E0000..U+E007F`) ASCII smuggling (with decoded payload preview) and variation-selector clusters
  - Hidden HTML comments (`<!-- ... -->`), CSS/HTML hidden blocks (`display:none`, `gl-hidden`, `hidden`), and Markdown reference comments (`[//]: # (...)`)
  - Encoded payloads (Base64, `\xHH` / continuous hex, HTML entities / `\uXXXX`, URL `%XX` encoding) with decoded inspection against the rule pack
- **YAML rule pack** ([rules/default.yaml](rules/default.yaml)): Detects instruction overrides, covert/silent execution directives, credential exfiltration, Markdown image beacons, DNS tunneling, pipe-to-shell MCP risks, and unpinned `ref=HEAD` instruction fetches. Extendable via `--rules <path>`.
- **Pre-install URL scanning**: Inspect a remote skill or agent file (`raw` URL, GitHub `blob`/`tree`/repo URL, or `file://`) before adding it to your repository.
- **CI outputs**: Terminal UI, **SARIF 2.1.0** for GitHub Code Scanning, JSON, and **GitHub Action** PR review comments flagging the exact line in the diff.

## How to Run It

### Build & Test
```bash
cargo build --release
cargo test
```

### Scan a Local Repository
```bash
# Pretty terminal UI
cargo run -- scan .

# Output SARIF 2.1.0 for GitHub Code Scanning
cargo run -- scan . --format sarif --output zwidth.sarif

# Extend with a custom YAML rule pack
cargo run -- scan . --rules ./my-rules.yaml
```

### Pre-Install Mode (Scan a Skill by URL)
```bash
cargo run -- check-url https://github.com/<owner>/<repo>/tree/main/skills/<skill-name>
cargo run -- check-url https://raw.githubusercontent.com/<owner>/<repo>/main/SKILL.md
```

### GitHub Action Usage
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
      - uses: ./ # or <owner>/zwidth@v0.1.0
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
