<div align="center">
  <img src="assets/icon.png" alt="acx" width="72">
  <h1>acx</h1>
  <p>Local I/O that replaces a coding harness's file, search, and shell tools to reduce turns, token usage, and wait time</p>
  <p>
    <a href="https://crates.io/crates/acx"><img src="https://img.shields.io/crates/v/acx?style=flat-square&label=crates.io&color=111827" alt="crates.io"></a>
    <a href="https://github.com/defmlr/acx/releases"><img src="https://img.shields.io/github/v/release/defmlr/acx?style=flat-square&label=release&color=374151" alt="Release"></a>
    <a href="https://github.com/defmlr/acx/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/defmlr/acx/ci.yml?branch=main&style=flat-square&label=ci" alt="CI"></a>
    <a href="LICENSE"><img src="https://img.shields.io/github/license/defmlr/acx?style=flat-square&label=license&color=4b5563" alt="License: MIT"></a>
  </p>
  <p>English | <a href="README.ja.md">Japanese</a></p>
</div>

- Skip unchanged file re-reads in one line, or read large files by function skeleton or symbol
- Run multiple file reads and searches in parallel in one turn
- Edit files, run tests, and attach compiler error context in one turn
- Fold passing build and test output while keeping warnings, failures, and summaries
- Search a memory-cached workspace and run commands directly without per-call shell startup or lingering pipes

Supported OS: Windows (x64), macOS (Apple Silicon / Intel), Linux (x64 / arm64)

## Install

```bash
# macOS / Linux
curl -fsSL https://acx.milu.dev/install.sh | sh

# Windows (PowerShell)
irm https://acx.milu.dev/install.ps1 | iex

# Cargo (Rust 1.85+)
cargo install acx
```

Configure a harness:

```bash
# Project config
acx install --agent <claude|opencode|codex|antigravity|cursor>

# Global config
acx install --agent <claude|opencode|codex|antigravity|cursor> --global

# Status & removal
acx status
acx uninstall
```

Running an extra MCP server alongside stock `Read` / `Grep` / `Bash` tools duplicates tool schemas, so `acx install` disables or redirects stock local I/O
`acx uninstall` restores the previous config

| Agent | Config |
| :--- | :--- |
| `claude` | `.claude/settings.local.json` or `~/.claude/settings.json` (images/PDFs pass through) |
| `opencode` | `opencode.json` or `~/.config/opencode/opencode.json` |
| `codex` | `.codex/config.toml` + `hooks.json` |
| `antigravity` | `.agents/plugins/acxio/` or `~/.gemini/config/plugins/acxio/` |
| `cursor` | `.cursor/mcp.json` + `.cursor/hooks.json` |

## Tools

- `batch` — Parallel reads, searches, directory listings, and `git status`
- `read` — Watched memory-cached file reader with skeleton folding and symbol slicing
- `grep` — In-memory regex search with symbol definitions ranked first
- `mutate` — Atomic file writes, edits, and patches with optional same-turn `verify`
- `exec` — Non-interactive command runner with orphan-pipe cutoff and build/test log folding

## Benchmarks (Preliminary)

Evaluation is still at an early stage, and the benchmark methodology itself is being refined
The table below is a single-run (`n = 1`) observation on one coding task (implementing a ~1,200-line Rust module with unit tests in `dsh`, 360s cap), recorded while comparing tool-profile designs rather than as a formal benchmark

| Profile | Wall time | Step-1 prompt | Uncached input | Result |
| :--- | ---: | ---: | ---: | :--- |
| Vanilla (stock tools) | 360.1 s | 7,475 tok | 32,062+ tok | timed out |
| Additive (stock + `acx`) | 360.1 s | 8,938 tok | 59,366+ tok | timed out |
| `acx` 10-tool replacement | 360.1 s | 4,531 tok | 39,180+ tok | timed out |
| `acx` 5-tool replacement (default) | 289.6 s | 4,334 tok | 27,067 tok | completed (24/24 tests) |
| `acx` 3-tool replacement | 353.8 s | 4,185 tok | 33,555 tok | completed (25/25 tests) |

Multi-run measurements across harnesses and tasks are planned once the evaluation setup is settled

## CLI

```text
acx install --agent <claude|opencode|codex|antigravity|cursor> [--global]
acx uninstall [--agent <claude|opencode|codex|antigravity|cursor|all>] [--global|--project]
acx status [--root <dir>]
acx mcp [--root <dir>]
acx serve [--port 18765] [--root <dir>] [--token <secret>]
acx init --agent <claude|opencode|codex|antigravity|cursor|dsh>
acx impact <file> [start..end] [--root <dir>]    # Rust change-impact check
acx doctor [--root <dir>]
```

## Notes

- Runs locally with no cloud dependency, API key, or telemetry
- `docker`, `kubectl`, `terraform`, `ssh`, `gh`, and `git push`/`pull`/`clone` pass through hooks
- Append `# allow-shell` for a single shell command, or set `ACX_DISABLE=1` / create `.no-acx` to pause hook redirection
- `~/.ssh`, `~/.aws`, `~/.gnupg`, `*.pem`, `*.key`, `id_rsa`, etc. are excluded from `read` / `grep` by default (`ACX_ALLOW_SECRETS=1` overrides)

## License

MIT
