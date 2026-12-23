[简体中文](README.zh-CN.md) | **English** | [Fork Changelog](FORK_CHANGES.md)

# GemLatch-Fast *(Personal Fork of [DicSeek/gemlatch](https://github.com/DicSeek/gemlatch))*

> [!IMPORTANT]
> **Fork & Attribution Notice**: This repository (`Kerrychencl/gemlatch-fast`) is a **personal modified fork** maintained by **Kerrychencl**. **I am NOT the original author of GemLatch.** All original design, codebase, and credit belong to the upstream project **[DicSeek/gemlatch](https://github.com/DicSeek/gemlatch)** under GNU GPLv3 (`GPL-3.0-only`).
>
> **Main Changes in This Fork** *(pure Rust, zero new external crates; see [FORK_CHANGES.md](FORK_CHANGES.md) for the full file-by-file breakdown)*:
> - **Hardened `safe_patch` engine**: preserves CRLF/LF/mixed EOL and UTF-8 BOM, supports 1-based line bounds, strict-indent trailing-whitespace fallback, `dry_run` / `best_effort`, and redacted closest-line diagnostics.
> - **10+ language outliner & `skeleton` mode**: extends `code_outline` beyond Rust/TS to Python, JS/Go, HTML/Vue/Svelte/CSS, Markdown/YAML/JSON/SQL, plus a signature-only `skeleton` view.
> - **Parallel `batch_search`**: runs 1–16 concurrent queries (`text`, `regex`, `glob`, `fuzzy`, `symbol`, `related`, read-only `git`), auto-skips lockfiles/minified assets, uses water-fill budgeting, and supports redacted spill files.
> - **Gemini Web schema sanitizer & framework-aware output compactor**: cleans incompatible JSON Schema fields for Gemini Web roles and strips ANSI/progress noise while compacting Cargo/TSC/Pytest/Vitest/Jest/Go/Node outputs (redacted before truncation).
> - **Concurrent read-only `run_checks`, expanded cache & 45s Smart Hold (`shell_task`)**: parallel safe-mode checks with `fail_fast`, expanded verification cache with gitignored-source invalidation, and background process supervision with 45s smart hold.
> - **Personal Windows build workflow**: adds a manual `.github/workflows/build-windows.yml` to build `gemlatch.exe` via GitHub Actions without modifying upstream release workflows.

---

## Upstream GemLatch Overview

[![CI](https://github.com/DicSeek/gemlatch/actions/workflows/ci.yml/badge.svg)](https://github.com/DicSeek/gemlatch/actions/workflows/ci.yml)
[![Latest Release](https://img.shields.io/github/v/release/DicSeek/gemlatch?sort=semver)](https://github.com/DicSeek/gemlatch/releases/latest)
[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE)

**Save 80%–90% of main-agent quota · `0` tokens while waiting · Up to `8` parallel Gemini Web workers.**

Turn Gemini Web into your local coding agent — or an async subagent for **Claude Code**, **Cursor**, **Codex**, and **Antigravity**. Official MCP, single Rust binary, zero browser plugins, sandboxed patch & rollback.

<p align="center">
  <img src="docs/images/quota-comparison.png" alt="Save 80%-90% main-agent quota on multi-file tasks with GemLatch" width="820">
</p>
<p align="center">
  <img src="docs/images/demo-2-subagent-split.gif" alt="GemLatch subagent delegation live demo" width="820">
</p>

## Quick Start (3 Steps)

1. **Download & expose a public HTTPS endpoint**  
   Grab the prebuilt archive from [GitHub Releases](https://github.com/DicSeek/gemlatch/releases/latest), extract, and run (Windows users can double-click `start.bat`):
   ```bash
   ./gemlatch --root /path/to/your/project --allowlist ./allowlist.toml --key-file ./secret.key
   # In another terminal (recommended: ngrok free static domain; or cloudflared):
   ngrok http 127.0.0.1:3006
   ```
   Combine your HTTPS domain with the auto-generated key in `./secret.key` (`.runtime/secret.key` on Windows scripts): `https://<your-domain>/mcp/<key>`.

2. **Connect Gemini Web Developer Mode**  
   Set your personal Google account language to **English (United States)**, enable **Gemini Apps Activity / History**, open [gemini.google.com/devmode](https://gemini.google.com/devmode), paste `https://<your-domain>/mcp/<key>`, choose `Streamable HTTP`, and save.

3. **Start coding — or let your host agent delegate**  
   - **Local Coding Agent**: open a new Gemini Web chat, mention `@<Your App Name>` once (not needed on follow-up turns), and ask it to inspect or edit your repo. Writes trigger Gemini's native **Allow / Deny** card.
   - **Subagent Delegation (optional)**: restart with `--enable-delegate`, launch Chrome with `--remote-debugging-port=9222 --user-data-dir=<dir>`, and run `gemlatch install-rule --agent claude --mention <AppName>` (also supports `antigravity` / `cursor` / `codex`), then start a new chat in your host agent.

> [!NOTE]
> Personal Google account + **English (US)** UI + public HTTPS tunnel are required (region/eligibility still depend on Google). Upgrading from `v0.7.x`? Refresh your Custom App tools once in Developer Mode. Run `gemlatch doctor` (or `--skip-cdp` for local-only mode) to verify everything in one command.

## Documentation

All advanced features — **Swarm Mode** (up to 8 concurrent workers & DAG batches), **Web Lead Mode** (`v0.8.0` dual-lead coexistence), **precise code context** (`path#symbol` / `path:start-end`), **3-role tool & permission matrices**, security redaction, and recovery limits — live in `docs/`:

| Document | Contents |
|---|---|
| [docs/setup.md](docs/setup.md) | Full prerequisites, Windows scripts, ngrok/cloudflared, source builds, Codex MCP config, and troubleshooting |
| [docs/delegate-guide.md](docs/delegate-guide.md) | Chrome 136 CDP setup, `--concurrent` & DAG Swarm Mode, Web Lead Mode (`@MY-Lead`), `--attach`, exit codes, and Allow/Deny FAQ |
| [docs/reference.md](docs/reference.md) | Architecture, complete tool & 3-role permission matrix, `allowlist.toml`, secret redaction, CAS, recovery & resource limits, and ecosystem |
| [examples/README.md](examples/README.md) | Multi-language `allowlist` presets, host-agent rules, and dispatch script templates |
| [CHANGELOG.md](CHANGELOG.md) | Release notes and upgrade details (latest: [v0.8.1](https://github.com/DicSeek/gemlatch/releases/tag/v0.8.1)) |
| [FORK_CHANGES.md](FORK_CHANGES.md) | Complete list of personal fork modifications in **GemLatch-Fast** and upstream sync workflow |

## License

GNU GPLv3 (`GPL-3.0-only`) — see [LICENSE](LICENSE).
