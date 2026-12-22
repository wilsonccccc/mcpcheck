# MCPCheck — Remote HTTP & Stdio MCP Server, CLI & GitHub Action

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-mayleaf-mcpcheck-4c425e2f/badge.svg)](https://www.tensorblock.co/mcp/servers/github-mayleaf-mcpcheck-4c425e2f)

[![MCPCheck](https://mcpcheck.mayleaf.dev/api/badge?score=96&tokens=1200)](https://mcpcheck.mayleaf.dev)
[![Version](https://img.shields.io/badge/version-v0.4.0-0ea5e9.svg)](https://github.com/mayleaf/mcpcheck/releases/tag/v0.4.0)
[![Remote MCP](https://img.shields.io/badge/MCP-Streamable%20HTTP%20%2B%20Stdio-06b6d4.svg)](#connect-as-an-mcp-server-zero-install-remote-or-local-stdio)
[![License: MIT](https://img.shields.io/badge/license-MIT-22c55e.svg)](./LICENSE)
[![Node.js](https://img.shields.io/badge/node-%3E%3D18-339933.svg)](https://nodejs.org)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-6366f1.svg)](#)

**Zero-install Remote Streamable HTTP MCP Server + zero-dependency Node.js stdio MCP Server, CLI & drop-in GitHub Action that audits and hardens OTHER MCP server configurations (`mcp.json`, `.mcp.json`, `claude_desktop_config.json`) for leaked secrets, unpinned `npx`/`uvx` supply-chain risks, over-privileged scopes, and hidden LLM context-token bloat.**

Connect instantly via stateless Remote Streamable HTTP (`https://mcpcheck.mayleaf.dev/api/mcp`) or run **100% locally** with pure Node.js >=18 stdlib — inputs are never stored and detected secrets are always redacted in tool outputs.

- **Remote MCP URL (Zero Install · Streamable HTTP):** `https://mcpcheck.mayleaf.dev/api/mcp`
- **Web Auditor (100% browser-local + visual diff & SVG badges):** https://mcpcheck.mayleaf.dev
- **Pro Hardening & CI Policy Kit ($29 one-time):** https://mcpcheck.mayleaf.dev/pro

---

## Connect as an MCP Server (Zero-Install Remote or Local Stdio)

Use MCPCheck directly inside Claude Code, Cursor, Windsurf, or Claude Desktop so your assistant can audit and harden any `mcp.json` on demand.

### Option 1: Zero-Install Remote MCP Server (Streamable HTTP)

Point any MCP client directly to **`https://mcpcheck.mayleaf.dev/api/mcp`** (stateless JSON-RPC 2.0, `2025-03-26`, zero storage, automatic secret redaction):

```bash
# Claude Code one-liner (Zero Install)
claude mcp add --transport http mcpcheck https://mcpcheck.mayleaf.dev/api/mcp
```

Or add to `.mcp.json` / `.cursor/mcp.json`:

```json
{
  "mcpServers": {
    "mcpcheck": {
      "type": "http",
      "url": "https://mcpcheck.mayleaf.dev/api/mcp"
    }
  }
}
```

### Option 2: 100% Local Stdio MCP Server (Zero Dependencies)

Add this to `.mcp.json` (Claude Code), `.cursor/mcp.json` (Cursor), `~/.codeium/windsurf/mcp_config.json` (Windsurf), or `claude_desktop_config.json` (Claude Desktop):

```json
{
  "mcpServers": {
    "mcpcheck": {
      "command": "npx",
      "args": ["-y", "github:mayleaf/mcpcheck", "--mcp"]
    }
  }
}
```

### Claude Code Local Stdio One-Liner

```bash
claude mcp add mcpcheck -- npx -y github:mayleaf/mcpcheck --mcp
```

### Exposed MCP Tools (Stateless / Read-Only · Redacted Secrets)

| Tool | Transport | Arguments | What It Does |
| --- | --- | --- | --- |
| `audit_mcp_config` | Remote HTTP + Local Stdio | `{ "config_json": "<string>" }` | Audits a pasted `mcp.json` / `claude_desktop_config.json` string and returns security score (0–100, Grade A+–F), risk findings (unpinned `npx`, hardcoded secrets/tokens, shell/filesystem/DB scopes, unauthenticated remote HTTP), estimated tool-definition context-token bloat/turn, and monthly LLM cost impact. |
| `harden_mcp_config` | Remote HTTP + Local Stdio | `{ "config_json": "<string>" }` | Generates a hardened `mcp.json` (extracting inline secrets into `${ENV_VAR}` placeholders, pinning floating `npx`/`uvx` packages, adding `--read-only` to DB servers, scoping filesystem paths, disabling shell/docker-socket risks) plus a matching `.env.example` snippet and before/after score comparison. |
| `audit_local_mcp_file` | Local Stdio | `{ "filePath"?: "<string>" }` | Strictly read-only local config audit (defaults to checking `.mcp.json` in cwd, then `./mcp.json`, `./.cursor/mcp.json`, `./claude_desktop_config.json`). **Never exfiltrates raw secret values** — all detected credentials are redacted before returning findings. |

MCPCheck supports both Streamable HTTP (`https://mcpcheck.mayleaf.dev/api/mcp`) and newline-delimited stdio (`initialize`, `notifications/initialized`, `tools/list`, `tools/call`, `ping`), and ships with an Official MCP Registry [`server.json`](./server.json) manifest (`dev.mayleaf/mcpcheck`).

---

## CLI Quickstart

Run an instant demo audit (no installation required):

```bash
npx -y github:mayleaf/mcpcheck --sample
```

Audit your local Cursor / Claude / Windsurf config:

```bash
# Explicit file path
npx -y github:mayleaf/mcpcheck --file .cursor/mcp.json

# Or auto-discover ./.mcp.json, ./mcp.json, ./.cursor/mcp.json, or ./claude_desktop_config.json
npx -y github:mayleaf/mcpcheck

# Fail CI on CRITICAL or HIGH findings (and cap token bloat at 10k tok/turn)
npx -y github:mayleaf/mcpcheck --file .mcp.json --fail-on-high --max-tokens 10000

# Start native stdio MCP server mode
npx -y github:mayleaf/mcpcheck --mcp
```

---

## GitHub Action (`mayleaf/mcpcheck@v0.4.0`)

Zero-install composite action — drop it straight into `.github/workflows/mcpcheck.yml` to audit MCP configs on every PR and emit a rich **GitHub Step Summary** (`$GITHUB_STEP_SUMMARY`) with security findings, schema token bloat, monthly LLM burn, and a live badge:

```yaml
name: MCPCheck Security & Token-Bloat Gate

on:
  pull_request:
    paths:
      - "**/*mcp*.json"
      - ".cursor/mcp.json"
      - ".mcp.json"
      - "claude_desktop_config.json"
  workflow_dispatch:

permissions:
  contents: read

jobs:
  mcp-audit:
    name: Audit MCP Configs
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - uses: mayleaf/mcpcheck@v0.4.0
        with:
          config: .mcp.json
          fail-on-high: 'true'
          max-tokens: '10000'
```

### Action Inputs

| Input | Default | Description |
| --- | --- | --- |
| `config` | `""` (auto-discover) | Path to `mcp.json`, `.mcp.json`, `.cursor/mcp.json`, or `claude_desktop_config.json`. |
| `fail-on-critical` | `'true'` | Fail the workflow if any `CRITICAL` security findings exist. |
| `fail-on-high` | `'false'` | Fail the workflow if any `CRITICAL` or `HIGH` findings exist (e.g. unpinned `npx -y`). |
| `max-tokens` | `""` | Optional max schema tokens/turn budget (e.g. `'10000'`). Fails when exceeded. |
| `sample` | `""` | Optional built-in preset (`bloated`, `risky`, or `hardened`) for smoke testing. |

### Action Outputs

`grade`, `score`, `tokens-per-turn`, `critical-count`, `high-count`, `medium-count`, and `badge-url`.

---

## Live README Badge Showcase

Add a live MCPCheck audit badge to your repository README (color-coded by score: emerald `>=85`, amber `>=65`, rose `<65`):

![MCPCheck](https://mcpcheck.mayleaf.dev/api/badge?score=96&tokens=1200)
![MCPCheck Amber](https://mcpcheck.mayleaf.dev/api/badge?score=72&tokens=8400)
![MCPCheck Rose](https://mcpcheck.mayleaf.dev/api/badge?score=38&tokens=28400)

```markdown
[![MCPCheck Audit](https://mcpcheck.mayleaf.dev/api/badge?score=96&tokens=1200)](https://mcpcheck.mayleaf.dev)
```

---

## What MCPCheck Audits

### 1. Security Vulnerabilities (`CRITICAL` / `HIGH` / `MEDIUM`)
- **Hardcoded secrets & credentials** in `env`, CLI `args`, and remote `headers` (`ghp_`, `github_pat_`, `glpat-`, `sk_live_`, `sk-ant-`, `AIza`, `xoxb-`, `AKIA`, `sbp_`, `ntn_`, `lin_api_`, `figd_`, `sntrys_`, `fc-`, `pat-`, `napi_`, `shpat_`, `postgres://user:pass@`, `Bearer ...`).
- **Unpinned `npx -y` / `uvx` packages** (supply-chain RCE risk when floating versions silently pull unreviewed registry updates on every IDE startup).
- **Over-privileged local access**: root/home filesystem mounts (`/`, `~`, `$HOME`, `/Users/<user>`), host Docker socket (`/var/run/docker.sock`), unrestricted shell/exec MCP servers, risky flags (`--allow-all`, `--no-sandbox`, `--dangerously-skip-permissions`), and writable DB/Kubernetes servers missing `--read-only`.
- **Insecure remote MCP endpoints**: unencrypted `http://` remote URLs and remote servers missing `Authorization` headers.
- **Duplicate & overlapping servers**: duplicate JSON keys, duplicate package targets, and running both Playwright + Puppeteer MCP simultaneously.

### 2. Hidden Context-Token Bloat (36-Server Dataset)
Every enabled MCP server injects its entire JSON `tools/list` schema into **every single LLM turn** — even when untouched.

| MCP Server | Tools | Est. Tokens / Turn |
| --- | ---: | ---: |
| AWS (`awslabs.core-mcp-server`) | 28 | 4,600 |
| GitHub (`@modelcontextprotocol/server-github`) | 26 | 4,400 |
| Atlassian (`@atlassian/mcp-server`) | 26 | 4,100 |
| Playwright (`@playwright/mcp`) | 25 | 3,850 |
| Cloudflare (`@cloudflare/mcp-server-cloudflare`) | 24 | 3,700 |
| GitLab (`@modelcontextprotocol/server-gitlab`) | 22 | 3,600 |
| Kubernetes (`mcp-server-kubernetes`) | 22 | 3,500 |
| Supabase (`@supabase/mcp-server-supabase`) | 24 | 3,400 |
| MongoDB (`mongodb-mcp-server`) | 23 | 3,350 |
| Jira (`mcp-atlassian`) | 21 | 3,250 |
| Neon (`@neondatabase/mcp-server-neon`) | 21 | 3,150 |
| *+ 25 more servers (HubSpot, Notion, Datadog, Vercel, Slack, Stripe, Redis, Linear, Docker, Confluence, Shopify, Sentry, Puppeteer, Figma, Firecrawl, Git, Google Drive, Filesystem, Memory, Postgres, Brave Search, SQLite, Fetch, Sequential Thinking, Context7)* | — | *420 – 2,950* |

---

## CLI Options

| Flag | Description |
| --- | --- |
| `--mcp` / `mcp` | Start native JSON-RPC 2.0 stdio MCP Server (`audit_mcp_config`, `harden_mcp_config`, `audit_local_mcp_file`). |
| `-f, --file <path>` | Path to `mcp.json` or `claude_desktop_config.json`. Omit to auto-discover `./.mcp.json`, `./mcp.json`, `./.cursor/mcp.json`. |
| `--sample [preset]` | Run a built-in demo audit: `bloated` (default, 11 servers), `risky`, or `hardened`. |
| `--strict` | Exit with code `1` if any `CRITICAL` security issues are found. |
| `--fail-on-high` | Exit with code `1` if any `CRITICAL` or `HIGH` security issues are found. |
| `--max-tokens <n>` | Exit with code `1` if total schema tokens/turn exceed `<n>`. |
| `--github-summary` | Write Markdown summary & outputs to `$GITHUB_STEP_SUMMARY` and `$GITHUB_OUTPUT`. |
| `--json` | Print machine-readable JSON output for CI pipelines or custom dashboards. |
| `--no-color` | Disable ANSI colors (also respects `NO_COLOR=1`). |
| `-v, --version` | Print CLI version. |
| `-h, --help` | Print usage help. |

---

## Mayleaf DevSuite — 4-App AI Engineering Toolkit

| Product | What It Solves | Live Web App | GitHub | Pro Kit |
| --- | --- | --- | --- | --- |
| **MCPCheck** | Audit & harden `mcp.json` for leaked secrets, unpinned `npx` risks, and hidden tool-schema token bloat (Remote HTTP & Stdio MCP Server + CLI + Action) | [mcpcheck.mayleaf.dev](https://mcpcheck.mayleaf.dev) | [mayleaf/mcpcheck](https://github.com/mayleaf/mcpcheck) | [$29 Pro Kit](https://mcpcheck.mayleaf.dev/pro) |
| **TokenCut** | Compare 22 frontier & budget LLM APIs and cut monthly spend 40–80% with 70/30 smart routing | [tokencut.mayleaf.dev](https://tokencut.mayleaf.dev) | [mayleaf/tokencut](https://github.com/mayleaf/tokencut) | [$19 Router Kit](https://tokencut.mayleaf.dev/pro) |
| **AIActKit** | Classify AI risk tiers & ship EU AI Act Art. 50 + Korea AI Basic Act 2027 compliance packs | [aiactkit.mayleaf.dev](https://aiactkit.mayleaf.dev) | [mayleaf/aiactkit](https://github.com/mayleaf/aiactkit) | [$39 Compliance Kit](https://aiactkit.mayleaf.dev/pro) |
| **LLMsReady** | Live GEO, `llms.txt` spec validator & 14-bot AI crawler readiness auditor for AI search | [llmsready.mayleaf.dev](https://llmsready.mayleaf.dev) | [mayleaf/llmsready](https://github.com/mayleaf/llmsready) | [$29 GEO Kit](https://llmsready.mayleaf.dev/pro) |

## License

MIT © 2026 [mayleaf](https://github.com/mayleaf)

## Try Online on Glama MCP Directory & Inspector

[![mcpcheck MCP server](https://glama.ai/mcp/servers/mayleaf/mcpcheck/badges/score.svg)](https://glama.ai/mcp/servers/mayleaf/mcpcheck)

Browse all tools, check the live quality score on the [Glama MCP Server Listing](https://glama.ai/mcp/servers/mayleaf/mcpcheck) (and [Glama Remote Connector](https://glama.ai/mcp/connectors/dev.mayleaf/mcpcheck)), or test the server online with [Glama MCP Inspector](https://glama.ai/mcp/inspector) before installing.
