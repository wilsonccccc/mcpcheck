# MCPCheck CLI

[![Version](https://img.shields.io/badge/version-v0.1.0-0ea5e9.svg)](https://github.com/mayleaf/mcpcheck/releases/tag/v0.1.0)
[![License: MIT](https://img.shields.io/badge/license-MIT-22c55e.svg)](./LICENSE)
[![Node.js](https://img.shields.io/badge/node-%3E%3D18-339933.svg)](https://nodejs.org)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-6366f1.svg)](#)
[![Web Auditor](https://img.shields.io/badge/web%20app-mcpcheck--phi.vercel.app-0f172a.svg)](https://mcpcheck-phi.vercel.app)

**Zero-dependency Node.js CLI to audit any local `mcp.json` (Claude Desktop, Claude Code, Cursor, Windsurf, Antigravity) for security risks & hidden LLM context-token bloat.**

Runs **100% locally** — your `mcp.json` and credentials never leave your machine.

- **Web Auditor (100% client-side + visual diff):** https://mcpcheck-phi.vercel.app
- **Pro Hardening & CI Policy Kit ($29 one-time):** https://mcpcheck-phi.vercel.app/pro
- **Cut the rest of your LLM API bill (TokenCut):** https://tokencut-beta.vercel.app

---

## Quickstart

Run an instant demo audit (no installation required):

```bash
npx -y github:mayleaf/mcpcheck --sample
```

Audit your local Cursor / Claude / Antigravity config:

```bash
# Explicit file path
npx -y github:mayleaf/mcpcheck --file .cursor/mcp.json

# Or auto-discover ./mcp.json, ./.cursor/mcp.json, or ./.mcp.json
npx -y github:mayleaf/mcpcheck

# Fail CI on CRITICAL security findings
npx -y github:mayleaf/mcpcheck --file .cursor/mcp.json --strict
```

---

## What MCPCheck Audits

### 1. Security Vulnerabilities (`CRITICAL` / `HIGH` / `MEDIUM`)
- **Hardcoded secrets & credentials** in `env`, CLI `args`, and remote `headers` (`ghp_`, `github_pat_`, `sk_live_`, `sk-ant-`, `xoxb-`, `AKIA`, `sbp_`, `ntn_`, `lin_api_`, `figd_`, `sntrys_`, `fc-`, `pat-`, `postgres://user:pass@`, `Bearer ...`).
- **Unpinned `npx -y` / `uvx` packages** (supply-chain RCE risk when floating versions silently pull unreviewed registry updates on every IDE startup).
- **Over-privileged local access**: root/home filesystem mounts (`/`, `~`, `$HOME`, `/Users/<user>`), host Docker socket (`/var/run/docker.sock`), unrestricted shell/exec MCP servers, and writable DB/Kubernetes servers missing `--read-only`.
- **Insecure remote MCP endpoints**: unencrypted `http://` remote URLs and remote servers missing `Authorization` headers.
- **Duplicate & overlapping servers**: duplicate JSON keys, duplicate package targets, and running both Playwright + Puppeteer MCP simultaneously.

### 2. Hidden Context-Token Bloat (26-Server Dataset)
Every enabled MCP server injects its entire JSON `tools/list` schema into **every single LLM turn** — even when untouched.

| MCP Server | Tools | Est. Tokens / Turn |
| --- | ---: | ---: |
| AWS (`awslabs.core-mcp-server`) | 28 | 4,600 |
| GitHub (`@modelcontextprotocol/server-github`) | 26 | 4,400 |
| Playwright (`@playwright/mcp`) | 25 | 3,850 |
| Kubernetes (`mcp-server-kubernetes`) | 22 | 3,500 |
| Supabase (`@supabase/mcp-server-supabase`) | 24 | 3,400 |
| Jira (`mcp-atlassian`) | 21 | 3,250 |
| HubSpot (`@hubspot/mcp-server`) | 19 | 2,950 |
| Notion (`@notionhq/notion-mcp-server`) | 19 | 2,800 |
| Datadog (`@datadog/mcp-server`) | 18 | 2,750 |
| Slack (`@modelcontextprotocol/server-slack`) | 18 | 2,650 |
| Stripe (`@stripe/mcp`) | 18 | 2,500 |
| *+ 15 more servers (Linear, Docker, Confluence, Sentry, Puppeteer, Figma, Firecrawl, Git, Google Drive, Filesystem, Memory, Postgres, Brave Search, SQLite, Fetch)* | — | *550 – 2,400* |

MCPCheck converts total schema overhead into **monthly USD burn** across Claude Sonnet 4.5/5.5, GPT-5/4.1, Gemini 2.5/3 Pro, and Claude Opus 4.5 (both uncached and 50% prompt-cached, per developer and per 5-dev team).

---

## CLI Options

| Flag | Description |
| --- | --- |
| `-f, --file <path>` | Path to `mcp.json` or `claude_desktop_config.json`. Omit to auto-discover `./mcp.json`, `./.cursor/mcp.json`, or `./.mcp.json`. |
| `--sample [preset]` | Run a built-in demo audit: `bloated` (default, 11 servers), `risky`, or `hardened`. |
| `--strict` | Exit with code `1` if any `CRITICAL` security issues are found (ideal for CI). |
| `--max-tokens <n>` | Combined with `--strict`, also fail CI if total tokens/turn exceed `<n>`. |
| `--json` | Print machine-readable JSON output for CI pipelines or custom dashboards. |
| `--no-color` | Disable ANSI colors (also respects `NO_COLOR=1`). |
| `-v, --version` | Print CLI version. |
| `-h, --help` | Print usage help. |

---

## GitHub Actions CI Integration

Drop this workflow into `.github/workflows/mcpcheck.yml` to block PRs that introduce leaked MCP secrets, root mounts, plaintext HTTP endpoints, or runaway context-token bloat:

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
      - name: Checkout repository
        uses: actions/checkout@v4

      - name: Setup Node.js
        uses: actions/setup-node@v4
        with:
          node-version: "22"

      - name: Run MCPCheck (strict mode)
        run: npx -y github:mayleaf/mcpcheck --file .cursor/mcp.json --strict --max-tokens 10000
```

---

## Ecosystem & Pro Kit

- **Interactive Web Auditor (free, 100% browser-local):** https://mcpcheck-phi.vercel.app
  Paste any `mcp.json` for an A+ to F grade, visual before/after hardened diff, and browse all 26 server hardening guides.
- **MCPCheck Pro Hardening & CI Policy Kit ($29 one-time):** https://mcpcheck-phi.vercel.app/pro
  Unlock full 1-click hardened `mcp.json` + `.env.example` export, organization-wide GitHub Action policy templates, and an engineering Team MCP Security Policy playbook.
- **TokenCut — LLM Cost & 70/30 Routing Calculator:** https://tokencut-beta.vercel.app
  Once you trim hidden MCP schema bloat, optimize the rest of your LLM API spend across 22 frontier and budget models.

## License

MIT © 2026 [mayleaf](https://github.com/mayleaf)
