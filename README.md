# MCPCheck CLI & GitHub Action

[![MCPCheck](https://mcpcheck-phi.vercel.app/api/badge?score=96&tokens=1200)](https://mcpcheck-phi.vercel.app)
[![Version](https://img.shields.io/badge/version-v0.2.0-0ea5e9.svg)](https://github.com/mayleaf/mcpcheck/releases/tag/v0.2.0)
[![License: MIT](https://img.shields.io/badge/license-MIT-22c55e.svg)](./LICENSE)
[![Node.js](https://img.shields.io/badge/node-%3E%3D18-339933.svg)](https://nodejs.org)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-6366f1.svg)](#)

**Zero-dependency Node.js CLI & drop-in GitHub Action to audit any `mcp.json` (Claude Desktop, Claude Code, Cursor, Windsurf, Antigravity) for security risks & hidden LLM context-token bloat.**

Runs **100% locally** — your `mcp.json` and credentials never leave your machine or CI runner.

- **Web Auditor (100% client-side + visual diff & SVG badges):** https://mcpcheck-phi.vercel.app
- **Pro Hardening & CI Policy Kit ($29 one-time):** https://mcpcheck-phi.vercel.app/pro
- **TokenCut — LLM API Cost Calculator & Router Kit ($19):** https://tokencut-beta.vercel.app ([GitHub](https://github.com/mayleaf/tokencut))
- **AIActKit — EU AI Act Art. 50 + Korea AI Basic Act 2027 Compliance Kit ($39):** https://aiactkit-two.vercel.app ([GitHub](https://github.com/mayleaf/aiactkit))

---

## Live README Badge Showcase

Add a live MCPCheck audit badge to your repository README (color-coded by score: emerald `>=85`, amber `>=65`, rose `<65`):

![MCPCheck](https://mcpcheck-phi.vercel.app/api/badge?score=96&tokens=1200)
![MCPCheck Amber](https://mcpcheck-phi.vercel.app/api/badge?score=72&tokens=8400)
![MCPCheck Rose](https://mcpcheck-phi.vercel.app/api/badge?score=38&tokens=28400)

```markdown
[![MCPCheck Audit](https://mcpcheck-phi.vercel.app/api/badge?score=96&tokens=1200)](https://mcpcheck-phi.vercel.app)
```

---

## GitHub Action (`mayleaf/mcpcheck@v0.2.0`)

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

      - uses: mayleaf/mcpcheck@v0.2.0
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

## CLI Quickstart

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

# Fail CI on CRITICAL or HIGH findings (and cap token bloat at 10k tok/turn)
npx -y github:mayleaf/mcpcheck --file .mcp.json --fail-on-high --max-tokens 10000
```

---

## What MCPCheck Audits

### 1. Security Vulnerabilities (`CRITICAL` / `HIGH` / `MEDIUM`)
- **Hardcoded secrets & credentials** in `env`, CLI `args`, and remote `headers` (`ghp_`, `github_pat_`, `sk_live_`, `sk-ant-`, `xoxb-`, `AKIA`, `sbp_`, `ntn_`, `lin_api_`, `figd_`, `sntrys_`, `fc-`, `pat-`, `postgres://user:pass@`, `Bearer ...`).
- **Unpinned `npx -y` / `uvx` packages** (supply-chain RCE risk when floating versions silently pull unreviewed registry updates on every IDE startup).
- **Over-privileged local access**: root/home filesystem mounts (`/`, `~`, `$HOME`, `/Users/<user>`), host Docker socket (`/var/run/docker.sock`), unrestricted shell/exec MCP servers, and writable DB/Kubernetes servers missing `--read-only`.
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

MCPCheck converts total schema overhead into **monthly USD burn** across Claude Sonnet 4.5/5.5, GPT-5/4.1, Gemini 2.5/3 Pro, and Claude Opus 4.5 (both uncached and 50% prompt-cached, per developer and per 5-dev team).

---

## CLI Options

| Flag | Description |
| --- | --- |
| `-f, --file <path>` | Path to `mcp.json` or `claude_desktop_config.json`. Omit to auto-discover `./mcp.json`, `./.cursor/mcp.json`, or `./.mcp.json`. |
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

## AI Engineering Suite & Pro Kit

- **MCPCheck Web Auditor (free, 100% browser-local):** https://mcpcheck-phi.vercel.app
  Paste any `mcp.json` for an A+ to F grade, live README/PR badges, visual before/after hardened diff, and browse all 36 server hardening guides.
- **MCPCheck Pro Hardening & CI Policy Kit ($29 one-time):** https://mcpcheck-phi.vercel.app/pro
  Unlock full 1-click hardened `mcp.json` + `.env.example` export, organization-wide GitHub Action policy templates, and an engineering Team MCP Security Policy playbook.
- **TokenCut — LLM API Cost Calculator & Router Kit ($19):** https://tokencut-beta.vercel.app · https://github.com/mayleaf/tokencut
  Once you trim hidden MCP schema bloat, optimize the rest of your LLM API spend across 22 frontier and budget models with 70/30 smart routing.
- **AIActKit — EU AI Act Art. 50 + Korea AI Basic Act 2027 Compliance Kit ($39):** https://aiactkit-two.vercel.app · https://github.com/mayleaf/aiactkit
  Classify AI risk tiers, generate transparency notices, and ship audit-ready EU AI Act & Korea AI Basic Act 2027 compliance packs.

## License

MIT © 2026 [mayleaf](https://github.com/mayleaf)
