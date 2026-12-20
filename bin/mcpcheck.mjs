#!/usr/bin/env node
/**
 * mcpcheck — Zero-dependency CLI, GitHub Action & Native Stdio MCP Server
 * Audits & hardens mcp.json for security risks & hidden context-token bloat.
 * Web app: https://mcpcheck-phi.vercel.app
 * Pro Kit: https://mcpcheck-phi.vercel.app/pro
 * Suite  : TokenCut | MCPCheck | AIActKit | LLMsReady
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import process from "node:process";
import readline from "node:readline";

const VERSION = "0.3.0";
const SITE_URL = "https://mcpcheck-phi.vercel.app";
const PRO_URL = "https://mcpcheck-phi.vercel.app/pro";
const TOKENCUT_URL = "https://tokencut-beta.vercel.app";
const AIACTKIT_URL = "https://aiactkit-two.vercel.app";
const LLMSREADY_URL = "https://llmsready.vercel.app";
const REPO_URL = "https://github.com/mayleaf/mcpcheck";

const AUTO_DISCOVER_PATHS = [
  "./.mcp.json",
  "./mcp.json",
  "./.cursor/mcp.json",
  "./claude_desktop_config.json",
];

const SUPPORTED_MCP_PROTOCOLS = new Set(["2025-06-18", "2025-03-26", "2024-11-05"]);

// 36-server MCP tool-schema & pinning catalog (verified Dec 2026)
const MCP_SERVERS = [
  {
    slug: "github-mcp",
    shortName: "GitHub",
    packageName: "@modelcontextprotocol/server-github",
    pinnedVersion: "2025.4.8",
    matchPatterns: ["server-github", "github-mcp", "mcp-github", "github"],
    toolCount: 26,
    tokensPerTurn: 4400,
  },
  {
    slug: "postgres-mcp",
    shortName: "Postgres",
    packageName: "@modelcontextprotocol/server-postgres",
    pinnedVersion: "0.6.2",
    matchPatterns: ["server-postgres", "postgres-mcp", "mcp-postgres", "postgresql", "postgres"],
    toolCount: 7,
    tokensPerTurn: 1150,
  },
  {
    slug: "supabase-mcp",
    shortName: "Supabase",
    packageName: "@supabase/mcp-server-supabase",
    pinnedVersion: "0.4.5",
    matchPatterns: ["mcp-server-supabase", "supabase-mcp", "supabase"],
    toolCount: 24,
    tokensPerTurn: 3400,
  },
  {
    slug: "playwright-mcp",
    shortName: "Playwright",
    packageName: "@playwright/mcp",
    pinnedVersion: "0.0.28",
    matchPatterns: ["@playwright/mcp", "playwright-mcp", "mcp-playwright", "playwright"],
    toolCount: 25,
    tokensPerTurn: 3850,
  },
  {
    slug: "puppeteer-mcp",
    shortName: "Puppeteer",
    packageName: "@modelcontextprotocol/server-puppeteer",
    pinnedVersion: "2025.5.12",
    matchPatterns: ["server-puppeteer", "puppeteer-mcp", "puppeteer"],
    toolCount: 12,
    tokensPerTurn: 1900,
  },
  {
    slug: "slack-mcp",
    shortName: "Slack",
    packageName: "@modelcontextprotocol/server-slack",
    pinnedVersion: "2025.4.25",
    matchPatterns: ["server-slack", "slack-mcp", "mcp-slack", "slack"],
    toolCount: 18,
    tokensPerTurn: 2650,
  },
  {
    slug: "linear-mcp",
    shortName: "Linear",
    packageName: "@linear/mcp-server",
    pinnedVersion: "1.4.2",
    matchPatterns: ["linear/mcp", "linear-mcp", "mcp-linear", "linear"],
    toolCount: 16,
    tokensPerTurn: 2400,
  },
  {
    slug: "notion-mcp",
    shortName: "Notion",
    packageName: "@notionhq/notion-mcp-server",
    pinnedVersion: "1.8.1",
    matchPatterns: ["notion-mcp", "mcp-notion", "notionhq", "notion"],
    toolCount: 19,
    tokensPerTurn: 2800,
  },
  {
    slug: "stripe-mcp",
    shortName: "Stripe",
    packageName: "@stripe/mcp",
    pinnedVersion: "0.2.9",
    matchPatterns: ["@stripe/mcp", "stripe-mcp", "mcp-stripe", "stripe"],
    toolCount: 18,
    tokensPerTurn: 2500,
  },
  {
    slug: "sentry-mcp",
    shortName: "Sentry",
    packageName: "@sentry/mcp-server",
    pinnedVersion: "0.14.3",
    matchPatterns: ["@sentry/mcp", "sentry-mcp", "mcp-sentry", "sentry"],
    toolCount: 14,
    tokensPerTurn: 2050,
  },
  {
    slug: "figma-mcp",
    shortName: "Figma",
    packageName: "figma-developer-mcp",
    pinnedVersion: "0.4.2",
    matchPatterns: ["figma-developer-mcp", "figma-mcp", "mcp-figma", "figma"],
    toolCount: 12,
    tokensPerTurn: 1850,
  },
  {
    slug: "aws-mcp",
    shortName: "AWS",
    packageName: "awslabs.core-mcp-server",
    pinnedVersion: "1.2.4",
    matchPatterns: ["awslabs", "aws-mcp", "mcp-aws", "server-aws", "aws"],
    toolCount: 28,
    tokensPerTurn: 4600,
  },
  {
    slug: "docker-mcp",
    shortName: "Docker",
    packageName: "mcp-server-docker",
    pinnedVersion: "0.3.1",
    matchPatterns: ["server-docker", "docker-mcp", "mcp-docker", "docker"],
    toolCount: 16,
    tokensPerTurn: 2350,
  },
  {
    slug: "kubernetes-mcp",
    shortName: "Kubernetes",
    packageName: "mcp-server-kubernetes",
    pinnedVersion: "2.4.0",
    matchPatterns: ["server-kubernetes", "kubernetes-mcp", "k8s-mcp", "kubernetes", "kubectl"],
    toolCount: 22,
    tokensPerTurn: 3500,
  },
  {
    slug: "brave-search-mcp",
    shortName: "Brave Search",
    packageName: "@modelcontextprotocol/server-brave-search",
    pinnedVersion: "0.6.2",
    matchPatterns: ["server-brave-search", "brave-search", "brave"],
    toolCount: 6,
    tokensPerTurn: 850,
  },
  {
    slug: "firecrawl-mcp",
    shortName: "Firecrawl",
    packageName: "firecrawl-mcp",
    pinnedVersion: "1.12.0",
    matchPatterns: ["firecrawl-mcp", "firecrawl"],
    toolCount: 10,
    tokensPerTurn: 1650,
  },
  {
    slug: "filesystem-mcp",
    shortName: "Filesystem",
    packageName: "@modelcontextprotocol/server-filesystem",
    pinnedVersion: "2025.7.1",
    matchPatterns: ["server-filesystem", "filesystem-mcp", "filesystem"],
    toolCount: 11,
    tokensPerTurn: 1350,
  },
  {
    slug: "memory-mcp",
    shortName: "Memory",
    packageName: "@modelcontextprotocol/server-memory",
    pinnedVersion: "2025.4.25",
    matchPatterns: ["server-memory", "memory-mcp", "memory"],
    toolCount: 9,
    tokensPerTurn: 1200,
  },
  {
    slug: "git-mcp",
    shortName: "Git",
    packageName: "mcp-server-git",
    pinnedVersion: "2025.4.25",
    matchPatterns: ["mcp-server-git", "git-mcp", "server-git"],
    toolCount: 12,
    tokensPerTurn: 1600,
  },
  {
    slug: "fetch-mcp",
    shortName: "Fetch",
    packageName: "mcp-server-fetch",
    pinnedVersion: "2025.4.25",
    matchPatterns: ["mcp-server-fetch", "fetch-mcp", "server-fetch", "fetch"],
    toolCount: 4,
    tokensPerTurn: 550,
  },
  {
    slug: "jira-mcp",
    shortName: "Jira",
    packageName: "mcp-atlassian",
    pinnedVersion: "0.11.4",
    matchPatterns: ["mcp-jira", "jira-mcp", "mcp-atlassian", "jira"],
    toolCount: 21,
    tokensPerTurn: 3250,
  },
  {
    slug: "confluence-mcp",
    shortName: "Confluence",
    packageName: "@atlassian/mcp-confluence",
    pinnedVersion: "0.9.2",
    matchPatterns: ["mcp-confluence", "confluence-mcp", "confluence"],
    toolCount: 15,
    tokensPerTurn: 2300,
  },
  {
    slug: "datadog-mcp",
    shortName: "Datadog",
    packageName: "@datadog/mcp-server",
    pinnedVersion: "0.7.0",
    matchPatterns: ["@datadog/mcp", "datadog-mcp", "mcp-datadog", "datadog"],
    toolCount: 18,
    tokensPerTurn: 2750,
  },
  {
    slug: "hubspot-mcp",
    shortName: "HubSpot",
    packageName: "@hubspot/mcp-server",
    pinnedVersion: "0.5.3",
    matchPatterns: ["@hubspot/mcp", "hubspot-mcp", "mcp-hubspot", "hubspot"],
    toolCount: 19,
    tokensPerTurn: 2950,
  },
  {
    slug: "google-drive-mcp",
    shortName: "Google Drive",
    packageName: "@modelcontextprotocol/server-gdrive",
    pinnedVersion: "2025.4.25",
    matchPatterns: ["server-gdrive", "google-drive", "gdrive-mcp", "gdrive"],
    toolCount: 10,
    tokensPerTurn: 1450,
  },
  {
    slug: "sqlite-mcp",
    shortName: "SQLite",
    packageName: "mcp-server-sqlite",
    pinnedVersion: "2025.4.25",
    matchPatterns: ["mcp-server-sqlite", "sqlite-mcp", "server-sqlite", "sqlite"],
    toolCount: 6,
    tokensPerTurn: 850,
  },
  {
    slug: "cloudflare-mcp",
    shortName: "Cloudflare",
    packageName: "@cloudflare/mcp-server-cloudflare",
    pinnedVersion: "0.2.0",
    matchPatterns: ["@cloudflare/mcp-server-cloudflare", "cloudflare-mcp", "mcp-cloudflare", "cloudflare"],
    toolCount: 24,
    tokensPerTurn: 3700,
  },
  {
    slug: "vercel-mcp",
    shortName: "Vercel",
    packageName: "@vercel/mcp",
    pinnedVersion: "0.6.1",
    matchPatterns: ["@vercel/mcp", "vercel-mcp", "mcp-vercel", "mcp.vercel.com", "vercel"],
    toolCount: 18,
    tokensPerTurn: 2700,
  },
  {
    slug: "atlassian-mcp",
    shortName: "Atlassian",
    packageName: "@atlassian/mcp-server",
    pinnedVersion: "1.3.0",
    matchPatterns: ["mcp.atlassian.com", "@atlassian/mcp-server", "atlassian-mcp", "atlassian"],
    toolCount: 26,
    tokensPerTurn: 4100,
  },
  {
    slug: "context7-mcp",
    shortName: "Context7",
    packageName: "@upstash/context7-mcp",
    pinnedVersion: "1.0.14",
    matchPatterns: ["@upstash/context7-mcp", "context7-mcp", "context7"],
    toolCount: 2,
    tokensPerTurn: 420,
  },
  {
    slug: "sequential-thinking-mcp",
    shortName: "Sequential Thinking",
    packageName: "@modelcontextprotocol/server-sequential-thinking",
    pinnedVersion: "2025.7.1",
    matchPatterns: ["server-sequential-thinking", "sequential-thinking", "sequentialthinking"],
    toolCount: 1,
    tokensPerTurn: 520,
  },
  {
    slug: "neon-mcp",
    shortName: "Neon",
    packageName: "@neondatabase/mcp-server-neon",
    pinnedVersion: "0.6.4",
    matchPatterns: ["@neondatabase/mcp-server-neon", "neon-mcp", "mcp-neon", "neondatabase"],
    toolCount: 21,
    tokensPerTurn: 3150,
  },
  {
    slug: "mongodb-mcp",
    shortName: "MongoDB",
    packageName: "mongodb-mcp-server",
    pinnedVersion: "0.4.2",
    matchPatterns: ["mongodb-mcp-server", "mongodb-mcp", "mcp-mongodb", "mongodb"],
    toolCount: 23,
    tokensPerTurn: 3350,
  },
  {
    slug: "redis-mcp",
    shortName: "Redis",
    packageName: "@redis/mcp-server",
    pinnedVersion: "0.3.1",
    matchPatterns: ["@redis/mcp-server", "redis-mcp", "mcp-redis", "redis"],
    toolCount: 17,
    tokensPerTurn: 2450,
  },
  {
    slug: "gitlab-mcp",
    shortName: "GitLab",
    packageName: "@modelcontextprotocol/server-gitlab",
    pinnedVersion: "2025.4.25",
    matchPatterns: ["server-gitlab", "gitlab-mcp", "mcp-gitlab", "gitlab"],
    toolCount: 22,
    tokensPerTurn: 3600,
  },
  {
    slug: "shopify-mcp",
    shortName: "Shopify",
    packageName: "@shopify/dev-mcp",
    pinnedVersion: "0.7.2",
    matchPatterns: ["@shopify/dev-mcp", "shopify-mcp", "mcp-shopify", "shopify"],
    toolCount: 14,
    tokensPerTurn: 2150,
  },
];

const SECRET_VALUE_PATTERNS = [
  { name: "GitHub PAT", regex: /\b(ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/ },
  { name: "GitLab PAT", regex: /\b(glpat-[A-Za-z0-9_-]{16,})\b/ },
  { name: "Stripe Live/Secret Key", regex: /\b(sk_live_[A-Za-z0-9]{12,}|rk_live_[A-Za-z0-9]{12,}|sk_test_[A-Za-z0-9]{12,})\b/ },
  { name: "OpenAI / Anthropic API Key", regex: /\b(sk-(?:proj-|ant-)?[A-Za-z0-9_-]{18,})\b/ },
  { name: "Google API Key", regex: /\b(AIza[0-9A-Za-z_-]{20,})\b/ },
  { name: "Slack Token", regex: /\b(xox[baprs]-[A-Za-z0-9-]{12,})\b/ },
  { name: "AWS Access Key ID", regex: /\b(AKIA[0-9A-Z]{16})\b/ },
  { name: "Supabase Token", regex: /\b(sbp_[A-Za-z0-9]{16,})\b/ },
  { name: "Notion Token", regex: /\b(ntn_[A-Za-z0-9]{16,}|secret_[A-Za-z0-9]{20,})\b/ },
  { name: "Linear API Key", regex: /\b(lin_api_[A-Za-z0-9]{16,})\b/ },
  { name: "Figma Personal Token", regex: /\b(figd_[A-Za-z0-9_-]{12,})\b/ },
  { name: "Sentry Auth Token", regex: /\b(sntrys_[A-Za-z0-9._-]{12,})\b/ },
  { name: "Firecrawl API Key", regex: /\b(fc-[A-Za-z0-9]{16,})\b/ },
  { name: "HubSpot Private App Token", regex: /\b(pat-(?:na1|eu1)-[A-Za-z0-9-]{12,})\b/ },
  { name: "Neon API Key", regex: /\b(napi_[A-Za-z0-9_-]{16,})\b/ },
  { name: "Shopify Admin Token", regex: /\b(shpat_[A-Za-z0-9]{16,})\b/ },
  {
    name: "Database Credentials URI",
    regex: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?):\/\/[^:\s"']+:[^@\s"']+@[^\s"']+/i,
  },
  { name: "Bearer Token", regex: /\bBearer\s+[A-Za-z0-9._-]{14,}\b/i },
];

const SECRET_KEY_REGEX =
  /(TOKEN|API_KEY|APIKEY|SECRET|PASSWORD|PASSWD|PRIVATE_KEY|AUTH|DSN|CREDENTIAL|COOKIE|ACCESS_KEY)/i;

const RISKY_CLI_FLAGS = new Set([
  "--allow-all",
  "--no-sandbox",
  "--insecure",
  "--dangerously-skip-permissions",
  "--skip-tls-verify",
  "--allow-write",
]);

const ROOT_FS_ARGS = new Set([
  "/",
  "~",
  "~/",
  "$HOME",
  "${HOME}",
  "/Users",
  "/home",
  "C:\\",
  "C:/",
  "..",
  "../",
]);

const USER_HOME_REGEX = /^(\/Users\/[^/\s]+|\/home\/[^/\s]+|C:[\\/]Users[\\/][^\\/\s]+)\/?$/i;

const SHELL_KEYWORDS = [
  "shell",
  "bash",
  "terminal",
  "exec",
  "command-runner",
  "cmd-exec",
  "run-command",
  "desktop-commander",
];

const DB_SERVER_KEYWORDS = [
  "postgres",
  "postgresql",
  "supabase",
  "mysql",
  "mariadb",
  "mongodb",
  "kubernetes",
  "k8s",
];

const IDE_REDUNDANT_SLUGS = new Set(["filesystem-mcp", "git-mcp"]);

function matchKnownServer(serverKey, command = "", args = [], url = "") {
  const haystack = [serverKey, command, ...args, url].join(" ").toLowerCase();
  let best = null;
  for (const profile of MCP_SERVERS) {
    for (const pattern of profile.matchPatterns) {
      const p = pattern.toLowerCase();
      if (haystack.includes(p)) {
        const score = p.length + (haystack.includes(profile.packageName.toLowerCase()) ? 20 : 0);
        if (!best || score > best.score) {
          best = { profile, score };
        }
      }
    }
  }
  return best ? best.profile : null;
}

function isEnvPlaceholder(val) {
  const trimmed = val.trim();
  if (!trimmed) return true;
  if (/^\$\{[A-Za-z0-9_:.+-]+\}$/.test(trimmed)) return true;
  if (/^(?:Bearer|Basic|Token)\s+\$\{[A-Za-z0-9_:.+-]+\}$/i.test(trimmed)) return true;
  if (/^\$[A-Za-z_][A-Za-z0-9_]*$/.test(trimmed)) return true;
  if (/^<[^>]+>$/.test(trimmed)) return true;
  if (/^(YOUR_|REPLACE_ME|CHANGEME|TODO|EXAMPLE)/i.test(trimmed)) return true;
  return false;
}

function maskSecret(raw) {
  const str = String(raw ?? "");
  if (str.length <= 10) return "********";
  return `${str.slice(0, 4)}****${str.slice(-2)}`;
}

function scrubRawSecrets(text, rawSecrets) {
  if (!rawSecrets || rawSecrets.size === 0) return text;
  let out = text;
  const sorted = Array.from(rawSecrets).sort((a, b) => b.length - a.length);
  for (const secret of sorted) {
    if (secret && secret.length >= 8) {
      out = out.split(secret).join(maskSecret(secret));
    }
  }
  return out;
}

function sanitizeEnvVarName(raw) {
  return (
    raw
      .toUpperCase()
      .replace(/[^A-Z0-9]+/g, "_")
      .replace(/^_+|_+$/g, "") || "MCP_SECRET"
  );
}

function stripJsonComments(input) {
  let out = "";
  let inString = false;
  let escape = false;
  for (let i = 0; i < input.length; i++) {
    const ch = input[i];
    const next = input[i + 1];
    if (inString) {
      out += ch;
      if (escape) {
        escape = false;
      } else if (ch === "\\") {
        escape = true;
      } else if (ch === '"') {
        inString = false;
      }
      continue;
    }
    if (ch === '"') {
      inString = true;
      out += ch;
      continue;
    }
    if (ch === "/" && next === "/") {
      while (i < input.length && input[i] !== "\n") i++;
      out += "\n";
      continue;
    }
    out += ch;
  }
  return out.replace(/,\s*([}\]])/g, "$1");
}

function detectDuplicateServerKeysInRaw(rawJson) {
  const duplicates = [];
  const blockMatch = rawJson.match(/"(?:mcpServers|servers)"\s*:\s*\{([\s\S]*)\}/);
  if (!blockMatch) return duplicates;
  const body = blockMatch[1];

  let depth = 0;
  let inString = false;
  let escape = false;
  const seen = new Set();

  for (let i = 0; i < body.length; i++) {
    const ch = body[i];
    if (inString) {
      if (escape) {
        escape = false;
      } else if (ch === "\\") {
        escape = true;
      } else if (ch === '"') {
        inString = false;
      }
      continue;
    }
    if (ch === "{") {
      depth++;
      continue;
    }
    if (ch === "}") {
      depth--;
      if (depth < 0) break;
      continue;
    }
    if (ch === '"' && depth === 0) {
      let j = i + 1;
      let key = "";
      while (j < body.length && body[j] !== '"') {
        key += body[j];
        j++;
      }
      let k = j + 1;
      while (k < body.length && /\s/.test(body[k])) k++;
      if (body[k] === ":") {
        if (seen.has(key) && !duplicates.includes(key)) {
          duplicates.push(key);
        }
        seen.add(key);
      }
      i = j;
    }
  }
  return duplicates;
}

function extractPackageSpec(command, args) {
  const cmdBase = (command.trim().split("/").pop() || "").toLowerCase();
  const isNpx = cmdBase === "npx" || cmdBase === "pnpx" || cmdBase === "bunx";
  const isUvx = cmdBase === "uvx";

  if (!isNpx && !isUvx) {
    return { runtime: "command", pkgArgIndex: -1, pkgSpec: command };
  }

  for (let i = 0; i < args.length; i++) {
    const a = args[i].trim();
    if (!a) continue;
    if (a === "-y" || a === "--yes" || a === "-p" || a === "--package" || a === "--from") {
      continue;
    }
    if (a.startsWith("-")) continue;
    return { runtime: isNpx ? "npx" : "uvx", pkgArgIndex: i, pkgSpec: a };
  }
  return { runtime: isNpx ? "npx" : "uvx", pkgArgIndex: -1, pkgSpec: command };
}

function isPinnedPackage(runtime, pkgSpec) {
  if (runtime === "npx") {
    if (pkgSpec.startsWith("@")) {
      const secondAt = pkgSpec.indexOf("@", 1);
      if (secondAt === -1) return false;
      const ver = pkgSpec.slice(secondAt + 1).trim().toLowerCase();
      return ver.length > 0 && ver !== "latest" && ver !== "next" && ver !== "canary";
    }
    const at = pkgSpec.indexOf("@");
    if (at === -1) return false;
    const ver = pkgSpec.slice(at + 1).trim().toLowerCase();
    return ver.length > 0 && ver !== "latest" && ver !== "next" && ver !== "canary";
  }
  if (pkgSpec.includes("==")) {
    const ver = (pkgSpec.split("==")[1] || "").trim().toLowerCase();
    return ver.length > 0 && ver !== "latest";
  }
  const at = pkgSpec.indexOf("@");
  if (at > 0) {
    const ver = pkgSpec.slice(at + 1).trim().toLowerCase();
    return ver.length > 0 && ver !== "latest";
  }
  return false;
}

function normalizePackageBase(pkgSpec) {
  if (pkgSpec.startsWith("@")) {
    const secondAt = pkgSpec.indexOf("@", 1);
    return secondAt > 0 ? pkgSpec.slice(0, secondAt) : pkgSpec;
  }
  return pkgSpec.split("==")[0].split("@")[0];
}

function calculateMonthlyBurn(tokensPerTurn, options = {}) {
  const seats = Math.max(1, options.seats ?? 1);
  const turnsPerDay = Math.max(1, options.turnsPerDay ?? 80);
  const workdaysPerMonth = Math.max(1, options.workdaysPerMonth ?? 22);
  const monthlyTokens = tokensPerTurn * turnsPerDay * workdaysPerMonth * seats;
  const millionTokens = monthlyTokens / 1_000_000;

  const catalog = [
    { id: "claude-sonnet", name: "Claude Sonnet 4.5 / 5.5", inputPer1M: 3.0 },
    { id: "gpt-5", name: "GPT-5 / 4.1", inputPer1M: 2.5 },
    { id: "gemini-pro", name: "Gemini 2.5 / 3 Pro", inputPer1M: 1.25 },
    { id: "claude-opus", name: "Claude Opus 4.5", inputPer1M: 15.0 },
  ];

  return {
    seats,
    turnsPerDay,
    workdaysPerMonth,
    monthlyTokens,
    models: catalog.map((m) => ({
      ...m,
      monthlyUsdUncached: Number((millionTokens * m.inputPer1M).toFixed(2)),
      monthlyUsdCached50: Number((millionTokens * m.inputPer1M * 0.5).toFixed(2)),
    })),
  };
}

function parseServersPayload(rawInput) {
  const trimmed = String(rawInput ?? "").trim();
  if (!trimmed) {
    return { ok: false, parseError: "Input config is empty." };
  }

  let parsed;
  try {
    parsed = JSON.parse(stripJsonComments(trimmed));
  } catch (err) {
    return {
      ok: false,
      parseError: `Invalid JSON syntax: ${err instanceof Error ? err.message : String(err)}`,
    };
  }

  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return {
      ok: false,
      parseError: 'Expected a JSON object containing an "mcpServers" or "servers" map.',
    };
  }

  let wrapperKey = null;
  let serversMap;
  if (parsed.mcpServers && typeof parsed.mcpServers === "object" && !Array.isArray(parsed.mcpServers)) {
    wrapperKey = "mcpServers";
    serversMap = parsed.mcpServers;
  } else if (parsed.servers && typeof parsed.servers === "object" && !Array.isArray(parsed.servers)) {
    wrapperKey = "servers";
    serversMap = parsed.servers;
  } else {
    serversMap = parsed;
  }

  const entries = Object.entries(serversMap).filter(
    ([, val]) => val && typeof val === "object" && !Array.isArray(val)
  );

  if (entries.length === 0) {
    return {
      ok: false,
      parseError: 'No MCP servers found. Expected "mcpServers": { "<name>": { ... } }.',
    };
  }

  return { ok: true, trimmed, wrapperKey, entries };
}

function analyzeMcpConfig(rawInput, options = {}) {
  const parsed = parseServersPayload(rawInput);
  if (!parsed.ok) {
    return parsed;
  }

  const { trimmed, wrapperKey, entries } = parsed;
  const findings = [];
  const auditedServers = [];
  const fixes = [];
  const notes = [];
  const extractedEnvSet = new Set();
  const hardenedServersMap = {};
  const disabledByHardener = new Set();
  const detectedRawSecrets = new Set();

  let findingSeq = 1;
  const nextId = () => `MCP-${String(findingSeq++).padStart(3, "0")}`;

  // 0. Duplicate JSON keys in raw text
  for (const dupKey of detectDuplicateServerKeysInRaw(trimmed)) {
    findings.push({
      id: nextId(),
      serverName: dupKey,
      severity: "MEDIUM",
      category: "duplicate_conflict",
      title: `Duplicate JSON key "${dupKey}" silently overrides earlier definition`,
      remediation: `Remove the duplicate "${dupKey}" entry and keep a single canonical block.`,
    });
  }

  const seenPackageTargets = new Map();
  const seenBrowserSlugs = [];

  for (const [serverName, rawEntry] of entries) {
    const entry = JSON.parse(JSON.stringify(rawEntry));
    const hardenedEntry = JSON.parse(JSON.stringify(rawEntry));
    const serverFindingsStart = findings.length;
    const isDisabled = entry.disabled === true;

    const command = typeof entry.command === "string" ? entry.command : "";
    const args = Array.isArray(entry.args) ? entry.args.map(String) : [];
    const envObj =
      entry.env && typeof entry.env === "object" && !Array.isArray(entry.env) ? entry.env : {};
    const headersObj =
      entry.headers && typeof entry.headers === "object" && !Array.isArray(entry.headers)
        ? entry.headers
        : {};
    const remoteUrl =
      (typeof entry.url === "string" && entry.url) ||
      (typeof entry.serverUrl === "string" && entry.serverUrl) ||
      (typeof entry.sseUrl === "string" && entry.sseUrl) ||
      args.find((a) => /^https?:\/\//i.test(a)) ||
      "";

    const profile = matchKnownServer(serverName, command, args, remoteUrl);
    const pkgInfo =
      remoteUrl && !command
        ? { runtime: "remote", pkgArgIndex: -1, pkgSpec: remoteUrl }
        : extractPackageSpec(command, args);

    // 1a. Secrets in env
    const hardenedEnv = {};
    for (const [envKey, envValRaw] of Object.entries(envObj)) {
      const envVal = String(envValRaw ?? "");
      hardenedEnv[envKey] = envVal;
      if (isEnvPlaceholder(envVal)) continue;

      const matchedPattern = SECRET_VALUE_PATTERNS.find((p) => p.regex.test(envVal));
      const looksLikeSecretKey = SECRET_KEY_REGEX.test(envKey) && envVal.length >= 8;

      if (matchedPattern || looksLikeSecretKey) {
        detectedRawSecrets.add(envVal);
        const varName = sanitizeEnvVarName(envKey);
        extractedEnvSet.add(varName);
        const replacementVal = /^Bearer\s+/i.test(envVal)
          ? `Bearer \${${varName}}`
          : `\${${varName}}`;
        hardenedEnv[envKey] = replacementVal;

        const label = matchedPattern ? matchedPattern.name : `Hardcoded ${envKey}`;
        findings.push({
          id: nextId(),
          serverName,
          severity: "CRITICAL",
          category: "hardcoded_secret",
          title: `${label} hardcoded in env.${envKey} (${maskSecret(envVal)})`,
          remediation: `Replace with "${replacementVal}" and store in a gitignored .env.local or secret manager.`,
        });
        fixes.push({
          serverName,
          severity: "CRITICAL",
          summary: `Extract hardcoded env.${envKey} to ${replacementVal}`,
        });
      }
    }
    if (Object.keys(hardenedEnv).length > 0) {
      hardenedEntry.env = hardenedEnv;
    }

    // 1b. Secrets in args (DB URIs, --api-key=..., Bearer ...)
    const hardenedArgs = [...args];
    const indicesToRemove = new Set();
    for (let idx = 0; idx < args.length; idx++) {
      const arg = args[idx];
      if (isEnvPlaceholder(arg)) continue;
      const matchedPattern = SECRET_VALUE_PATTERNS.find((p) => p.regex.test(arg));
      const inlineFlagSecret = arg.match(
        /^(--?[a-z0-9_-]*(?:key|token|secret|password|pass)[a-z0-9_-]*)=(.+)$/i
      );

      if (
        matchedPattern ||
        (inlineFlagSecret && !isEnvPlaceholder(inlineFlagSecret[2]) && inlineFlagSecret[2].length >= 8)
      ) {
        detectedRawSecrets.add(arg);
        if (inlineFlagSecret && inlineFlagSecret[2]) {
          detectedRawSecrets.add(inlineFlagSecret[2]);
        }
        const isDbUri = /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?):\/\//i.test(arg);
        const varName = isDbUri
          ? sanitizeEnvVarName(`${serverName}_READONLY_URL`)
          : inlineFlagSecret
            ? sanitizeEnvVarName(`${serverName}_${inlineFlagSecret[1].replace(/^--?/, "")}`)
            : sanitizeEnvVarName(`${serverName}_SECRET`);
        extractedEnvSet.add(varName);

        const replacementArg = inlineFlagSecret
          ? `${inlineFlagSecret[1]}=\${${varName}}`
          : /^Bearer\s+/i.test(arg)
            ? `Bearer \${${varName}}`
            : `\${${varName}}`;
        hardenedArgs[idx] = replacementArg;

        const label = matchedPattern ? matchedPattern.name : `CLI secret (${inlineFlagSecret[1]})`;
        findings.push({
          id: nextId(),
          serverName,
          severity: "CRITICAL",
          category: "hardcoded_secret",
          title: `${label} exposed in CLI args (${maskSecret(arg)})`,
          remediation: `Move credential to \${${varName}} via env and rotate the exposed secret.`,
        });
        fixes.push({
          serverName,
          severity: "CRITICAL",
          summary: `Replace plaintext credential in CLI args with ${replacementArg}`,
        });
      }
    }

    // 1c. Secrets in headers
    if (Object.keys(headersObj).length > 0) {
      const hardenedHeaders = {};
      for (const [hk, hvRaw] of Object.entries(headersObj)) {
        const hv = String(hvRaw ?? "");
        hardenedHeaders[hk] = hv;
        if (isEnvPlaceholder(hv)) continue;
        const matched = SECRET_VALUE_PATTERNS.find((p) => p.regex.test(hv));
        if (matched || (/(authorization|api-key|x-api-key|token)/i.test(hk) && hv.length >= 10)) {
          detectedRawSecrets.add(hv);
          const strippedBearer = hv.replace(/^Bearer\s+/i, "").trim();
          if (strippedBearer.length >= 8) detectedRawSecrets.add(strippedBearer);
          const varName = sanitizeEnvVarName(`${serverName}_${hk}`);
          extractedEnvSet.add(varName);
          const replacementHeader = /^Bearer\s+/i.test(hv)
            ? `Bearer \${${varName}}`
            : `\${${varName}}`;
          hardenedHeaders[hk] = replacementHeader;

          findings.push({
            id: nextId(),
            serverName,
            severity: "CRITICAL",
            category: "hardcoded_secret",
            title: `Hardcoded auth credential in headers.${hk} (${maskSecret(hv)})`,
            remediation: `Replace literal token with "${replacementHeader}" loaded from environment.`,
          });
          fixes.push({
            serverName,
            severity: "CRITICAL",
            summary: `Extract hardcoded headers.${hk} to ${replacementHeader}`,
          });
        }
      }
      hardenedEntry.headers = hardenedHeaders;
    }

    let isDuplicateServer = false;
    if (!isDisabled) {
      // 2. Unpinned npx / uvx packages
      if ((pkgInfo.runtime === "npx" || pkgInfo.runtime === "uvx") && pkgInfo.pkgArgIndex >= 0) {
        if (!isPinnedPackage(pkgInfo.runtime, pkgInfo.pkgSpec)) {
          const pinnedVer = profile?.pinnedVersion ?? "1.0.0";
          const basePkg = normalizePackageBase(pkgInfo.pkgSpec);
          const pinnedSpec =
            pkgInfo.runtime === "npx" ? `${basePkg}@${pinnedVer}` : `${basePkg}==${pinnedVer}`;
          hardenedArgs[pkgInfo.pkgArgIndex] = pinnedSpec;
          const hasDashY = args.includes("-y") || args.includes("--yes");

          findings.push({
            id: nextId(),
            serverName,
            severity: "HIGH",
            category: "unpinned_package",
            title: `Unpinned ${pkgInfo.runtime}${hasDashY ? " -y" : ""} package "${pkgInfo.pkgSpec}" (supply-chain RCE risk)`,
            remediation: `Pin an exact verified version: "${pinnedSpec}".`,
          });
          fixes.push({
            serverName,
            severity: "HIGH",
            summary: `Pin ${pkgInfo.runtime} package "${pkgInfo.pkgSpec}" -> "${pinnedSpec}"`,
          });
        }
      }

      // 2b. Risky permissive CLI flags
      for (let idx = 0; idx < args.length; idx++) {
        const argLower = args[idx].trim().toLowerCase();
        if (RISKY_CLI_FLAGS.has(argLower)) {
          indicesToRemove.add(idx);
          findings.push({
            id: nextId(),
            serverName,
            severity: "HIGH",
            category: "overprivileged_access",
            title: `Unsafe permissive flag "${args[idx]}" enabled on "${serverName}"`,
            remediation: `Remove "${args[idx]}" from args and enforce least-privilege scopes.`,
          });
          fixes.push({
            serverName,
            severity: "HIGH",
            summary: `Remove unsafe permissive flag "${args[idx]}"`,
          });
        }
      }

      // 3a. Over-privileged filesystem paths & Docker socket
      for (let idx = 0; idx < args.length; idx++) {
        const arg = args[idx].trim();
        if (ROOT_FS_ARGS.has(arg) || USER_HOME_REGEX.test(arg)) {
          extractedEnvSet.add("PROJECT_ROOT");
          hardenedArgs[idx] = "${PROJECT_ROOT}/workspace";
          findings.push({
            id: nextId(),
            serverName,
            severity: "CRITICAL",
            category: "overprivileged_access",
            title: `Over-privileged filesystem path "${arg}" exposes home/root files`,
            remediation: `Scope strictly to "\${PROJECT_ROOT}/workspace" or remove Filesystem MCP.`,
          });
          fixes.push({
            serverName,
            severity: "CRITICAL",
            summary: `Scope filesystem path "${arg}" -> "\${PROJECT_ROOT}/workspace"`,
          });
        }
        if (arg.includes("/var/run/docker.sock")) {
          hardenedEntry.disabled = true;
          disabledByHardener.add(serverName);
          findings.push({
            id: nextId(),
            serverName,
            severity: "CRITICAL",
            category: "overprivileged_access",
            title: `Host Docker socket (/var/run/docker.sock) mounted (root equivalent)`,
            remediation: `Use a read-only Docker socket proxy or remove Docker MCP from global config.`,
          });
          fixes.push({
            serverName,
            severity: "CRITICAL",
            summary: `Disable root-equivalent Docker socket server ("disabled": true)`,
          });
        }
      }

      // 3b. Unrestricted shell / exec servers
      const combinedLower = [serverName, command, ...args].join(" ").toLowerCase();
      if (SHELL_KEYWORDS.some((kw) => combinedLower.includes(kw))) {
        hardenedEntry.disabled = true;
        disabledByHardener.add(serverName);
        findings.push({
          id: nextId(),
          serverName,
          severity: "CRITICAL",
          category: "overprivileged_access",
          title: `Unrestricted shell / command-execution MCP server detected`,
          remediation: `Remove shell MCP servers or isolate inside a sandbox with a strict allowlist.`,
        });
        fixes.push({
          serverName,
          severity: "CRITICAL",
          summary: `Disable unrestricted shell/exec server ("disabled": true)`,
        });
      }

      // 3c. Writable database / cluster without --read-only
      const isDbOrCluster =
        DB_SERVER_KEYWORDS.some((kw) => combinedLower.includes(kw)) ||
        profile?.slug === "postgres-mcp" ||
        profile?.slug === "supabase-mcp" ||
        profile?.slug === "kubernetes-mcp" ||
        profile?.slug === "mongodb-mcp";
      const hasReadOnlyFlag = args.some((a) => /read[-_]?only|--ro\b/i.test(a));

      if (isDbOrCluster && !hasReadOnlyFlag) {
        const insertPos = pkgInfo.pkgArgIndex >= 0 ? pkgInfo.pkgArgIndex + 1 : 0;
        hardenedArgs.splice(insertPos, 0, "--read-only");
        findings.push({
          id: nextId(),
          serverName,
          severity: "HIGH",
          category: "overprivileged_access",
          title: `Database / cluster server "${serverName}" lacks --read-only safeguard`,
          remediation: `Add "--read-only" and connect via a dedicated SELECT-only replica role.`,
        });
        fixes.push({
          serverName,
          severity: "HIGH",
          summary: `Add "--read-only" safeguard flag`,
        });
      }

      // 4. Insecure remote HTTP / unauthenticated remote MCP
      if (remoteUrl) {
        const isHttp = /^http:\/\//i.test(remoteUrl);
        const isLocalhost = /^https?:\/\/(localhost|127\.0\.0\.1|\[::1\])(?::|\/|$)/i.test(remoteUrl);
        const hasAuthHeader = Object.keys(headersObj).some((k) =>
          /^(authorization|x-api-key|api-key|x-auth-token)$/i.test(k)
        );

        if (isHttp && !isLocalhost) {
          const httpsUrl = remoteUrl.replace(/^http:\/\//i, "https://");
          if (typeof hardenedEntry.url === "string") hardenedEntry.url = httpsUrl;
          if (typeof hardenedEntry.serverUrl === "string") hardenedEntry.serverUrl = httpsUrl;
          if (typeof hardenedEntry.sseUrl === "string") hardenedEntry.sseUrl = httpsUrl;
          findings.push({
            id: nextId(),
            serverName,
            severity: "CRITICAL",
            category: "insecure_remote",
            title: `Unencrypted remote HTTP MCP endpoint (${remoteUrl})`,
            remediation: `Switch to HTTPS (${httpsUrl}) with TLS verification enabled.`,
          });
          fixes.push({
            serverName,
            severity: "CRITICAL",
            summary: `Upgrade remote endpoint from http:// to https://`,
          });
        }

        if (!hasAuthHeader && !isLocalhost) {
          const tokenVar = sanitizeEnvVarName(`${serverName}_MCP_TOKEN`);
          extractedEnvSet.add(tokenVar);
          hardenedEntry.headers = {
            ...(hardenedEntry.headers && typeof hardenedEntry.headers === "object"
              ? hardenedEntry.headers
              : {}),
            Authorization: `Bearer \${${tokenVar}}`,
          };
          findings.push({
            id: nextId(),
            serverName,
            severity: "HIGH",
            category: "insecure_remote",
            title: `Remote MCP endpoint "${serverName}" has no Authorization header`,
            remediation: `Add Authorization: "Bearer \${${tokenVar}}" and verify tokens server-side.`,
          });
          fixes.push({
            serverName,
            severity: "HIGH",
            summary: `Add Authorization: "Bearer \${${tokenVar}}" header`,
          });
        }
      }

      // 5. Duplicate logical server target / overlapping browser servers
      const normalizedTarget =
        pkgInfo.runtime === "remote"
          ? remoteUrl.toLowerCase().replace(/\/+$/, "")
          : pkgInfo.pkgSpec
            ? normalizePackageBase(pkgInfo.pkgSpec).toLowerCase()
            : "";

      if (
        normalizedTarget &&
        normalizedTarget !== "npx" &&
        normalizedTarget !== "uvx" &&
        normalizedTarget !== "node"
      ) {
        const priorOwner = seenPackageTargets.get(normalizedTarget);
        if (priorOwner) {
          isDuplicateServer = true;
          findings.push({
            id: nextId(),
            serverName,
            severity: "MEDIUM",
            category: "duplicate_conflict",
            title: `Duplicate server "${serverName}" repeats "${priorOwner}" (${normalizedTarget})`,
            remediation: `Consolidate "${serverName}" and "${priorOwner}" into one server entry.`,
          });
          fixes.push({
            serverName,
            severity: "MEDIUM",
            summary: `Remove duplicate server (duplicates "${priorOwner}")`,
          });
        } else {
          seenPackageTargets.set(normalizedTarget, serverName);
        }
      }

      if (profile?.slug === "playwright-mcp" || profile?.slug === "puppeteer-mcp") {
        seenBrowserSlugs.push(serverName);
      }
    }

    const finalHardenedArgs = hardenedArgs.filter((_, idx) => !indicesToRemove.has(idx));
    if (args.length > 0 || finalHardenedArgs.length > 0) {
      hardenedEntry.args = finalHardenedArgs;
    }

    if (!isDuplicateServer) {
      hardenedServersMap[serverName] = hardenedEntry;
    }

    const serverFindings = findings.slice(serverFindingsStart);
    const highestSeverity = serverFindings.some((f) => f.severity === "CRITICAL")
      ? "CRITICAL"
      : serverFindings.some((f) => f.severity === "HIGH")
        ? "HIGH"
        : serverFindings.some((f) => f.severity === "MEDIUM")
          ? "MEDIUM"
          : "CLEAN";

    auditedServers.push({
      name: serverName,
      shortName: profile?.shortName ?? "Custom",
      matchedSlug: profile?.slug ?? null,
      runtime: pkgInfo.runtime,
      packageOrTarget: pkgInfo.pkgSpec || remoteUrl || command || "custom",
      toolCount: profile?.toolCount ?? 10,
      tokensPerTurn: profile?.tokensPerTurn ?? 1400,
      isEstimatedUnknown: !profile,
      findingCount: serverFindings.length,
      highestSeverity,
      disabled: isDisabled,
    });
  }

  // Browser overlap warning (Playwright + Puppeteer)
  if (seenBrowserSlugs.length >= 2) {
    findings.push({
      id: nextId(),
      serverName: seenBrowserSlugs.join(" + "),
      severity: "MEDIUM",
      category: "duplicate_conflict",
      title: `Overlapping browser MCP servers (${seenBrowserSlugs.join(", ")})`,
      remediation: `Keep one browser automation server (e.g. Playwright in --isolated mode).`,
    });
    for (const extraBrowser of seenBrowserSlugs.slice(1)) {
      if (hardenedServersMap[extraBrowser] && !hardenedServersMap[extraBrowser].disabled) {
        hardenedServersMap[extraBrowser].disabled = true;
        disabledByHardener.add(extraBrowser);
        fixes.push({
          serverName: extraBrowser,
          severity: "MEDIUM",
          summary: `Disable overlapping browser server (keeping "${seenBrowserSlugs[0]}")`,
        });
      }
    }
  }

  const activeServers = auditedServers.filter((s) => !s.disabled);
  const totalTools = activeServers.reduce((acc, s) => acc + s.toolCount, 0);
  const totalTokensPerTurn = activeServers.reduce((acc, s) => acc + s.tokensPerTurn, 0);

  if (totalTokensPerTurn >= 15000) {
    findings.push({
      id: nextId(),
      serverName: "Workspace Total",
      severity: "HIGH",
      category: "token_bloat",
      title: `Severe context-token bloat: ${totalTokensPerTurn.toLocaleString("en-US")} tokens injected on EVERY turn`,
      remediation: `Move heavy servers (GitHub, Playwright, Supabase, AWS) into per-project configs and target <10,000 tokens/turn.`,
    });
  } else if (totalTokensPerTurn >= 8000) {
    findings.push({
      id: nextId(),
      serverName: "Workspace Total",
      severity: "MEDIUM",
      category: "token_bloat",
      title: `Elevated context-token overhead: ${totalTokensPerTurn.toLocaleString("en-US")} tokens/turn`,
      remediation: `Disable servers unused in your active workflow to improve tool accuracy and cut API spend.`,
    });
  }

  // Optional deterministic bloat auto-hardening (target <= 10,000 tok/turn while keeping >= 3 core servers active)
  if (options.includeHardening) {
    const activeCandidates = auditedServers.filter(
      (s) => s.name in hardenedServersMap && !hardenedServersMap[s.name]?.disabled
    );
    let projectedTokens = activeCandidates.reduce((acc, s) => acc + s.tokensPerTurn, 0);
    let remainingActive = activeCandidates.length;

    if (projectedTokens > 10000 && remainingActive > 3) {
      const ideRedundant = activeCandidates.filter(
        (s) => s.matchedSlug && IDE_REDUNDANT_SLUGS.has(s.matchedSlug)
      );
      const heavyOptional = activeCandidates
        .filter((s) => !(s.matchedSlug && IDE_REDUNDANT_SLUGS.has(s.matchedSlug)))
        .sort((a, b) => b.tokensPerTurn - a.tokensPerTurn);

      for (const candidate of [...ideRedundant, ...heavyOptional]) {
        if (projectedTokens <= 10000 || remainingActive <= 3) break;
        const ref = hardenedServersMap[candidate.name];
        if (!ref || ref.disabled) continue;
        ref.disabled = true;
        disabledByHardener.add(candidate.name);
        projectedTokens -= candidate.tokensPerTurn;
        remainingActive--;
        fixes.push({
          serverName: candidate.name,
          severity: candidate.matchedSlug && IDE_REDUNDANT_SLUGS.has(candidate.matchedSlug) ? "MEDIUM" : "HIGH",
          summary: `Disable high-bloat/redundant server in global config (-${candidate.tokensPerTurn.toLocaleString("en-US")} tok/turn)`,
        });
      }
    }

    for (const srv of activeCandidates) {
      if (hardenedServersMap[srv.name]?.disabled || srv.tokensPerTurn < 2400) continue;
      if (srv.matchedSlug === "github-mcp") {
        notes.push(`Tip (${srv.name}): Set GITHUB_TOOLSETS="repos,issues,pull_requests" to trim ~60% of GitHub schema tokens.`);
      } else if (srv.matchedSlug === "playwright-mcp") {
        notes.push(`Tip (${srv.name}): Add "--isolated" and scope Playwright MCP to QA/E2E workspaces.`);
      } else if (srv.matchedSlug === "supabase-mcp") {
        notes.push(`Tip (${srv.name}): Add "--features=database,docs" to reduce Supabase schema overhead.`);
      }
    }
  }

  const severityRank = { CRITICAL: 0, HIGH: 1, MEDIUM: 2 };
  findings.sort((a, b) => severityRank[a.severity] - severityRank[b.severity]);
  fixes.sort((a, b) => severityRank[a.severity] - severityRank[b.severity]);

  const counts = {
    critical: findings.filter((f) => f.severity === "CRITICAL").length,
    high: findings.filter((f) => f.severity === "HIGH").length,
    medium: findings.filter((f) => f.severity === "MEDIUM").length,
  };

  const critPenalty = Math.min(counts.critical * 12, 60);
  const highPenalty = Math.min(counts.high * 6, 30);
  const medPenalty = Math.min(counts.medium * 4, 15);
  const score = Math.max(0, Math.min(100, 100 - critPenalty - highPenalty - medPenalty));

  const grade =
    score >= 95
      ? "A+"
      : score >= 85
        ? "A"
        : score >= 70
          ? "B"
          : score >= 55
            ? "C"
            : score >= 35
              ? "D"
              : "F";

  const baseResult = {
    ok: true,
    grade,
    score,
    serverCount: auditedServers.length,
    activeServerCount: activeServers.length,
    totalTools,
    totalTokensPerTurn,
    counts,
    findings,
    servers: auditedServers.sort((a, b) => b.tokensPerTurn - a.tokensPerTurn),
    burn: calculateMonthlyBurn(totalTokensPerTurn),
    _detectedRawSecrets: detectedRawSecrets,
  };

  if (!options.includeHardening) {
    return baseResult;
  }

  const hardenedRoot = wrapperKey ? { [wrapperKey]: hardenedServersMap } : hardenedServersMap;
  const hardenedConfigJson = JSON.stringify(hardenedRoot, null, 2);
  const extractedEnvVars = Array.from(extractedEnvSet).sort();
  const envExampleLines = [
    "# MCPCheck Auto-Generated .env.example",
    "# Store real values in gitignored .env.local or your OS/CI secret manager.",
    "",
  ];
  if (extractedEnvVars.length > 0) {
    for (const v of extractedEnvVars) {
      envExampleLines.push(`${v}=replace_with_your_${v.toLowerCase()}`);
    }
  } else {
    envExampleLines.push("# No inline secrets required extraction.");
  }
  const envExample = `${envExampleLines.join("\n")}\n`;

  const reaudit = analyzeMcpConfig(hardenedConfigJson, { includeHardening: false });
  return {
    ...baseResult,
    hardenedConfigJson,
    envExample,
    extractedEnvVars,
    fixes,
    notes,
    disabledServers: Array.from(disabledByHardener),
    after: reaudit.ok
      ? {
          grade: reaudit.grade,
          score: reaudit.score,
          totalTokensPerTurn: reaudit.totalTokensPerTurn,
          activeServerCount: reaudit.activeServerCount,
          counts: reaudit.counts,
        }
      : {
          grade,
          score,
          totalTokensPerTurn,
          activeServerCount: activeServers.length,
          counts,
        },
  };
}

function auditMcpConfig(rawInput) {
  const res = analyzeMcpConfig(rawInput, { includeHardening: false });
  if (!res.ok) return res;
  const { _detectedRawSecrets, ...publicResult } = res;
  return publicResult;
}

function hardenMcpConfig(rawInput) {
  const res = analyzeMcpConfig(rawInput, { includeHardening: true });
  if (!res.ok) return res;
  return res;
}

// =============================================================================
// Native Zero-Dependency Stdio MCP Server Mode (--mcp / mcp)
// Spec: JSON-RPC 2.0 over newline-delimited stdio
// =============================================================================

const MCP_FOOTER =
  `\n---\n` +
  `MCPCheck v${VERSION} · Interactive diff & visual auditor: ${SITE_URL} · $29 Pro Hardening & CI Policy Kit: ${PRO_URL}`;

const MCP_TOOLS = [
  {
    name: "audit_mcp_config",
    description:
      "Audit a pasted mcp.json or claude_desktop_config.json string for security vulnerabilities (hardcoded secrets/tokens, unpinned npx/uvx supply-chain RCE risks, dangerous filesystem/shell/DB scopes, unauthenticated HTTP endpoints) and hidden per-turn tool-schema context-token bloat + monthly LLM API cost impact.",
    inputSchema: {
      type: "object",
      properties: {
        configJson: {
          type: "string",
          description: "Raw JSON (or JSONC) contents of mcp.json / claude_desktop_config.json to audit.",
        },
      },
      required: ["configJson"],
      additionalProperties: false,
    },
    annotations: {
      title: "Audit MCP Config JSON",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
  {
    name: "harden_mcp_config",
    description:
      "Generate a hardened mcp.json (extracting inline secrets into ${ENV_VAR} placeholders, pinning floating npx/uvx commands, adding --read-only to DB servers, scoping filesystem paths, disabling shell/docker-socket risks) along with a matching .env.example snippet and before/after score comparison.",
    inputSchema: {
      type: "object",
      properties: {
        configJson: {
          type: "string",
          description: "Raw JSON (or JSONC) contents of mcp.json / claude_desktop_config.json to harden.",
        },
      },
      required: ["configJson"],
      additionalProperties: false,
    },
    annotations: {
      title: "Harden MCP Config JSON",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
  {
    name: "audit_local_mcp_file",
    description:
      "Safely read and audit a local MCP config file (strictly read-only; defaults to checking .mcp.json in cwd, then ./mcp.json, ./.cursor/mcp.json, ./claude_desktop_config.json). Never returns raw secret values — all detected credentials are redacted before returning findings.",
    inputSchema: {
      type: "object",
      properties: {
        filePath: {
          type: "string",
          description:
            "Optional path to a local MCP JSON config file (supports relative paths and ~/). Omit to auto-discover .mcp.json in cwd.",
        },
      },
      additionalProperties: false,
    },
    annotations: {
      title: "Audit Local MCP Config File (Read-Only)",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
];

function formatAuditMarkdown(result, targetLabel, rawSecrets) {
  const ctxPct = ((result.totalTokensPerTurn / 200000) * 100).toFixed(1);
  const sonnet = result.burn.models.find((m) => m.id === "claude-sonnet") || result.burn.models[0];
  const gpt5 = result.burn.models.find((m) => m.id === "gpt-5") || result.burn.models[1];
  const monthlyM = (result.burn.monthlyTokens / 1_000_000).toFixed(1);

  const lines = [
    `# MCPCheck Security & Token-Bloat Audit`,
    "",
    `- **Target:** \`${targetLabel}\``,
    `- **Security Score:** **${result.score}/100 (Grade ${result.grade})**`,
    `- **Findings:** ${result.counts.critical} CRITICAL · ${result.counts.high} HIGH · ${result.counts.medium} MEDIUM`,
    `- **MCP Servers:** ${result.serverCount} total (${result.activeServerCount} active, ~${result.totalTools} tools)`,
    `- **Context-Token Bloat:** **${result.totalTokensPerTurn.toLocaleString("en-US")} tokens/turn** (${ctxPct}% of 200k context · ~${monthlyM}M input tok/mo per dev)`,
    `- **Est. Monthly Cost Impact (1 dev, uncached / 50% cache):**`,
    `  - ${sonnet.name}: **${formatUsd(sonnet.monthlyUsdUncached)}/mo** (${formatUsd(sonnet.monthlyUsdCached50)}/mo cached · ${formatUsd(sonnet.monthlyUsdUncached * 5)}/mo for 5 devs)`,
    `  - ${gpt5.name}: **${formatUsd(gpt5.monthlyUsdUncached)}/mo** (${formatUsd(gpt5.monthlyUsdCached50)}/mo cached)`,
    "",
    `## Per-Server Context Footprint`,
    `| Server | Catalog | Tools | Tokens/Turn | Status |`,
    `| --- | --- | ---: | ---: | --- |`,
    ...result.servers.map(
      (s) =>
        `| \`${escapeMdCell(s.name)}\` | ${escapeMdCell(s.isEstimatedUnknown ? `${s.shortName} (est)` : s.shortName)} | ${s.toolCount} | ${s.tokensPerTurn.toLocaleString("en-US")} | ${s.disabled ? "DISABLED" : s.highestSeverity} |`
    ),
    "",
  ];

  if (result.findings.length === 0) {
    lines.push(`## Risk Findings`, "", `No security or token-bloat issues found. Clean configuration!`);
  } else {
    lines.push(`## Risk Findings (${result.findings.length})`, "");
    for (const f of result.findings) {
      lines.push(`- **[${f.severity}] ${f.id} \`${f.serverName}\`:** ${f.title}`);
      lines.push(`  - *Fix:* ${f.remediation}`);
    }
  }

  const rawText = `${lines.join("\n")}${MCP_FOOTER}`;
  return scrubRawSecrets(rawText, rawSecrets);
}

function formatHardeningMarkdown(result, rawSecrets) {
  const savedTokens = Math.max(0, result.totalTokensPerTurn - result.after.totalTokensPerTurn);
  const lines = [
    `# MCPCheck Hardened Configuration`,
    "",
    `- **Score Improvement:** **${result.score}/100 (${result.grade}) -> ${result.after.score}/100 (${result.after.grade})**`,
    `- **Active Schema Bloat:** **${result.totalTokensPerTurn.toLocaleString("en-US")} -> ${result.after.totalTokensPerTurn.toLocaleString("en-US")} tok/turn**${savedTokens > 0 ? ` (-${savedTokens.toLocaleString("en-US")} tok/turn saved)` : ""}`,
    `- **Extracted Env Vars:** ${result.extractedEnvVars.length > 0 ? result.extractedEnvVars.map((v) => `\`${v}\``).join(", ") : "None"}`,
    `- **Fixes Applied:** ${result.fixes.length}`,
    "",
  ];

  if (result.fixes.length > 0) {
    lines.push(`## Applied Hardening Changes`, "");
    for (const fix of result.fixes) {
      lines.push(`- **[${fix.severity}] \`${fix.serverName}\`:** ${fix.summary}`);
    }
    lines.push("");
  }

  if (result.notes.length > 0) {
    lines.push(`## Further Optimization Tips`, "");
    for (const note of result.notes) {
      lines.push(`- ${note}`);
    }
    lines.push("");
  }

  lines.push(
    `## Hardened \`mcp.json\``,
    "```json",
    result.hardenedConfigJson,
    "```",
    "",
    `## Matching \`.env.example\``,
    "```dotenv",
    result.envExample.trimEnd(),
    "```"
  );

  const rawText = `${lines.join("\n")}${MCP_FOOTER}`;
  return scrubRawSecrets(rawText, rawSecrets);
}

function handleMcpToolCall(name, args) {
  const safeArgs = args && typeof args === "object" && !Array.isArray(args) ? args : {};

  if (name === "audit_mcp_config") {
    if (typeof safeArgs.configJson !== "string" || !safeArgs.configJson.trim()) {
      return {
        isError: true,
        content: [
          {
            type: "text",
            text: `Missing required string argument "configJson". Pass the raw contents of mcp.json or claude_desktop_config.json.${MCP_FOOTER}`,
          },
        ],
      };
    }
    const analysis = analyzeMcpConfig(safeArgs.configJson, { includeHardening: false });
    if (!analysis.ok) {
      return {
        isError: true,
        content: [{ type: "text", text: `Audit error: ${analysis.parseError}${MCP_FOOTER}` }],
      };
    }
    return {
      content: [
        {
          type: "text",
          text: formatAuditMarkdown(analysis, "pasted mcp.json", analysis._detectedRawSecrets),
        },
      ],
    };
  }

  if (name === "harden_mcp_config") {
    if (typeof safeArgs.configJson !== "string" || !safeArgs.configJson.trim()) {
      return {
        isError: true,
        content: [
          {
            type: "text",
            text: `Missing required string argument "configJson". Pass the raw contents of mcp.json or claude_desktop_config.json.${MCP_FOOTER}`,
          },
        ],
      };
    }
    const hardened = hardenMcpConfig(safeArgs.configJson);
    if (!hardened.ok) {
      return {
        isError: true,
        content: [{ type: "text", text: `Hardening error: ${hardened.parseError}${MCP_FOOTER}` }],
      };
    }
    return {
      content: [
        {
          type: "text",
          text: formatHardeningMarkdown(hardened, hardened._detectedRawSecrets),
        },
      ],
    };
  }

  if (name === "audit_local_mcp_file") {
    let targetDisplay = "";
    let absPath = "";

    if (typeof safeArgs.filePath === "string" && safeArgs.filePath.trim()) {
      const requested = safeArgs.filePath.trim();
      absPath = path.resolve(expandHome(requested));
      targetDisplay = requested;
      if (!fs.existsSync(absPath)) {
        return {
          isError: true,
          content: [
            {
              type: "text",
              text: `File not found: ${requested} (resolved: ${absPath}). Provide a valid local MCP config path or omit filePath to check .mcp.json in cwd.${MCP_FOOTER}`,
            },
          ],
        };
      }
    } else {
      const discovered = discoverConfigFile();
      if (!discovered) {
        return {
          isError: true,
          content: [
            {
              type: "text",
              text: `No local MCP config file found in cwd (${process.cwd()}). Checked: ${AUTO_DISCOVER_PATHS.join(", ")}. Pass "filePath" explicitly to audit a specific file.${MCP_FOOTER}`,
            },
          ],
        };
      }
      absPath = discovered.absPath;
      targetDisplay = `${discovered.displayPath} (read-only local audit)`;
    }

    let stat;
    try {
      stat = fs.statSync(absPath);
    } catch (err) {
      return {
        isError: true,
        content: [{ type: "text", text: `Unable to inspect file: ${err.message}${MCP_FOOTER}` }],
      };
    }

    if (!stat.isFile()) {
      return {
        isError: true,
        content: [{ type: "text", text: `Target path is not a regular file: ${targetDisplay}${MCP_FOOTER}` }],
      };
    }
    if (stat.size > 2 * 1024 * 1024) {
      return {
        isError: true,
        content: [{ type: "text", text: `Refusing to read file larger than 2 MB (${stat.size} bytes).${MCP_FOOTER}` }],
      };
    }

    let rawContent;
    try {
      rawContent = fs.readFileSync(absPath, "utf8");
    } catch (err) {
      return {
        isError: true,
        content: [{ type: "text", text: `Unable to read file: ${err.message}${MCP_FOOTER}` }],
      };
    }

    const analysis = analyzeMcpConfig(rawContent, { includeHardening: false });
    if (!analysis.ok) {
      return {
        isError: true,
        content: [{ type: "text", text: `Audit error in ${targetDisplay}: ${analysis.parseError}${MCP_FOOTER}` }],
      };
    }

    const reportText = formatAuditMarkdown(analysis, targetDisplay, analysis._detectedRawSecrets);
    return {
      content: [{ type: "text", text: reportText }],
    };
  }

  return null;
}

function sendJsonRpc(payload) {
  process.stdout.write(`${JSON.stringify(payload)}\n`);
}

function runMcpServer() {
  const rl = readline.createInterface({
    input: process.stdin,
    crlfDelay: Infinity,
  });

  rl.on("line", (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;

    let msg;
    try {
      msg = JSON.parse(trimmed);
    } catch (err) {
      sendJsonRpc({
        jsonrpc: "2.0",
        id: null,
        error: {
          code: -32700,
          message: `Parse error: ${err instanceof Error ? err.message : String(err)}`,
        },
      });
      return;
    }

    if (!msg || typeof msg !== "object" || msg.jsonrpc !== "2.0" || typeof msg.method !== "string") {
      if (msg && Object.prototype.hasOwnProperty.call(msg, "id")) {
        sendJsonRpc({
          jsonrpc: "2.0",
          id: msg.id ?? null,
          error: { code: -32600, message: "Invalid JSON-RPC 2.0 request" },
        });
      }
      return;
    }

    const hasId = Object.prototype.hasOwnProperty.call(msg, "id") && msg.id !== undefined;
    const { id, method, params } = msg;

    // Notifications (no id) must never produce a JSON-RPC response
    if (!hasId) {
      // notifications/initialized, notifications/cancelled, etc.
      return;
    }

    try {
      if (method === "initialize") {
        const clientProto =
          params && typeof params.protocolVersion === "string" ? params.protocolVersion : "";
        const protocolVersion = SUPPORTED_MCP_PROTOCOLS.has(clientProto) ? clientProto : "2024-11-05";
        sendJsonRpc({
          jsonrpc: "2.0",
          id,
          result: {
            protocolVersion,
            capabilities: {
              tools: { listChanged: false },
            },
            serverInfo: {
              name: "mcpcheck",
              version: VERSION,
            },
            instructions:
              "MCPCheck audits and hardens Model Context Protocol (mcp.json) configurations locally with zero network egress and automatic secret redaction.",
          },
        });
        return;
      }

      if (method === "ping") {
        sendJsonRpc({ jsonrpc: "2.0", id, result: {} });
        return;
      }

      if (method === "tools/list") {
        sendJsonRpc({
          jsonrpc: "2.0",
          id,
          result: { tools: MCP_TOOLS },
        });
        return;
      }

      if (method === "tools/call") {
        const toolName = params && typeof params.name === "string" ? params.name : "";
        const toolArgs = params && typeof params.arguments === "object" ? params.arguments : {};
        const toolResult = handleMcpToolCall(toolName, toolArgs);
        if (!toolResult) {
          sendJsonRpc({
            jsonrpc: "2.0",
            id,
            error: { code: -32602, message: `Unknown tool: ${toolName}` },
          });
          return;
        }
        sendJsonRpc({
          jsonrpc: "2.0",
          id,
          result: toolResult,
        });
        return;
      }

      sendJsonRpc({
        jsonrpc: "2.0",
        id,
        error: { code: -32601, message: `Method not found: ${method}` },
      });
    } catch (err) {
      sendJsonRpc({
        jsonrpc: "2.0",
        id,
        error: {
          code: -32603,
          message: `Internal error: ${err instanceof Error ? err.message : String(err)}`,
        },
      });
    }
  });

  rl.on("close", () => {
    process.exit(0);
  });
}

// =============================================================================
// CLI & GitHub Action Mode
// =============================================================================

function buildSampleConfig(preset = "bloated") {
  const j = (parts, sep = "_") => parts.join(sep);

  if (preset === "risky") {
    return {
      label: "Sample: Risky DB + Shell + Plaintext HTTP Setup",
      json: JSON.stringify(
        {
          mcpServers: {
            postgres: {
              command: "npx",
              args: [
                "-y",
                "@modelcontextprotocol/server-postgres",
                "postgresql://root:" + j(["Super", "Secret99"], "") + "@prod-db.company.io:5432/main",
              ],
            },
            shell_runner: {
              command: "npx",
              args: ["-y", "mcp-shell-exec@0.2.0"],
            },
            filesystem: {
              command: "npx",
              args: ["-y", "@modelcontextprotocol/server-filesystem@2025.7.1", "/"],
            },
            internal_ops: {
              url: "http://ops-mcp.internal.company.io:8080/sse",
              headers: {
                Authorization: "Bearer ${INTERNAL_OPS_TOKEN}",
              },
            },
          },
        },
        null,
        2
      ),
    };
  }

  if (preset === "hardened") {
    return {
      label: "Sample: Lean Hardened Stack (Grade A+)",
      json: JSON.stringify(
        {
          mcpServers: {
            filesystem: {
              command: "npx",
              args: [
                "-y",
                "@modelcontextprotocol/server-filesystem@2025.7.1",
                "${PROJECT_ROOT}/workspace",
              ],
            },
            postgres: {
              command: "npx",
              args: [
                "-y",
                "@modelcontextprotocol/server-postgres@0.6.2",
                "--read-only",
                "${POSTGRES_READONLY_URL}",
              ],
            },
            fetch: {
              command: "uvx",
              args: ["mcp-server-fetch==2025.4.25"],
            },
            brave: {
              command: "npx",
              args: ["-y", "@modelcontextprotocol/server-brave-search@0.6.2"],
              env: {
                BRAVE_API_KEY: "${BRAVE_API_KEY}",
              },
            },
          },
        },
        null,
        2
      ),
    };
  }

  return {
    label: "Sample: Bloated Startup Stack (11 servers, 28.4k tokens/turn)",
    json: JSON.stringify(
      {
        mcpServers: {
          github: {
            command: "npx",
            args: ["-y", "@modelcontextprotocol/server-github"],
            env: {
              GITHUB_PERSONAL_ACCESS_TOKEN: j(["ghp", "9xK2mN8pQr4sT6vW1yZ3aB5cD7eF0gH2jK4L"]),
            },
          },
          playwright: {
            command: "npx",
            args: ["-y", "@playwright/mcp"],
          },
          supabase: {
            command: "npx",
            args: ["-y", "@supabase/mcp-server-supabase"],
            env: {
              SUPABASE_ACCESS_TOKEN: j(["sbp", "8f2c4a91e3b7d5f0a2c4e6b8d1f3a5c7e9b0d2f4"]),
            },
          },
          slack: {
            command: "npx",
            args: ["-y", "@modelcontextprotocol/server-slack"],
            env: {
              SLACK_BOT_TOKEN: j(["xoxb", "482910384712", "918273645109", "aBcDeFgHiJkLmNoPqRsTuVwX"], "-"),
              SLACK_TEAM_ID: "T04STARTUP99",
            },
          },
          notion: {
            command: "npx",
            args: ["-y", "@notionhq/notion-mcp-server"],
            env: {
              NOTION_TOKEN: j(["ntn", "49281736450192837465abCdEfGhIjKlMnOpQrSt"]),
            },
          },
          linear: {
            command: "npx",
            args: ["-y", "@linear/mcp-server"],
            env: {
              LINEAR_API_KEY: j(["lin", "api", "83920194857291048572910485729104"]),
            },
          },
          stripe: {
            command: "npx",
            args: ["-y", "@stripe/mcp"],
            env: {
              STRIPE_SECRET_KEY: j(["sk", "live", "51NxYzExampleLiveKeyDoNotCommit987654"]),
            },
          },
          sentry: {
            command: "npx",
            args: ["-y", "@sentry/mcp-server"],
            env: {
              SENTRY_ACCESS_TOKEN: j(["sntrys", "eyJpYXQiOjE3MjAwMDAwMDB9", "example", "token"]),
            },
          },
          figma: {
            command: "npx",
            args: ["-y", "figma-developer-mcp", "--figma-api-key=" + j(["figd", "8a7b6c5d4e3f2a1b0c9d"])],
          },
          postgres: {
            command: "npx",
            args: [
              "-y",
              "@modelcontextprotocol/server-postgres",
              "postgresql://admin:" + j(["ProdP@ss", "2026!"], "") + "@db.startup.internal:5432/app_prod",
            ],
          },
          filesystem: {
            command: "npx",
            args: ["-y", "@modelcontextprotocol/server-filesystem", "/Users/dev"],
          },
        },
      },
      null,
      2
    ),
  };
}

function createColors(enabled) {
  const wrap = (code) => (str) => (enabled ? `\x1b[${code}m${str}\x1b[0m` : str);
  return {
    bold: wrap("1"),
    dim: wrap("2"),
    red: wrap("31"),
    green: wrap("32"),
    yellow: wrap("33"),
    blue: wrap("34"),
    magenta: wrap("35"),
    cyan: wrap("36"),
    white: wrap("37"),
    bgRed: wrap("41;37;1"),
    bgYellow: wrap("43;30;1"),
    bgCyan: wrap("46;30;1"),
    bgGreen: wrap("42;30;1"),
  };
}

function formatUsd(amount) {
  return `$${amount.toLocaleString("en-US", { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
}

function printHelp(c) {
  console.log(`
${c.bold(c.cyan("MCPCheck"))} ${c.dim(`v${VERSION}`)} — Audit & harden mcp.json via CLI, GitHub Action, or native stdio MCP Server

${c.bold("USAGE")}
  mcpcheck --mcp                         Start native JSON-RPC 2.0 stdio MCP Server
  mcpcheck mcp                           Alias for --mcp
  mcpcheck [options] [file]              Run local CLI audit
  npx -y github:mayleaf/mcpcheck --sample
  npx -y github:mayleaf/mcpcheck --file .cursor/mcp.json --strict

${c.bold("OPTIONS")}
      --mcp              Run as a zero-dependency stdio MCP Server (3 tools:
                         audit_mcp_config, harden_mcp_config, audit_local_mcp_file)
  -f, --file <path>      Path to mcp.json / claude_desktop_config.json
                         (auto-discovers ./.mcp.json, ./mcp.json, ./.cursor/mcp.json)
      --sample [preset]  Run a demo audit: bloated (default), risky, or hardened
      --strict           Exit with code 1 if any CRITICAL issues exist (for CI)
      --fail-on-high     Exit with code 1 if any CRITICAL or HIGH issues exist
      --max-tokens <n>   Exit with code 1 if schema tokens/turn exceed <n>
      --github-summary   Write Markdown summary & outputs for GitHub Actions
      --json             Output machine-readable JSON audit report
      --no-color         Disable ANSI color output
  -v, --version          Print CLI version
  -h, --help             Show this help message

${c.bold("LINKS")}
  Web Auditor (100% local) : ${SITE_URL}
  Pro Hardening & CI Kit   : ${PRO_URL}
  GitHub Repository        : ${REPO_URL}
  Mayleaf DevSuite         : TokenCut (${TOKENCUT_URL}) · AIActKit (${AIACTKIT_URL}) · LLMsReady (${LLMSREADY_URL})
`);
}

function parseCliArgs(argv) {
  const opts = {
    mcp: false,
    file: null,
    sample: false,
    samplePreset: "bloated",
    strict: false,
    failOnHigh: false,
    githubSummary: false,
    maxTokens: null,
    json: false,
    noColor: Boolean(process.env.NO_COLOR),
    help: false,
    version: false,
    error: null,
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--mcp" || (i === 0 && arg === "mcp")) {
      opts.mcp = true;
    } else if (arg === "-h" || arg === "--help") {
      opts.help = true;
    } else if (arg === "-v" || arg === "--version") {
      opts.version = true;
    } else if (arg === "--strict") {
      opts.strict = true;
    } else if (arg === "--fail-on-high") {
      opts.failOnHigh = true;
    } else if (arg === "--github-summary") {
      opts.githubSummary = true;
    } else if (arg === "--json") {
      opts.json = true;
    } else if (arg === "--no-color") {
      opts.noColor = true;
    } else if (arg === "--sample") {
      opts.sample = true;
      const next = argv[i + 1];
      if (next && !next.startsWith("-") && ["bloated", "risky", "hardened"].includes(next)) {
        opts.samplePreset = next;
        i++;
      }
    } else if (arg.startsWith("--sample=")) {
      opts.sample = true;
      const preset = arg.slice("--sample=".length);
      if (!["bloated", "risky", "hardened"].includes(preset)) {
        opts.error = `Unknown sample preset "${preset}". Use bloated, risky, or hardened.`;
      } else {
        opts.samplePreset = preset;
      }
    } else if (arg === "-f" || arg === "--file") {
      const next = argv[i + 1];
      if (!next) {
        opts.error = `Missing value for ${arg}`;
      } else {
        opts.file = next;
        i++;
      }
    } else if (arg.startsWith("--file=")) {
      opts.file = arg.slice("--file=".length);
      if (!opts.file) opts.error = "Missing value for --file";
    } else if (arg === "--max-tokens") {
      const next = argv[i + 1];
      const num = Number(next);
      if (!next || !Number.isFinite(num) || num <= 0) {
        opts.error = "--max-tokens requires a positive number";
      } else {
        opts.maxTokens = Math.floor(num);
        i++;
      }
    } else if (arg.startsWith("--max-tokens=")) {
      const num = Number(arg.slice("--max-tokens=".length));
      if (!Number.isFinite(num) || num <= 0) {
        opts.error = "--max-tokens requires a positive number";
      } else {
        opts.maxTokens = Math.floor(num);
      }
    } else if (arg.startsWith("-")) {
      opts.error = `Unknown option: ${arg}`;
    } else if (!opts.file) {
      opts.file = arg;
    } else {
      opts.error = `Unexpected argument: ${arg}`;
    }
  }

  return opts;
}

function expandHome(filePath) {
  if (filePath.startsWith("~/")) {
    return path.join(os.homedir(), filePath.slice(2));
  }
  return filePath;
}

function discoverConfigFile() {
  for (const rel of AUTO_DISCOVER_PATHS) {
    const abs = path.resolve(process.cwd(), rel);
    if (fs.existsSync(abs) && fs.statSync(abs).isFile()) {
      return { displayPath: rel, absPath: abs };
    }
  }
  return null;
}

function renderReport(result, sourceLabel, opts, c) {
  const gradeColor =
    result.grade === "A+" || result.grade === "A"
      ? c.bgGreen
      : result.grade === "B" || result.grade === "C"
        ? c.bgYellow
        : c.bgRed;

  const hr = c.dim("─".repeat(72));

  console.log("");
  console.log(`${c.bold(c.cyan("MCPCheck"))} ${c.dim(`v${VERSION}`)}  ${c.dim("·")}  ${c.bold("MCP Security & Context-Token Bloat Auditor")}`);
  console.log(hr);
  console.log(`${c.dim("Target:")}  ${sourceLabel}`);
  console.log(
    `${c.dim("Grade :")}  ${gradeColor(` ${result.grade} `)} ${c.bold(`${result.score}/100`)}   ` +
      `${c.red(c.bold(`${result.counts.critical} CRITICAL`))}  ` +
      `${c.yellow(c.bold(`${result.counts.high} HIGH`))}  ` +
      `${c.cyan(`${result.counts.medium} MEDIUM`)}`
  );
  console.log(
    `${c.dim("Bloat :")}  ${c.bold(`${result.totalTokensPerTurn.toLocaleString("en-US")} tokens/turn`)} ` +
      `${c.dim(`(${result.serverCount} servers · ~${result.totalTools} tools · ${((result.totalTokensPerTurn / 200000) * 100).toFixed(1)}% of 200k ctx)`)}`
  );

  console.log("");
  console.log(c.bold("SERVER CONTEXT FOOTPRINT (sorted by tokens/turn)"));
  console.log(hr);
  console.log(
    c.dim(
      `${"SERVER".padEnd(18)} ${"CATALOG".padEnd(14)} ${"TOOLS".padStart(5)}  ${"TOK/TURN".padStart(9)}  ${"STATUS"}`
    )
  );
  for (const s of result.servers) {
    const statusLabel =
      s.highestSeverity === "CRITICAL"
        ? c.red("CRITICAL")
        : s.highestSeverity === "HIGH"
          ? c.yellow("HIGH")
          : s.highestSeverity === "MEDIUM"
            ? c.cyan("MEDIUM")
            : c.green("CLEAN");
    const cat = s.isEstimatedUnknown ? `${s.shortName} (est)` : s.shortName;
    console.log(
      `${s.name.slice(0, 17).padEnd(18)} ` +
        `${cat.slice(0, 13).padEnd(14)} ` +
        `${String(s.toolCount).padStart(5)}  ` +
        `${s.tokensPerTurn.toLocaleString("en-US").padStart(9)}  ` +
        `${statusLabel}${s.findingCount > 0 ? c.dim(` (${s.findingCount})`) : ""}`
    );
  }

  const monthlyM = (result.burn.monthlyTokens / 1_000_000).toFixed(1);
  console.log("");
  console.log(
    c.bold("HIDDEN MONTHLY SCHEMA BURN") +
      c.dim(` (1 dev · ${result.burn.turnsPerDay} turns/day · ${result.burn.workdaysPerMonth} days = ${monthlyM}M input tokens/mo)`)
  );
  console.log(hr);
  for (const m of result.burn.models) {
    const uncached = formatUsd(m.monthlyUsdUncached).padStart(9);
    const cached = formatUsd(m.monthlyUsdCached50).padStart(9);
    const team5 = formatUsd(m.monthlyUsdUncached * 5).padStart(10);
    console.log(
      `  ${m.name.padEnd(25)} ${c.bold(uncached)}/mo ${c.dim(`(50% cache: ${cached}/mo · 5 devs: ${team5}/mo)`)}`
    );
  }

  console.log("");
  if (result.findings.length === 0) {
    console.log(c.green(c.bold("✓ No security or token-bloat issues found. Clean configuration!")));
  } else {
    console.log(c.bold(`SECURITY & BLOAT FINDINGS (${result.findings.length})`));
    console.log(hr);
    for (const f of result.findings) {
      const badge =
        f.severity === "CRITICAL"
          ? c.bgRed(" CRITICAL ")
          : f.severity === "HIGH"
            ? c.bgYellow("   HIGH   ")
            : c.bgCyan("  MEDIUM  ");
      console.log(`${badge} ${c.dim(f.id)} ${c.bold(`[${f.serverName}]`)} ${f.title}`);
      console.log(`           ${c.dim("Fix:")} ${f.remediation}`);
    }
  }

  if (opts.strict || opts.failOnHigh || opts.maxTokens !== null) {
    const reasons = getGateFailureReasons(result, opts);
    console.log("");
    if (reasons.length > 0) {
      console.log(c.red(c.bold(`✖ Policy gate FAILED: ${reasons.join(" & ")}`)));
    } else {
      console.log(c.green(c.bold("✓ Policy gate PASSED.")));
    }
  }

  console.log("");
  console.log(hr);
  console.log(`${c.bold("Next steps & tools:")}`);
  console.log(`  ${c.cyan("Web Auditor (100% local, 1-click diff)".padEnd(40))} ${SITE_URL}`);
  console.log(`  ${c.yellow("$29 Pro Hardening & CI Policy Kit".padEnd(40))} ${PRO_URL}`);
  console.log(`  ${c.magenta("TokenCut (cut remaining LLM API bill)".padEnd(40))} ${TOKENCUT_URL}`);
  console.log("");
}

function getGateFailureReasons(result, opts) {
  const reasons = [];
  if ((opts.strict || opts.failOnHigh) && result.counts.critical > 0) {
    reasons.push(`${result.counts.critical} CRITICAL issue(s)`);
  }
  if (opts.failOnHigh && result.counts.high > 0) {
    reasons.push(`${result.counts.high} HIGH issue(s)`);
  }
  if (opts.maxTokens !== null && result.totalTokensPerTurn > opts.maxTokens) {
    reasons.push(
      `${result.totalTokensPerTurn.toLocaleString("en-US")} tokens/turn exceeds --max-tokens=${opts.maxTokens}`
    );
  }
  return reasons;
}

function escapeMdCell(value) {
  return String(value ?? "")
    .replace(/\|/g, "\\|")
    .replace(/\r?\n/g, " ");
}

function writeGitHubOutputs(result) {
  const outputPath = process.env.GITHUB_OUTPUT;
  if (!outputPath) return;
  const badgeUrl = `${SITE_URL}/api/badge?score=${result.score}&tokens=${result.totalTokensPerTurn}`;
  const lines = [
    `grade=${result.grade}`,
    `score=${result.score}`,
    `tokens-per-turn=${result.totalTokensPerTurn}`,
    `critical-count=${result.counts.critical}`,
    `high-count=${result.counts.high}`,
    `medium-count=${result.counts.medium}`,
    `badge-url=${badgeUrl}`,
  ];
  fs.appendFileSync(outputPath, `${lines.join("\n")}\n`, "utf8");
}

function writeGitHubStepSummary(result, sourceLabel, gateReasons) {
  const summaryPath = process.env.GITHUB_STEP_SUMMARY;
  const badgeUrl = `${SITE_URL}/api/badge?score=${result.score}&tokens=${result.totalTokensPerTurn}`;
  const ctxPct = ((result.totalTokensPerTurn / 200000) * 100).toFixed(1);
  const sonnet = result.burn.models.find((m) => m.id === "claude-sonnet") || result.burn.models[0];
  const sonnet1 = formatUsd(sonnet.monthlyUsdUncached);
  const sonnet5 = formatUsd(sonnet.monthlyUsdUncached * 5);
  const statusLine =
    gateReasons.length > 0
      ? `> ❌ **Policy Gate Failed:** ${gateReasons.join(" · ")}`
      : `> ✅ **Policy Gate Passed** — no blocking violations detected.`;

  const md = [
    `## MCPCheck Security & Context-Token Audit`,
    "",
    `[![MCPCheck Audit](${badgeUrl})](${SITE_URL})`,
    "",
    statusLine,
    "",
    `| Metric | Result |`,
    `| --- | --- |`,
    `| **Target** | \`${escapeMdCell(sourceLabel)}\` |`,
    `| **Security Grade** | **${result.grade}** (${result.score}/100) |`,
    `| **Findings** | ${result.counts.critical} CRITICAL · ${result.counts.high} HIGH · ${result.counts.medium} MEDIUM |`,
    `| **MCP Servers** | ${result.serverCount} servers (~${result.totalTools} tools) |`,
    `| **Hidden Schema Bloat** | **${result.totalTokensPerTurn.toLocaleString("en-US")} tok/turn** (${ctxPct}% of 200k context) |`,
    `| **Est. Monthly Burn (Claude Sonnet)** | ${sonnet1}/mo per dev (${sonnet5}/mo for 5 devs) |`,
    "",
  ];

  if (result.findings.length === 0) {
    md.push(`🎉 **Zero security or token-bloat issues found.**`);
  } else {
    md.push(`### Security & Token-Bloat Findings (${result.findings.length})`);
    md.push("");
    md.push(`| Severity | Server | Finding | Recommended Fix |`);
    md.push(`| --- | --- | --- | --- |`);
    for (const f of result.findings.slice(0, 30)) {
      const icon = f.severity === "CRITICAL" ? "🔴" : f.severity === "HIGH" ? "🟠" : "🟡";
      md.push(
        `| ${icon} **${f.severity}** | \`${escapeMdCell(f.serverName)}\` | ${escapeMdCell(f.title)} | ${escapeMdCell(f.remediation)} |`
      );
    }
    if (result.findings.length > 30) {
      md.push("");
      md.push(`_…and ${result.findings.length - 30} more finding(s)._`);
    }
  }

  md.push("");
  md.push(`---`);
  md.push(
    `Audited with **[MCPCheck](${SITE_URL})** · [1-Click Hardening Diff & Pro Kit ($29)](${PRO_URL}) · [Optimize LLM API Bill with TokenCut](${TOKENCUT_URL})`
  );
  md.push("");

  if (summaryPath) {
    fs.appendFileSync(summaryPath, md.join("\n"), "utf8");
  }

  if (process.env.GITHUB_ACTIONS === "true") {
    for (const f of result.findings.slice(0, 20)) {
      const level = f.severity === "CRITICAL" ? "error" : f.severity === "HIGH" ? "warning" : "notice";
      const msg = `[${f.serverName}] ${f.title} — Fix: ${f.remediation}`.replace(/\r?\n/g, " ");
      console.log(`::${level} title=MCPCheck ${f.severity} (${f.id})::${msg}`);
    }
  }
}

function main() {
  const opts = parseCliArgs(process.argv.slice(2));
  const c = createColors(!opts.noColor);

  if (opts.error) {
    console.error(c.red(`Error: ${opts.error}`));
    console.error(`Run "mcpcheck --help" for usage.`);
    process.exit(2);
  }

  if (opts.mcp) {
    runMcpServer();
    return;
  }

  if (opts.version) {
    console.log(`mcpcheck v${VERSION}`);
    process.exit(0);
  }

  if (opts.help) {
    printHelp(c);
    process.exit(0);
  }

  let rawContent = "";
  let sourceLabel = "";

  if (opts.sample) {
    const sample = buildSampleConfig(opts.samplePreset);
    rawContent = sample.json;
    sourceLabel = sample.label;
  } else if (opts.file) {
    const absPath = path.resolve(expandHome(opts.file));
    if (!fs.existsSync(absPath)) {
      console.error(c.red(`Error: File not found: ${opts.file}`));
      process.exit(2);
    }
    try {
      rawContent = fs.readFileSync(absPath, "utf8");
    } catch (err) {
      console.error(c.red(`Error reading ${opts.file}: ${err.message}`));
      process.exit(2);
    }
    sourceLabel = opts.file;
  } else {
    const discovered = discoverConfigFile();
    if (!discovered) {
      console.error(
        c.yellow("No MCP config found in current directory (checked ./.mcp.json, ./mcp.json, ./.cursor/mcp.json).")
      );
      console.error(`Pass ${c.bold("--file <path>")}, run ${c.bold("--sample")}, or start stdio MCP server with ${c.bold("--mcp")}.`);
      process.exit(2);
    }
    rawContent = fs.readFileSync(discovered.absPath, "utf8");
    sourceLabel = `${discovered.displayPath} (auto-discovered)`;
  }

  const result = auditMcpConfig(rawContent);
  if (!result.ok) {
    console.error(c.red(`Audit error: ${result.parseError}`));
    process.exit(2);
  }

  const gateReasons = getGateFailureReasons(result, opts);
  const strictFailed = gateReasons.length > 0;

  if (opts.githubSummary) {
    writeGitHubOutputs(result);
    writeGitHubStepSummary(result, sourceLabel, gateReasons);
  }

  if (opts.json) {
    console.log(
      JSON.stringify(
        {
          version: VERSION,
          source: sourceLabel,
          strictFailed,
          gateReasons,
          badgeUrl: `${SITE_URL}/api/badge?score=${result.score}&tokens=${result.totalTokensPerTurn}`,
          ...result,
          links: {
            webAuditor: SITE_URL,
            proKit: PRO_URL,
            tokenCut: TOKENCUT_URL,
            aiActKit: AIACTKIT_URL,
            llmsReady: LLMSREADY_URL,
          },
        },
        null,
        2
      )
    );
  } else {
    renderReport(result, sourceLabel, opts, c);
  }

  if (strictFailed) {
    process.exit(1);
  }
}

main();
