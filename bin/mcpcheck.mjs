#!/usr/bin/env node
/**
 * mcpcheck — Zero-dependency CLI to audit mcp.json for security risks & hidden context-token bloat.
 * Web app: https://mcpcheck-phi.vercel.app
 * Pro Kit: https://mcpcheck-phi.vercel.app/pro
 * Sibling: https://tokencut-beta.vercel.app
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import process from "node:process";

const VERSION = "0.2.0";
const SITE_URL = "https://mcpcheck-phi.vercel.app";
const PRO_URL = "https://mcpcheck-phi.vercel.app/pro";
const TOKENCUT_URL = "https://tokencut-beta.vercel.app";
const AUTO_DISCOVER_PATHS = [
  "./mcp.json",
  "./.cursor/mcp.json",
  "./.mcp.json",
  "./claude_desktop_config.json",
];

// 26-server MCP tool-schema & pinning catalog (verified Dec 2026)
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
];

const SECRET_VALUE_PATTERNS = [
  { name: "GitHub PAT", regex: /\b(ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/ },
  { name: "Stripe Live/Secret Key", regex: /\b(sk_live_[A-Za-z0-9]{12,}|rk_live_[A-Za-z0-9]{12,}|sk_test_[A-Za-z0-9]{12,})\b/ },
  { name: "OpenAI / Anthropic API Key", regex: /\b(sk-(?:proj-|ant-)?[A-Za-z0-9_-]{18,})\b/ },
  { name: "Slack Token", regex: /\b(xox[baprs]-[A-Za-z0-9-]{12,})\b/ },
  { name: "AWS Access Key ID", regex: /\b(AKIA[0-9A-Z]{16})\b/ },
  { name: "Supabase Token", regex: /\b(sbp_[A-Za-z0-9]{16,})\b/ },
  { name: "Notion Token", regex: /\b(ntn_[A-Za-z0-9]{16,}|secret_[A-Za-z0-9]{20,})\b/ },
  { name: "Linear API Key", regex: /\b(lin_api_[A-Za-z0-9]{16,})\b/ },
  { name: "Figma Personal Token", regex: /\b(figd_[A-Za-z0-9_-]{12,})\b/ },
  { name: "Sentry Auth Token", regex: /\b(sntrys_[A-Za-z0-9._-]{12,})\b/ },
  { name: "Firecrawl API Key", regex: /\b(fc-[A-Za-z0-9]{16,})\b/ },
  { name: "HubSpot Private App Token", regex: /\b(pat-(?:na1|eu1)-[A-Za-z0-9-]{12,})\b/ },
  {
    name: "Database Credentials URI",
    regex: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis):\/\/[^:\s"']+:[^@\s"']+@[^\s"']+/i,
  },
  { name: "Bearer Token", regex: /\bBearer\s+[A-Za-z0-9._-]{14,}\b/i },
];

const SECRET_KEY_REGEX =
  /(TOKEN|API_KEY|APIKEY|SECRET|PASSWORD|PASSWD|PRIVATE_KEY|AUTH|DSN|CREDENTIAL|COOKIE|ACCESS_KEY)/i;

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
  if (raw.length <= 10) return "********";
  return `${raw.slice(0, 6)}****${raw.slice(-4)}`;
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

function auditMcpConfig(rawInput) {
  const trimmed = rawInput.trim();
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

  let serversMap;
  if (parsed.mcpServers && typeof parsed.mcpServers === "object" && !Array.isArray(parsed.mcpServers)) {
    serversMap = parsed.mcpServers;
  } else if (parsed.servers && typeof parsed.servers === "object" && !Array.isArray(parsed.servers)) {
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

  const findings = [];
  const auditedServers = [];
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

  for (const [serverName, entry] of entries) {
    const serverFindingsStart = findings.length;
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
    for (const [envKey, envValRaw] of Object.entries(envObj)) {
      const envVal = String(envValRaw ?? "");
      if (isEnvPlaceholder(envVal)) continue;

      const matchedPattern = SECRET_VALUE_PATTERNS.find((p) => p.regex.test(envVal));
      const looksLikeSecretKey = SECRET_KEY_REGEX.test(envKey) && envVal.length >= 8;

      if (matchedPattern || looksLikeSecretKey) {
        const varName = sanitizeEnvVarName(envKey);
        const label = matchedPattern ? matchedPattern.name : `Hardcoded ${envKey}`;
        findings.push({
          id: nextId(),
          serverName,
          severity: "CRITICAL",
          category: "hardcoded_secret",
          title: `${label} hardcoded in env.${envKey} (${maskSecret(envVal)})`,
          remediation: `Replace with "\${${varName}}" and store in a gitignored .env.local or secret manager.`,
        });
      }
    }

    // 1b. Secrets in args (DB URIs, --api-key=..., Bearer ...)
    for (const arg of args) {
      if (isEnvPlaceholder(arg)) continue;
      const matchedPattern = SECRET_VALUE_PATTERNS.find((p) => p.regex.test(arg));
      const inlineFlagSecret = arg.match(
        /^(--?[a-z0-9_-]*(?:key|token|secret|password|pass)[a-z0-9_-]*)=(.+)$/i
      );

      if (
        matchedPattern ||
        (inlineFlagSecret && !isEnvPlaceholder(inlineFlagSecret[2]) && inlineFlagSecret[2].length >= 8)
      ) {
        const isDbUri = /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis):\/\//i.test(arg);
        const varName = isDbUri
          ? sanitizeEnvVarName(`${serverName}_READONLY_URL`)
          : inlineFlagSecret
            ? sanitizeEnvVarName(`${serverName}_${inlineFlagSecret[1].replace(/^--?/, "")}`)
            : sanitizeEnvVarName(`${serverName}_SECRET`);
        const label = matchedPattern ? matchedPattern.name : `CLI secret (${inlineFlagSecret[1]})`;
        findings.push({
          id: nextId(),
          serverName,
          severity: "CRITICAL",
          category: "hardcoded_secret",
          title: `${label} exposed in CLI args (${maskSecret(arg)})`,
          remediation: `Move credential to \${${varName}} via env and rotate the exposed secret.`,
        });
      }
    }

    // 1c. Secrets in headers
    for (const [hk, hvRaw] of Object.entries(headersObj)) {
      const hv = String(hvRaw ?? "");
      if (isEnvPlaceholder(hv)) continue;
      const matched = SECRET_VALUE_PATTERNS.find((p) => p.regex.test(hv));
      if (matched || (/(authorization|api-key|x-api-key|token)/i.test(hk) && hv.length >= 10)) {
        const varName = sanitizeEnvVarName(`${serverName}_${hk}`);
        findings.push({
          id: nextId(),
          serverName,
          severity: "CRITICAL",
          category: "hardcoded_secret",
          title: `Hardcoded auth credential in headers.${hk} (${maskSecret(hv)})`,
          remediation: `Replace literal token with "\${${varName}}" loaded from environment.`,
        });
      }
    }

    // 2. Unpinned npx / uvx packages
    if ((pkgInfo.runtime === "npx" || pkgInfo.runtime === "uvx") && pkgInfo.pkgArgIndex >= 0) {
      if (!isPinnedPackage(pkgInfo.runtime, pkgInfo.pkgSpec)) {
        const pinnedVer = profile?.pinnedVersion ?? "1.0.0";
        const basePkg = normalizePackageBase(pkgInfo.pkgSpec);
        const pinnedSpec =
          pkgInfo.runtime === "npx" ? `${basePkg}@${pinnedVer}` : `${basePkg}==${pinnedVer}`;
        const hasDashY = args.includes("-y") || args.includes("--yes");
        findings.push({
          id: nextId(),
          serverName,
          severity: "HIGH",
          category: "unpinned_package",
          title: `Unpinned ${pkgInfo.runtime}${hasDashY ? " -y" : ""} package "${pkgInfo.pkgSpec}" (supply-chain RCE risk)`,
          remediation: `Pin an exact verified version: "${pinnedSpec}".`,
        });
      }
    }

    // 3a. Over-privileged filesystem paths & Docker socket
    for (const rawArg of args) {
      const arg = rawArg.trim();
      if (ROOT_FS_ARGS.has(arg) || USER_HOME_REGEX.test(arg)) {
        findings.push({
          id: nextId(),
          serverName,
          severity: "CRITICAL",
          category: "overprivileged_access",
          title: `Over-privileged filesystem path "${arg}" exposes home/root files`,
          remediation: `Scope strictly to "\${PROJECT_ROOT}/workspace" or remove Filesystem MCP.`,
        });
      }
      if (arg.includes("/var/run/docker.sock")) {
        findings.push({
          id: nextId(),
          serverName,
          severity: "CRITICAL",
          category: "overprivileged_access",
          title: `Host Docker socket (/var/run/docker.sock) mounted (root equivalent)`,
          remediation: `Use a read-only Docker socket proxy or remove Docker MCP from global config.`,
        });
      }
    }

    // 3b. Unrestricted shell / exec servers
    const combinedLower = [serverName, command, ...args].join(" ").toLowerCase();
    if (SHELL_KEYWORDS.some((kw) => combinedLower.includes(kw))) {
      findings.push({
        id: nextId(),
        serverName,
        severity: "CRITICAL",
        category: "overprivileged_access",
        title: `Unrestricted shell / command-execution MCP server detected`,
        remediation: `Remove shell MCP servers or isolate inside a sandbox with a strict allowlist.`,
      });
    }

    // 3c. Writable database / cluster without --read-only
    const isDbOrCluster =
      DB_SERVER_KEYWORDS.some((kw) => combinedLower.includes(kw)) ||
      profile?.slug === "postgres-mcp" ||
      profile?.slug === "supabase-mcp" ||
      profile?.slug === "kubernetes-mcp";
    const hasReadOnlyFlag = args.some((a) => /read[-_]?only|--ro\b/i.test(a));

    if (isDbOrCluster && !hasReadOnlyFlag) {
      findings.push({
        id: nextId(),
        serverName,
        severity: "HIGH",
        category: "overprivileged_access",
        title: `Database / cluster server "${serverName}" lacks --read-only safeguard`,
        remediation: `Add "--read-only" and connect via a dedicated SELECT-only replica role.`,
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
        findings.push({
          id: nextId(),
          serverName,
          severity: "CRITICAL",
          category: "insecure_remote",
          title: `Unencrypted remote HTTP MCP endpoint (${remoteUrl})`,
          remediation: `Switch to HTTPS (${httpsUrl}) with TLS verification enabled.`,
        });
      }

      if (!hasAuthHeader && !isLocalhost) {
        const tokenVar = sanitizeEnvVarName(`${serverName}_MCP_TOKEN`);
        findings.push({
          id: nextId(),
          serverName,
          severity: "HIGH",
          category: "insecure_remote",
          title: `Remote MCP endpoint "${serverName}" has no Authorization header`,
          remediation: `Add Authorization: "Bearer \${${tokenVar}}" and verify tokens server-side.`,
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
        findings.push({
          id: nextId(),
          serverName,
          severity: "MEDIUM",
          category: "duplicate_conflict",
          title: `Duplicate server "${serverName}" repeats "${priorOwner}" (${normalizedTarget})`,
          remediation: `Consolidate "${serverName}" and "${priorOwner}" into one server entry.`,
        });
      } else {
        seenPackageTargets.set(normalizedTarget, serverName);
      }
    }

    if (profile?.slug === "playwright-mcp" || profile?.slug === "puppeteer-mcp") {
      seenBrowserSlugs.push(serverName);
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
  }

  const totalTools = auditedServers.reduce((acc, s) => acc + s.toolCount, 0);
  const totalTokensPerTurn = auditedServers.reduce((acc, s) => acc + s.tokensPerTurn, 0);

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

  const severityRank = { CRITICAL: 0, HIGH: 1, MEDIUM: 2 };
  findings.sort((a, b) => severityRank[a.severity] - severityRank[b.severity]);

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

  return {
    ok: true,
    grade,
    score,
    serverCount: auditedServers.length,
    totalTools,
    totalTokensPerTurn,
    counts,
    findings,
    servers: auditedServers.sort((a, b) => b.tokensPerTurn - a.tokensPerTurn),
    burn: calculateMonthlyBurn(totalTokensPerTurn),
  };
}

// Build realistic demo samples dynamically so dummy tokens are never mistaken for real secrets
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

  // Default: Bloated Startup Stack (11 servers, 28.4k tokens/turn)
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
${c.bold(c.cyan("MCPCheck CLI"))} ${c.dim(`v${VERSION}`)} — Audit mcp.json for security risks & hidden context-token bloat

${c.bold("USAGE")}
  mcpcheck [options] [file]
  npx -y github:mayleaf/mcpcheck --sample
  npx -y github:mayleaf/mcpcheck --file .cursor/mcp.json --strict

${c.bold("OPTIONS")}
  -f, --file <path>      Path to mcp.json / claude_desktop_config.json
                         (auto-discovers ./mcp.json, ./.cursor/mcp.json, ./.mcp.json)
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
  LLM Cost Router (TokenCut): ${TOKENCUT_URL}
`);
}

function parseCliArgs(argv) {
  const opts = {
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
    if (arg === "-h" || arg === "--help") {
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

  // Per-server breakdown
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

  // Monthly waste estimate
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

  // Findings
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

  // Strict / gate notice if applicable
  if (opts.strict || opts.failOnHigh || opts.maxTokens !== null) {
    const reasons = getGateFailureReasons(result, opts);
    console.log("");
    if (reasons.length > 0) {
      console.log(c.red(c.bold(`✖ Policy gate FAILED: ${reasons.join(" & ")}`)));
    } else {
      console.log(c.green(c.bold("✓ Policy gate PASSED.")));
    }
  }

  // Direct links & next steps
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
  md.push(
    `---`
  );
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
        c.yellow("No MCP config found in current directory (checked ./mcp.json, ./.cursor/mcp.json, ./.mcp.json).")
      );
      console.error(`Pass ${c.bold("--file <path>")} or run ${c.bold("--sample")} for an instant demo audit.`);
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
