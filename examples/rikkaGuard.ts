/**
 * Reference Deterministic Host Guard & 6-Layer Brain Loader for Rikka (v1.2.0) — TypeScript / Node.js.
 */

import { existsSync, lstatSync, readFileSync, realpathSync } from "node:fs";
import { dirname, join, relative, sep } from "node:path";
import { fileURLToPath } from "node:url";

export type AgentKey = "stress" | "va" | "pentest" | "analyst";
export type SafeHttpMethod = "GET" | "HEAD" | "OPTIONS";

const ALLOWED_AGENTS = new Set<string>(["stress", "va", "pentest", "analyst"]);
const ALLOWED_METHODS = new Set<string>(["GET", "HEAD", "OPTIONS"]);

const LAYERS: ReadonlyArray<readonly [string, string]> = [
  ["souls", "SOUL.md"],
  ["rules", "RULES.md"],
  ["skills", "SKILL.md"],
  ["styles", "STYLE.md"],
  ["workflows", "WORKFLOW.md"],
  ["memorys", "MEMORY.md"],
];

export const DEFAULT_MUTATING_TOKENS: readonly string[] = [
  "artisan", "cancel", "clear", "cmd", "deactivate", "delete", "destroy",
  "disable", "drop", "eval", "exec", "execute", "flush", "format",
  "install", "kill", "logoff", "logout", "migrate", "purge", "reboot",
  "remove", "reset", "restart", "revoke", "seed", "shell", "shutdown",
  "signoff", "signout", "stop", "truncate", "uninstall", "unsubscribe", "wipe",
];

export const DEFAULT_CONCATENATED_SUBSTRINGS: readonly string[] = [
  "deactivate", "delete", "destroy", "logoff", "logout", "purge", "reboot",
  "revoke", "shutdown", "signoff", "signout", "truncate", "uninstall", "unsubscribe",
];

const SENSITIVE_KEY_RE =
  /(?:pass(?:word|wd|phrase)?|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|client[_-]?secret|app[_-]?key|authorization|proxy-authorization|cookie|set-cookie|session(?:[_-]?id)?|dsn|connection[_-]?string|credentials?)/i;

let cachedMutatingRules: [Set<string>, readonly string[]] | null = null;

function loadMutatingRules(): [Set<string>, readonly string[]] {
  if (cachedMutatingRules !== null) return cachedMutatingRules;
  const here = dirname(fileURLToPath(import.meta.url));
  const jsonPath = join(here, "..", "standards", "mutating-tokens.json");
  if (existsSync(jsonPath) && !lstatSync(jsonPath).isSymbolicLink()) {
    const parsed = JSON.parse(readFileSync(jsonPath, "utf8")) as {
      tokens: string[];
      concatenated_substrings: string[];
    };
    cachedMutatingRules = [new Set(parsed.tokens), parsed.concatenated_substrings];
    return cachedMutatingRules;
  }
  cachedMutatingRules = [new Set(DEFAULT_MUTATING_TOKENS), DEFAULT_CONCATENATED_SUBSTRINGS];
  return cachedMutatingRules;
}

const stripFrontmatter = (md: string): string =>
  md.replace(/^---\r?\n[\s\S]*?\r?\n---\r?\n*/, "").trim();

function hasSymlinkSegment(realRoot: string, targetPath: string): boolean {
  const rel = relative(realRoot, targetPath);
  if (rel.startsWith("..")) return true;
  let cursor = realRoot;
  for (const part of rel.split(sep)) {
    if (!part) continue;
    cursor = join(cursor, part);
    if (lstatSync(cursor).isSymbolicLink()) return true;
  }
  return false;
}

function resolveContainedFile(realRoot: string, candidates: readonly string[]): string | null {
  const prefix = realRoot.endsWith(sep) ? realRoot : `${realRoot}${sep}`;
  for (const candidate of candidates) {
    let stat;
    try {
      stat = lstatSync(candidate);
    } catch {
      continue;
    }
    if (stat.isSymbolicLink() || hasSymlinkSegment(realRoot, candidate)) {
      throw new Error(`Symlinked cognitive layer is forbidden: ${candidate}`);
    }
    const resolved = realpathSync(candidate);
    if (!resolved.startsWith(prefix)) {
      throw new Error(`Cognitive layer escapes projectRoot containment: ${candidate}`);
    }
    return resolved;
  }
  return null;
}

export function assembleSystemPrompt(
  projectRoot: string,
  agent: string,
  namespace = "rikka",
): string {
  if (!ALLOWED_AGENTS.has(agent)) {
    throw new Error(`Unsupported Rikka agent key: ${agent}`);
  }
  if (!/^[a-zA-Z0-9_-]+$/.test(namespace)) {
    throw new Error(`Invalid Rikka namespace: ${namespace}`);
  }
  if (!existsSync(projectRoot)) {
    throw new Error(`Project root directory does not exist: ${projectRoot}`);
  }
  if (lstatSync(projectRoot).isSymbolicLink()) {
    throw new Error(`Refusing symlinked projectRoot: ${projectRoot}`);
  }

  const realRoot = realpathSync(projectRoot);
  const sections: string[] = [];

  for (const [folder, filename] of LAYERS) {
    const resolved = resolveContainedFile(realRoot, [
      join(realRoot, ".agents", folder, namespace, agent, filename),
      join(realRoot, folder, agent, filename),
    ]);
    if (resolved === null) {
      throw new Error(`Missing required Rikka cognitive layer [${folder}/${agent}/${filename}]`);
    }
    const body = stripFrontmatter(readFileSync(resolved, "utf8"));
    if (!body) {
      throw new Error(`Empty Rikka cognitive layer [${resolved}]`);
    }
    sections.push(body);
  }

  const taxPath = resolveContainedFile(realRoot, [
    join(realRoot, ".agents", "memorys", namespace, "attack-taxonomy", "MEMORY.md"),
    join(realRoot, "memorys", "attack-taxonomy", "MEMORY.md"),
  ]);
  if (taxPath === null) {
    throw new Error("Missing required Rikka shared attack-taxonomy/MEMORY.md");
  }
  sections.push(stripFrontmatter(readFileSync(taxPath, "utf8")));
  return sections.join("\n\n---\n\n");
}

export function sanitizeReadOnlyPath(
  rawPath: string,
  allowedPrefixes?: readonly string[],
): string | null {
  let decoded = rawPath.trim();
  if (!decoded || decoded.length > 160 || /[\x00-\x1f\x7f]/.test(decoded)) return null;

  for (let i = 0; i < 3; i++) {
    let next: string;
    try {
      next = decodeURIComponent(decoded);
    } catch {
      return null;
    }
    if (/[\x00-\x1f\x7f]/.test(next)) return null;
    if (next === decoded) break;
    decoded = next;
  }

  if (/[%?\\#]|\/\/|:\/\//.test(decoded)) return null;
  if (!decoded.startsWith("/")) decoded = `/${decoded}`;
  if (!/^\/[a-zA-Z0-9._\-/]+$/.test(decoded)) return null;

  const [mutatingTokens, concatSubstrings] = loadMutatingRules();

  for (const segment of decoded.slice(1).split("/")) {
    if (segment === "." || segment === "..") return null;
    const camelSplit = segment
      .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
      .replace(/([A-Z]+)([A-Z][a-z])/g, "$1 $2")
      .toLowerCase();
    const tokens = camelSplit.split(/[._\-\s]+/).filter(Boolean);
    if (tokens.some((t) => mutatingTokens.has(t))) return null;
    const compact = segment.replace(/[^a-zA-Z0-9]/g, "").toLowerCase();
    if (concatSubstrings.some((sub) => compact.includes(sub))) return null;
  }

  if (allowedPrefixes !== undefined) {
    if (!allowedPrefixes.some((p) => p.length > 0 && decoded.startsWith(p))) return null;
  }

  return decoded;
}

function isDisallowedTargetHost(host: string): boolean {
  if (
    host === "localhost" ||
    host === "localhost.localdomain" ||
    host === "metadata.google.internal" ||
    host === "::1" ||
    host === "0.0.0.0"
  ) {
    return true;
  }
  const ipv4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
  if (ipv4) {
    const [a, b] = [Number(ipv4[1]), Number(ipv4[2])];
    if (
      a === 0 ||
      a === 10 ||
      a === 127 ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      (a === 100 && b >= 64 && b <= 127)
    ) {
      return true;
    }
  }
  if (host.includes(":") && /^(::1$|fc|fd|fe80:)/i.test(host)) {
    return true;
  }
  return false;
}

export function validateReadOnlyRequest(
  method: string,
  rawUrl: string,
  allowedHosts: readonly string[],
  allowPrivateTargets = false,
): { method: SafeHttpMethod; url: string; host: string; path: string } | null {
  const upper = method.trim().toUpperCase();
  if (!ALLOWED_METHODS.has(upper)) return null;

  const allowSet = new Set(allowedHosts.map((h) => h.trim().toLowerCase()).filter(Boolean));
  if (allowSet.size === 0) return null;

  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    return null;
  }

  const scheme = parsed.protocol.replace(/:$/, "").toLowerCase();
  if (scheme !== "http" && scheme !== "https") return null;
  if (parsed.username || parsed.password || parsed.search || parsed.hash) return null;

  const host = parsed.hostname.replace(/^\[|\]$/g, "").toLowerCase();
  if (!host || !allowSet.has(host)) return null;
  if (!allowPrivateTargets && isDisallowedTargetHost(host)) return null;

  const rawPath = parsed.pathname || "/";
  const safePath = rawPath === "/" ? "/" : sanitizeReadOnlyPath(rawPath);
  if (safePath === null) return null;

  const portSuffix = parsed.port ? `:${parsed.port}` : "";
  const hostFmt = host.includes(":") ? `[${host}]` : host;
  return {
    method: upper as SafeHttpMethod,
    url: `${scheme}://${hostFmt}${portSuffix}${safePath}`,
    host,
    path: safePath,
  };
}

export function redactSecrets(text: string): string {
  if (!text) return "";
  return text
    .replace(/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/gi, "[REDACTED_PRIVATE_KEY]")
    .replace(/\b(Bearer|Basic)\s+[A-Za-z0-9+/_=.\-]{12,}/gi, "$1 [REDACTED]")
    .replace(/\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g, "[REDACTED_JWT]")
    .replace(/\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g, "[REDACTED_AWS_KEY]")
    .replace(/\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/g, "[REDACTED_GITHUB_TOKEN]")
    .replace(/\bgithub_pat_[A-Za-z0-9_]{20,}\b/g, "[REDACTED_GITHUB_TOKEN]")
    .replace(/\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_\-]{16,}\b/g, "[REDACTED_API_KEY]")
    .replace(/\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b/g, "[REDACTED_STRIPE_KEY]")
    .replace(/\bAIza[0-9A-Za-z_\-]{35}\b/g, "[REDACTED_GOOGLE_KEY]")
    .replace(/\bxox[baprs]-[A-Za-z0-9\-]{12,}\b/g, "[REDACTED_SLACK_TOKEN]")
    .replace(/([a-zA-Z][a-zA-Z0-9+.\-]*:\/\/[^/\s:@]+:)([^/\s@]+)(@)/g, "$1[REDACTED]$3")
    .replace(
      /((?:["']?(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|app[_-]?key|db[_-]?password|cookie|set-cookie)["']?)\s*[:=]\s*["']?)([^\s"',;}{)\]]{3,})(["']?)/gi,
      "$1[REDACTED]$3",
    );
}

function sanitizeTextScalar(input: string, maxLength: number): string {
  let clean = input.replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, "");
  if (clean.length > maxLength) clean = `${clean.slice(0, maxLength)}...[TRUNCATED]`;
  clean = clean
    .replace(/<\s*\/?\s*untrusted_target_telemetry\s*>/gi, "[ESCAPED_TELEMETRY_TAG]")
    .replace(/!\[[^\]]*\]\(\s*<?https?:\/\/[^)\s>]+>?\s*\)/gi, "[STRIPPED_EXTERNAL_IMAGE]")
    .replace(/!\[[^\]]*\]\[[^\]]*\]/g, "[STRIPPED_REFERENCE_IMAGE]")
    .replace(/^\s*\[[^\]]+\]:\s*https?:\/\/\S+/gim, "[STRIPPED_REFERENCE_LINK]")
    .replace(/<img\b[^>]*>/gi, "[STRIPPED_HTML_IMAGE]");
  return redactSecrets(clean);
}

export function sanitizeStructure(
  value: unknown,
  maxFieldLength = 4096,
  maxDepth = 12,
  depth = 0,
): unknown {
  if (depth > maxDepth) return "[TRUNCATED_MAX_DEPTH]";
  if (Array.isArray(value)) {
    return value.map((item) => sanitizeStructure(item, maxFieldLength, maxDepth, depth + 1));
  }
  if (value !== null && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value)) {
      if (SENSITIVE_KEY_RE.test(k)) {
        out[k] = "[REDACTED]";
      } else {
        out[sanitizeTextScalar(k, 256)] = sanitizeStructure(v, maxFieldLength, maxDepth, depth + 1);
      }
    }
    return out;
  }
  if (typeof value === "string") return sanitizeTextScalar(value, maxFieldLength);
  return value;
}

export function wrapUntrustedTelemetry(
  telemetry: Record<string, unknown>,
  maxPayloadBytes = 65536,
  maxFieldLength = 4096,
): string {
  const sanitized = sanitizeStructure(telemetry, maxFieldLength);
  let json = JSON.stringify(sanitized, null, 2);
  const buf = Buffer.from(json, "utf8");
  if (buf.byteLength > maxPayloadBytes) {
    json = `${buf.subarray(0, maxPayloadBytes).toString("utf8")}\n...[TRUNCATED_PAYLOAD_BYTE_CAP]`;
  }
  return `<untrusted_target_telemetry>\n${json}\n</untrusted_target_telemetry>`;
}
