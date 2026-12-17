/**
 * Reference Deterministic Host Guard, 6-Layer Brain Loader, Posture Engine, Scope Gate, 4D Maturity Evaluator & Secure HTTP Transport for Rikka (v1.5.1) — TypeScript / Node.js.
 */

import { createHash } from "node:crypto";
import { lookup } from "node:dns/promises";
import { existsSync, lstatSync, readFileSync, realpathSync } from "node:fs";
import http from "node:http";
import https from "node:https";
import { isIP } from "node:net";
import { dirname, join, relative, sep } from "node:path";
import { fileURLToPath } from "node:url";

export const POLICY_VERSION = "1.5.1";

export type AgentKey = "stress" | "va" | "pentest" | "analyst";
export type SafeHttpMethod = "GET" | "HEAD" | "OPTIONS";
export type CheckStatus = "pass" | "fail" | "not_applicable" | "not_tested";

const ALLOWED_AGENTS = new Set<string>(["stress", "va", "pentest", "analyst"]);
const ALLOWED_METHODS = new Set<string>(["GET", "HEAD", "OPTIONS"]);

const DOMAIN_WEIGHTS: ReadonlyArray<readonly [string, number]> = [
  ["transport_crypto", 20],
  ["http_headers_cookies", 15],
  ["authentication_access", 20],
  ["exposure_supply_chain", 20],
  ["perimeter_waf_input", 15],
  ["capacity_resilience", 10],
];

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

const HEADER_NAME_RE = /^[A-Za-z0-9!#$%&'*+\-.^_`|~]+$/;
const HEADER_BAD_VAL_RE = /[\r\n\x00]/;

const SAFE_AUDIT_META_KEYS = new Set<string>([
  "cookie_flags", "cookies_flags", "session_id_rotated", "session_rotated",
  "csrf_token_present", "xsrf_token_present", "token_count", "max_tokens",
  "prompt_tokens", "completion_tokens", "total_tokens", "input_tokens",
  "output_tokens", "session_timeout", "session_ttl", "session_lifetime",
  "password_policy", "password_min_length", "key_size", "key_bits",
  "public_key", "public_key_alg", "api_key_required", "token_type",
  "auth_type", "cookie_count",
]);

const SAFE_META_SUFFIXES: readonly string[] = [
  "_present", "_rotated", "_enabled", "_required", "_valid", "_verified",
  "_configured", "_enforced", "_count", "_length", "_policy", "_flags",
  "_ttl", "_timeout", "_lifetime", "_alg", "_algorithm", "_type",
  "_size", "_bits", "_header_name",
];

const SAFE_BOOL_PREFIXES: readonly string[] = [
  "has_", "is_", "require_", "requires_", "use_", "uses_", "allow_", "supports_",
];

const SENSITIVE_EXACT_KEYS = new Set<string>([
  "token", "tokens", "cookie", "cookies", "session", "sessions",
  "authorization", "proxy_authorization", "set_cookie", "dsn",
  "connection_string", "credential", "credentials", "secret", "secrets",
  "password", "passwd", "passphrase", "pwd", "apikey", "api_key",
  "access_key", "private_key", "client_secret", "app_key", "session_id",
  "auth_header", "bearer",
]);

const SENSITIVE_LAST_TOKENS = new Set<string>([
  "password", "passwd", "passphrase", "pwd", "secret", "secrets",
  "token", "tokens", "credential", "credentials", "cookie", "cookies",
  "dsn", "authorization", "apikey", "passcode", "pin",
]);

const SENSITIVE_LAST_PAIRS = new Set<string>([
  "api_key", "access_key", "private_key", "app_key", "signing_key",
  "encryption_key", "master_key", "secret_key", "auth_key", "session_id",
  "connection_string", "set_cookie", "proxy_authorization",
]);

function normalizeKeySnake(key: string): string {
  return key
    .trim()
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .replace(/([A-Z]+)([A-Z][a-z])/g, "$1_$2")
    .replace(/[^a-zA-Z0-9]+/g, "_")
    .replace(/^_+|_+$/g, "")
    .toLowerCase();
}

export function isSensitiveKey(key: string): boolean {
  const norm = normalizeKeySnake(key);
  if (!norm || SAFE_AUDIT_META_KEYS.has(norm)) return false;
  if (SAFE_META_SUFFIXES.some((sfx) => norm.endsWith(sfx))) return false;
  if (SENSITIVE_EXACT_KEYS.has(norm)) return true;
  const parts = norm.split("_").filter(Boolean);
  if (parts.length === 0) return false;
  if (SENSITIVE_LAST_TOKENS.has(parts[parts.length - 1])) return true;
  if (parts.length >= 2 && SENSITIVE_LAST_PAIRS.has(`${parts[parts.length - 2]}_${parts[parts.length - 1]}`)) {
    return true;
  }
  return false;
}

function shouldRedactSensitiveEntry(key: string, value: unknown): boolean {
  if (value === null || value === undefined || !isSensitiveKey(key)) return false;
  if (typeof value === "boolean") {
    const norm = normalizeKeySnake(key);
    return !SAFE_BOOL_PREFIXES.some((pfx) => norm.startsWith(pfx));
  }
  return true;
}

export function validateRequestHeaders(headers?: Record<string, string>): Record<string, string> | null {
  const clean: Record<string, string> = {};
  for (const [hk, hv] of Object.entries(headers ?? {})) {
    if (typeof hk !== "string" || typeof hv !== "string") return null;
    if (!HEADER_NAME_RE.test(hk) || HEADER_BAD_VAL_RE.test(hv)) return null;
    if (hk.toLowerCase() !== "host") clean[hk] = hv;
  }
  return clean;
}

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
  if (!ALLOWED_AGENTS.has(agent)) throw new Error(`Unsupported Rikka agent key: ${agent}`);
  if (!/^[a-zA-Z0-9_-]+$/.test(namespace)) throw new Error(`Invalid Rikka namespace: ${namespace}`);
  if (!existsSync(projectRoot)) throw new Error(`Project root directory does not exist: ${projectRoot}`);
  if (lstatSync(projectRoot).isSymbolicLink()) throw new Error(`Refusing symlinked projectRoot: ${projectRoot}`);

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
    if (!body) throw new Error(`Empty Rikka cognitive layer [${resolved}]`);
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
  if (!/^\/[a-zA-Z0-9._\-~/]+$/.test(decoded)) return null;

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
    if (!allowedPrefixes.some((p) => {
      if (p.length === 0) return false;
      const base = p.replace(/\/+$/, "");
      return base === "" || decoded === base || decoded.startsWith(`${base}/`);
    })) return null;
  }

  return decoded;
}

function isNonGlobalIpv4Bytes(a: number, b: number, c: number, d: number): boolean {
  if ([a, b, c, d].some((n) => Number.isNaN(n) || n < 0 || n > 255)) return true;
  return (
    a === 0 ||
    a === 10 ||
    a === 127 ||
    (a === 100 && b >= 64 && b <= 127) ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 0 && (c === 0 || c === 2)) ||
    (a === 192 && b === 88 && c === 99) ||
    (a === 192 && b === 168) ||
    (a === 198 && (b === 18 || b === 19)) ||
    (a === 198 && b === 51 && c === 100) ||
    (a === 203 && b === 0 && c === 113) ||
    a >= 224
  );
}

function expandIpv6ToBytes(ip: string): number[] | null {
  let working = ip.toLowerCase();
  const v4Suffix = /^(.*:)(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/.exec(working);
  if (v4Suffix) {
    const octets = v4Suffix[2].split(".").map(Number);
    if (octets.some((o) => o < 0 || o > 255)) return null;
    const hi = ((octets[0] << 8) | octets[1]).toString(16);
    const lo = ((octets[2] << 8) | octets[3]).toString(16);
    working = `${v4Suffix[1]}${hi}:${lo}`;
  }
  const halves = working.split("::");
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(":") : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  const missing = halves.length === 2 ? 8 - (left.length + right.length) : 0;
  if ((halves.length === 1 && left.length !== 8) || missing < 0) return null;
  const groups = [...left, ...Array<string>(missing).fill("0"), ...right];
  if (groups.length !== 8) return null;
  const bytes: number[] = [];
  for (const g of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
    const val = parseInt(g, 16);
    bytes.push((val >> 8) & 0xff, val & 0xff);
  }
  return bytes;
}

export function isNonGlobalIp(ip: string): boolean {
  const family = isIP(ip);
  if (family === 4) {
    const p = ip.split(".").map(Number);
    return isNonGlobalIpv4Bytes(p[0], p[1], p[2], p[3]);
  }
  if (family === 6) {
    const bytes = expandIpv6ToBytes(ip);
    if (!bytes) return true;
    const prefixZeros = bytes.slice(0, 10).every((x) => x === 0);
    if (
      prefixZeros &&
      ((bytes[10] === 0xff && bytes[11] === 0xff) ||
        (bytes[10] === 0 &&
          bytes[11] === 0 &&
          !(bytes[12] === 0 && bytes[13] === 0 && bytes[14] === 0 && (bytes[15] === 0 || bytes[15] === 1))))
    ) {
      return isNonGlobalIpv4Bytes(bytes[12], bytes[13], bytes[14], bytes[15]);
    }
    if (bytes.slice(0, 15).every((x) => x === 0) && (bytes[15] === 0 || bytes[15] === 1)) return true;
    if ((bytes[0] & 0xfe) === 0xfc || (bytes[0] === 0xfe && (bytes[1] & 0xc0) === 0x80) || bytes[0] === 0xff) {
      return true;
    }
    if (bytes[0] === 0x20 && bytes[1] === 0x01 && bytes[2] === 0x0d && bytes[3] === 0xb8) return true;
    if (bytes[0] === 0x01 && bytes[1] === 0x00 && bytes.slice(2, 8).every((x) => x === 0)) return true;
    // 64:ff9b::/96 (RFC 6052 well-known NAT64) and 64:ff9b:1::/48 (RFC 8215 local-use NAT64)
    if (
      bytes[0] === 0x00 &&
      bytes[1] === 0x64 &&
      bytes[2] === 0xff &&
      bytes[3] === 0x9b &&
      ((bytes.slice(4, 12).every((x) => x === 0)) || (bytes[4] === 0x00 && bytes[5] === 0x01))
    ) {
      return true;
    }
    if (
      (bytes[0] === 0x20 && bytes[1] === 0x01 && bytes[2] < 0x02) ||
      (bytes[0] === 0x20 && bytes[1] === 0x02) ||
      (bytes[0] === 0x3f && bytes[1] === 0xff && (bytes[2] & 0xf0) === 0) ||
      (bytes[0] === 0x5f && bytes[1] === 0x00) ||
      (bytes[0] === 0xfe && (bytes[1] & 0xc0) === 0xc0)
    ) {
      return true;
    }
    return false;
  }
  return true;
}

function isDisallowedTargetHost(rawHost: string): boolean {
  if (
    rawHost === "localhost" ||
    rawHost === "localhost.localdomain" ||
    rawHost === "metadata.google.internal"
  ) {
    return true;
  }
  if (/^(?:0x[0-9a-f]+|[0-9]+)$/i.test(rawHost)) return true;
  if (!rawHost.includes(":") && /^[0-9.xXa-fA-F]+$/.test(rawHost)) {
    if (!/^(?:0|[1-9][0-9]{0,2})(?:\.(?:0|[1-9][0-9]{0,2})){3}$/.test(rawHost)) return true;
  }
  if (isIP(rawHost) !== 0) return isNonGlobalIp(rawHost);
  return false;
}

export function validateReadOnlyRequest(
  method: string,
  rawUrl: string,
  allowedHosts: readonly string[],
  allowPrivateTargets = false,
  allowedPorts: readonly number[] = [80, 443],
): {
  method: SafeHttpMethod;
  url: string;
  host: string;
  port: number;
  path: string;
  follow_redirects: false;
  pinned_ips: string[];
} | null {
  const upper = method.trim().toUpperCase();
  if (!ALLOWED_METHODS.has(upper)) return null;

  const allowSet = new Set(allowedHosts.map((h) => h.trim().replace(/^\[|\]$/g, "").toLowerCase()).filter(Boolean));
  const portSet = new Set(allowedPorts);
  if (allowSet.size === 0 || portSet.size === 0) return null;

  // Reject raw obfuscated authority host before URL() canonicalizes octal/hex/decimal into dotted IPv4
  const authMatch = /^[a-zA-Z][a-zA-Z0-9+.\-]*:\/\/([^/?#]+)/.exec(rawUrl.trim());
  if (!authMatch) return null;
  const rawAuth = authMatch[1];
  if (rawAuth.includes("@")) return null;
  const rawAuthorityHost = rawAuth.startsWith("[")
    ? rawAuth.slice(1, rawAuth.indexOf("]")).toLowerCase()
    : rawAuth.split(":")[0].toLowerCase();
  if (!allowPrivateTargets && isDisallowedTargetHost(rawAuthorityHost)) return null;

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
  if (!host || (!allowSet.has(host) && !allowSet.has(rawAuthorityHost))) return null;
  if (!allowPrivateTargets && isDisallowedTargetHost(host)) return null;

  const defaultPort = scheme === "https" ? 443 : 80;
  const effectivePort = parsed.port ? Number(parsed.port) : defaultPort;
  if (!portSet.has(effectivePort)) return null;

  const rawPath = parsed.pathname || "/";
  const safePath = rawPath === "/" ? "/" : sanitizeReadOnlyPath(rawPath);
  if (safePath === null) return null;

  const portSuffix = effectivePort !== defaultPort ? `:${effectivePort}` : "";
  const hostFmt = host.includes(":") ? `[${host}]` : host;
  return {
    method: upper as SafeHttpMethod,
    url: `${scheme}://${hostFmt}${portSuffix}${safePath}`,
    host,
    port: effectivePort,
    path: safePath,
    follow_redirects: false,
    pinned_ips: [],
  };
}

export async function validateAndResolveReadOnlyRequest(
  method: string,
  rawUrl: string,
  allowedHosts: readonly string[],
  allowPrivateTargets = false,
  allowedPorts: readonly number[] = [80, 443],
  resolver?: (host: string) => Promise<string[]>,
): Promise<ReturnType<typeof validateReadOnlyRequest>> {
  const base = validateReadOnlyRequest(method, rawUrl, allowedHosts, allowPrivateTargets, allowedPorts);
  if (!base) return null;
  const addresses: string[] = resolver
    ? await resolver(base.host).catch(() => [])
    : (await lookup(base.host, { all: true }).catch(() => [])).map((rec) => rec.address);
  if (addresses.length === 0) return null;
  const pinned: string[] = [];
  for (const rawAddr of addresses) {
    const addr = String(rawAddr).split("%")[0];
    if (!addr || (!allowPrivateTargets && isNonGlobalIp(addr))) return null;
    if (!pinned.includes(addr)) pinned.push(addr);
  }
  return { ...base, pinned_ips: pinned };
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
  let clean = input.replace(
    /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff\u{e0000}-\u{e007f}]/gu,
    "",
  );
  const codepoints = Array.from(clean);
  if (codepoints.length > maxLength) clean = `${codepoints.slice(0, maxLength).join("")}...[TRUNCATED]`;
  clean = clean
    .replace(/<\s*\/?\s*untrusted_target_telemetry\b[^>]*>/gi, "[ESCAPED_TELEMETRY_TAG]")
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
  maxArrayItems = 50,
  maxObjectKeys = 60,
): unknown {
  if (depth > maxDepth) return "[TRUNCATED_MAX_DEPTH]";
  if (Array.isArray(value)) {
    const out = value
      .slice(0, maxArrayItems)
      .map((item) => sanitizeStructure(item, maxFieldLength, maxDepth, depth + 1, maxArrayItems, maxObjectKeys));
    if (value.length > maxArrayItems) out.push("...[TRUNCATED_ARRAY_ITEMS]");
    return out;
  }
  if (value !== null && typeof value === "object") {
    const out: Record<string, unknown> = {};
    const entries = Object.entries(value);
    for (let i = 0; i < entries.length; i++) {
      if (i >= maxObjectKeys) {
        out._truncated_keys = true;
        break;
      }
      const [k, v] = entries[i];
      if (shouldRedactSensitiveEntry(k, v)) {
        out[k] = "[REDACTED]";
      } else {
        out[sanitizeTextScalar(k, 256)] = sanitizeStructure(
          v,
          maxFieldLength,
          maxDepth,
          depth + 1,
          maxArrayItems,
          maxObjectKeys,
        );
      }
    }
    return out;
  }
  if (typeof value === "string") return sanitizeTextScalar(value, maxFieldLength);
  return value;
}

function utf8SafeByteSlice(text: string, maxBytes: number): string {
  let out = "";
  let used = 0;
  for (const ch of text) {
    const b = Buffer.byteLength(ch, "utf8");
    if (used + b > maxBytes) break;
    out += ch;
    used += b;
  }
  return out;
}

export function wrapUntrustedTelemetry(
  telemetry: Record<string, unknown>,
  maxPayloadBytes = 65536,
  maxFieldLength = 4096,
  sessionNonce?: string,
): string {
  let tagName = "untrusted_target_telemetry";
  if (sessionNonce !== undefined) {
    if (!/^[a-zA-Z0-9_-]{4,64}$/.test(sessionNonce)) {
      throw new Error("Invalid sessionNonce format");
    }
    tagName = `${tagName}_${sessionNonce}`;
  }

  const sanitized = sanitizeStructure(telemetry, maxFieldLength);
  let json = JSON.stringify(sanitized, null, 2);
  const origBytes = Buffer.byteLength(json, "utf8");
  if (origBytes > maxPayloadBytes) {
    const compact = JSON.stringify(sanitized);
    if (Buffer.byteLength(compact, "utf8") <= maxPayloadBytes) {
      json = compact;
    } else {
      let budget = Math.max(16, maxPayloadBytes - 140);
      while (true) {
        const candidate = JSON.stringify({
          _truncated: true,
          original_bytes: origBytes,
          max_payload_bytes: maxPayloadBytes,
          preview: utf8SafeByteSlice(compact, budget),
        });
        const candLen = Buffer.byteLength(candidate, "utf8");
        if (candLen <= maxPayloadBytes || budget <= 0) {
          json = candidate;
          break;
        }
        const overshoot = candLen - maxPayloadBytes;
        budget = Math.max(0, budget - Math.max(16, overshoot));
      }
    }
  }
  return `<${tagName}>\n${json}\n</${tagName}>`;
}

function scoreToGrade(score: number): "A+" | "A" | "B" | "C" | "D" | "F" {
  if (score >= 95.0) return "A+";
  if (score >= 88.0) return "A";
  if (score >= 78.0) return "B";
  if (score >= 65.0) return "C";
  if (score >= 50.0) return "D";
  return "F";
}

export type PostureFinding = {
  severity?: string;
  confidence?: string;
  verified?: boolean;
  kev?: boolean;
  tags?: readonly string[];
};

/** Derive Hard-Cap flags deterministically from verified findings (never from LLM-provided booleans). */
export function derivePostureFlags(findings: readonly PostureFinding[] = []): Record<string, boolean> {
  const flags: Record<string, boolean> = {
    unpatched_kev_high_confidence: false,
    verified_critical_high_confidence: false,
    public_oob_mgmt_or_db: false,
    verified_high_high_confidence: false,
    client_secret_or_writable_upload: false,
  };
  let verifiedMedium = 0;
  for (const f of findings) {
    if (f.verified !== true) continue;
    const severity = String(f.severity ?? "").toLowerCase();
    const highConf = String(f.confidence ?? "").toLowerCase() === "high";
    const tags = new Set((f.tags ?? []).map(String));
    if (highConf && (f.kev === true || tags.has("unpatched_kev"))) flags.unpatched_kev_high_confidence = true;
    if (highConf && (severity === "critical" || tags.has("exposed_sensitive_artifact"))) {
      flags.verified_critical_high_confidence = true;
    }
    if (tags.has("public_oob_mgmt") || tags.has("public_database")) flags.public_oob_mgmt_or_db = true;
    if (highConf && severity === "high") flags.verified_high_high_confidence = true;
    if (tags.has("client_bundle_secret") || tags.has("writable_upload")) {
      flags.client_secret_or_writable_upload = true;
    }
    if (severity === "medium") verifiedMedium += 1;
  }
  if (verifiedMedium >= 2) flags.client_secret_or_writable_upload = true;
  return flags;
}

/**
 * Evidence-based posture score. Domains without pass/fail evidence are "unassessed", never full credit.
 * `not_applicable` leaves the denominator; `not_tested` stays in it with zero credit.
 * `null` for capacity_resilience means out of scope.
 */
export function calculatePostureScore(
  domainChecks: Record<string, readonly CheckStatus[] | null | undefined>,
  rootReachable = true,
  flags: Record<string, boolean | undefined> = {},
  findings: readonly PostureFinding[] = [],
): {
  policy_version: string;
  overall_score: number | null;
  grade: "A+" | "A" | "B" | "C" | "D" | "F" | "UNASSESSED";
  coverage: number;
  domains: Record<string, number | null>;
  unassessed_domains: string[];
  out_of_scope_domains: string[];
  triggered_hard_caps: Array<{ cap_id: string; max_score: number; reason: string }>;
} {
  const active = derivePostureFlags(findings);
  for (const [k, v] of Object.entries(flags)) active[k] = Boolean(active[k]) || Boolean(v);

  const domainsOut: Record<string, number | null> = {};
  const unassessed: string[] = [];
  const outOfScope: string[] = [];
  let earned = 0;
  let activeMax = 0;
  let assessedMax = 0;

  for (const [domainId, maxPts] of DOMAIN_WEIGHTS) {
    if (domainId === "capacity_resilience" && domainId in domainChecks && domainChecks[domainId] === null) {
      domainsOut[domainId] = null;
      outOfScope.push(domainId);
      continue;
    }
    activeMax += maxPts;
    if (domainId === "http_headers_cookies" && !rootReachable) {
      domainsOut[domainId] = 0;
      assessedMax += maxPts;
      continue;
    }
    const checks = domainChecks[domainId] ?? [];
    const inScope = checks.filter((st) => st !== "not_applicable");
    const hasEvidence = inScope.some((st) => st === "pass" || st === "fail");
    if (!hasEvidence) {
      if (!rootReachable) {
        domainsOut[domainId] = 0;
        assessedMax += maxPts;
      } else {
        domainsOut[domainId] = null;
        unassessed.push(domainId);
      }
      continue;
    }
    const score = Math.round((inScope.filter((st) => st === "pass").length / inScope.length) * maxPts * 10) / 10;
    domainsOut[domainId] = score;
    earned += score;
    assessedMax += maxPts;
  }

  const coverage = activeMax > 0 ? assessedMax / activeMax : 0;
  let overall: number | null = assessedMax > 0 ? Math.round((earned / assessedMax) * 1000) / 10 : null;

  const hardCaps: Array<{ cap_id: string; max_score: number; reason: string }> = [];
  if (active.unpatched_kev_high_confidence || active.verified_critical_high_confidence) {
    hardCaps.push({
      cap_id: "HC-KEV-OR-CRITICAL",
      max_score: 49,
      reason: "Confirmed unpatched CISA KEV or verified Critical exposure (Confidence: High).",
    });
  }
  if (active.public_oob_mgmt_or_db || active.verified_high_high_confidence) {
    hardCaps.push({
      cap_id: "HC-OOB-MGMT-OR-HIGH",
      max_score: 64,
      reason: "Public out-of-band management/database exposure or verified High finding.",
    });
  }
  if (active.client_secret_or_writable_upload) {
    hardCaps.push({
      cap_id: "HC-VENDOR-NEGLIGENCE",
      max_score: 77,
      reason: "Verified client-bundle secret leak, writable upload path, or multiple Medium findings.",
    });
  }
  const evidenceCapTriggered = hardCaps.length > 0;
  if (overall !== null && coverage < 0.9) {
    hardCaps.push({
      cap_id: "HC-INSUFFICIENT-COVERAGE",
      max_score: 94,
      reason: "Less than 90% of in-scope domain weight has pass/fail evidence; A+ is unavailable.",
    });
  }

  if (overall !== null) {
    for (const cap of hardCaps) {
      if (overall > cap.max_score) overall = cap.max_score;
    }
  }

  const grade = overall === null || (coverage < 0.5 && !evidenceCapTriggered) ? "UNASSESSED" : scoreToGrade(overall);

  return {
    policy_version: POLICY_VERSION,
    overall_score: overall,
    grade,
    coverage: Math.round(coverage * 1000) / 1000,
    domains: domainsOut,
    unassessed_domains: unassessed,
    out_of_scope_domains: outOfScope,
    triggered_hard_caps: hardCaps,
  };
}

const RFC3339_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$/;

function parseRfc3339(value: unknown): number | null {
  if (typeof value !== "string" || !RFC3339_RE.test(value)) return null;
  const t = Date.parse(value);
  return Number.isNaN(t) ? null : t;
}

export type ScopeManifest = Record<string, unknown>;

/** Runtime scope checks a JSON Schema cannot express. Empty array = scope currently usable. */
export function validateScope(scope: ScopeManifest, now?: string): string[] {
  const errors: string[] = [];
  for (const key of [
    "scope_id", "roe_reference", "authorized_by", "valid_from", "valid_until", "environment",
    "probing_mode", "authorized_hosts", "allowed_ports", "follow_redirects",
  ]) {
    if (!(key in scope)) errors.push(`missing:${key}`);
  }
  if (errors.length > 0) return errors;

  const start = parseRfc3339(scope.valid_from);
  const end = parseRfc3339(scope.valid_until);
  if (start === null) errors.push("invalid:valid_from");
  if (end === null) errors.push("invalid:valid_until");
  if (start !== null && end !== null) {
    if (end <= start) errors.push("window:valid_until_not_after_valid_from");
    const current = now === undefined ? Date.now() : parseRfc3339(now);
    if (current === null) errors.push("invalid:now");
    else if (current < start) errors.push("window:not_yet_valid");
    else if (current > end) errors.push("window:expired");
  }

  if (!["Production", "Staging", "UAT", "Development"].includes(String(scope.environment))) {
    errors.push("invalid:environment");
  }
  if (!["passive_only", "active_readonly"].includes(String(scope.probing_mode))) errors.push("invalid:probing_mode");
  if (scope.follow_redirects !== false) errors.push("invalid:follow_redirects_must_be_false");
  const hosts = scope.authorized_hosts;
  if (!Array.isArray(hosts) || hosts.length === 0 || !hosts.every((h) => typeof h === "string" && h.trim() !== "")) {
    errors.push("invalid:authorized_hosts");
  }
  const ports = scope.allowed_ports;
  if (!Array.isArray(ports) || ports.length === 0 || !ports.every((p) => Number.isInteger(p) && p >= 1 && p <= 65535)) {
    errors.push("invalid:allowed_ports");
  }

  if (scope.stress_testing_enabled === true) {
    const kill = scope.stress_kill_switch as Record<string, unknown> | undefined;
    if (typeof kill !== "object" || kill === null || kill.abort_on_breach !== true) {
      errors.push("stress:kill_switch_required");
    } else if (scope.environment === "Production" && kill.maintenance_window_approved !== true) {
      errors.push("stress:production_maintenance_window_not_approved");
    }
  }
  return errors;
}

/** Fail-closed gate: returns the validated request only if scope AND request policy both allow it. */
export function scopeAllowsRequest(
  scope: ScopeManifest,
  method: string,
  url: string,
  now?: string,
): ReturnType<typeof validateReadOnlyRequest> {
  if (validateScope(scope, now).length > 0 || scope.probing_mode !== "active_readonly") return null;
  let pathname = "/";
  try {
    pathname = new URL(url.trim()).pathname || "/";
  } catch {
    return null;
  }
  const prefixes = (scope.allowed_path_prefixes as string[] | undefined) ?? [];
  if (prefixes.length > 0 && sanitizeReadOnlyPath(pathname, prefixes) === null) return null;
  return validateReadOnlyRequest(
    method,
    url,
    scope.authorized_hosts as string[],
    Boolean(scope.allow_private_targets),
    scope.allowed_ports as number[],
  );
}

/** Fail-closed scope gate with mandatory DNS A/AAAA resolution and non-global IP pinning. */
export async function scopeAllowsAndResolveRequest(
  scope: ScopeManifest,
  method: string,
  url: string,
  now?: string,
  resolver?: (host: string) => Promise<string[]>,
): Promise<ReturnType<typeof validateReadOnlyRequest>> {
  if (validateScope(scope, now).length > 0 || scope.probing_mode !== "active_readonly") return null;
  let pathname = "/";
  try {
    pathname = new URL(url.trim()).pathname || "/";
  } catch {
    return null;
  }
  const prefixes = (scope.allowed_path_prefixes as string[] | undefined) ?? [];
  if (prefixes.length > 0 && sanitizeReadOnlyPath(pathname, prefixes) === null) return null;
  return validateAndResolveReadOnlyRequest(
    method,
    url,
    scope.authorized_hosts as string[],
    Boolean(scope.allow_private_targets),
    scope.allowed_ports as number[],
    resolver,
  );
}

export interface ScopedHttpResponse {
  url: string;
  method: SafeHttpMethod;
  host: string;
  port: number;
  pinned_ip: string;
  followed_redirect: false;
  status_code: number;
  headers: Record<string, string>;
  body: string;
  redacted_body: string;
  raw_body_included: boolean;
  raw_sha256: string;
  redacted_sha256: string;
}

/**
 * Atomic fail-closed secure HTTP transport adapter (RK-N01).
 * Binds scope gate, DNS pre-resolution, validated multi-IP pinned dialing, TLS SNI verification,
 * proxy immunity, CRLF/NUL header validation, hard wall-clock total deadline across connect/TLS/read,
 * redirect-disabled enforcement, opt-in raw body (safe redacted default), bounded body reads, and
 * dual-hash chain-of-custody.
 */
export async function executeScopedReadOnlyRequest(
  scope: ScopeManifest,
  method: string,
  url: string,
  options: {
    timeoutMs?: number;
    maxBytes?: number;
    now?: string;
    headers?: Record<string, string>;
    resolver?: (host: string) => Promise<string[]>;
    ca?: string | Buffer;
    includeRawBody?: boolean;
  } = {},
): Promise<ScopedHttpResponse | null> {
  const validatedHeaders = validateRequestHeaders(options.headers);
  if (validatedHeaders === null) return null;

  const desc = await scopeAllowsAndResolveRequest(scope, method, url, options.now, options.resolver);
  if (!desc || desc.pinned_ips.length === 0) return null;

  const parsed = new URL(desc.url);
  const isHttps = parsed.protocol === "https:";
  const defaultPort = isHttps ? 443 : 80;
  const hostHeader = desc.port === defaultPort ? desc.host : `${desc.host}:${desc.port}`;
  const reqHeaders: Record<string, string> = {
    Host: hostHeader,
    "User-Agent": `RikkaGuard/${POLICY_VERSION}`,
    Connection: "close",
    ...validatedHeaders,
  };

  const maxBytes = Math.max(1, options.maxBytes ?? 65536);
  const timeoutMs = Math.max(100, options.timeoutMs ?? 5000);
  const deadline = Date.now() + timeoutMs;
  const includeRawBody = Boolean(options.includeRawBody);

  const attemptSingleIp = (
    pinnedIp: string,
    remMs: number,
  ): Promise<{ resp: ScopedHttpResponse | null; tlsFatal: boolean }> =>
    new Promise((resolve) => {
      const family = isIP(pinnedIp) === 6 ? 6 : 4;
      let settled = false;
      let deadlineTimer: ReturnType<typeof setTimeout> | null = null;
      const settle = (resp: ScopedHttpResponse | null, tlsFatal = false): void => {
        if (settled) return;
        settled = true;
        if (deadlineTimer !== null) {
          clearTimeout(deadlineTimer);
          deadlineTimer = null;
        }
        resolve({ resp, tlsFatal });
      };

      const pinnedLookup = (
        _hostname: string,
        opts: unknown,
        cb: (err: NodeJS.ErrnoException | null, address: unknown, family?: number) => void,
      ): void => {
        const wantAll = typeof opts === "object" && opts !== null && Boolean((opts as { all?: boolean }).all);
        if (wantAll) {
          cb(null, [{ address: pinnedIp, family }]);
        } else {
          cb(null, pinnedIp, family);
        }
      };

      const transport = isHttps ? https : http;
      const req = transport.request(
        {
          protocol: parsed.protocol,
          hostname: desc.host,
          port: desc.port,
          path: desc.path,
          method: desc.method,
          headers: reqHeaders,
          agent: false,
          lookup: pinnedLookup as http.RequestOptions["lookup"],
          ...(isHttps
            ? { servername: desc.host, rejectUnauthorized: true, ...(options.ca ? { ca: options.ca } : {}) }
            : {}),
        },
        (res) => {
          const chunks: Buffer[] = [];
          let total = 0;
          let truncatedByCap = false;
          const finish = (): void => {
            if (settled) return;
            const rawBuf = Buffer.concat(chunks);
            const rawText = rawBuf.toString("utf8");
            const redactedText = redactSecrets(rawText);
            const respHeaders: Record<string, string> = {};
            for (const [k, v] of Object.entries(res.headers)) {
              if (typeof v === "string") respHeaders[k.toLowerCase()] = v;
              else if (Array.isArray(v)) respHeaders[k.toLowerCase()] = v.join(", ");
            }
            settle({
              url: desc.url,
              method: desc.method,
              host: desc.host,
              port: desc.port,
              pinned_ip: pinnedIp,
              followed_redirect: false,
              status_code: res.statusCode ?? 0,
              headers: respHeaders,
              body: includeRawBody ? rawText : redactedText,
              redacted_body: redactedText,
              raw_body_included: includeRawBody,
              raw_sha256: createHash("sha256").update(rawBuf).digest("hex"),
              redacted_sha256: createHash("sha256").update(redactedText, "utf8").digest("hex"),
            });
          };
          res.on("data", (chunk: Buffer) => {
            const rem = maxBytes - total;
            if (rem <= 0) {
              truncatedByCap = true;
              res.destroy();
              return;
            }
            chunks.push(chunk.subarray(0, rem));
            total += Math.min(chunk.length, rem);
            if (total >= maxBytes) {
              truncatedByCap = true;
              res.destroy();
            }
          });
          res.on("end", finish);
          res.on("close", () => {
            if (truncatedByCap) finish();
          });
          res.on("error", () => settle(null));
        },
      );

      deadlineTimer = setTimeout(() => {
        req.destroy(new Error("Total request deadline exceeded"));
        settle(null);
      }, remMs);

      req.setTimeout(remMs, () => {
        req.destroy(new Error("Socket idle timeout"));
        settle(null);
      });
      req.on("error", (err: NodeJS.ErrnoException) => {
        const code = String(err.code ?? "");
        const isTlsErr = code.startsWith("ERR_TLS") || code.includes("CERT") || code.includes("DEPTH_ZERO");
        settle(null, isTlsErr);
      });
      req.end();
    });

  for (const pinnedIp of desc.pinned_ips) {
    const remMs = deadline - Date.now();
    if (remMs <= 0) return null;
    const { resp, tlsFatal } = await attemptSingleIp(pinnedIp, remMs);
    if (resp !== null) return resp;
    if (tlsFatal) return null;
  }

  return null;
}

export interface HttpSample {
  status_code?: number;
  headers?: Record<string, string>;
  body?: string;
}

export interface Soft404Baseline {
  raw_hashes: string[];
  norm_hashes: string[];
  lengths: number[];
  titles: string[];
  canaries_http_200: number;
}

const CANARY_HEX_RE = /\b[0-9a-f]{24,64}\b/gi;
const CANARY_UUID_RE = /\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi;
const CANARY_TS_RE = /\b\d{10,13}\b/g;
const HTML_SHELL_RE = /^\s*(?:<!DOCTYPE\s+html|<html[\s>])/i;
const HTML_TITLE_RE = /<title[^>]*>([\s\S]*?)<\/title>/i;

function sha256Hex(value: string): string {
  return createHash("sha256").update(value, "utf8").digest("hex");
}

export function normalizeBodyForCanary(body: string): string {
  return body
    .replace(CANARY_HEX_RE, "<HEX>")
    .replace(CANARY_UUID_RE, "<UUID>")
    .replace(CANARY_TS_RE, "<TS>")
    .replace(/\s+/g, " ")
    .trim();
}

export function buildSoft404Baseline(canaries: readonly HttpSample[], rootHtml = ""): Soft404Baseline {
  const rawHashes = new Set<string>();
  const normHashes = new Set<string>();
  const lengths: number[] = [];
  const titles = new Set<string>();
  let canariesHttp200 = 0;

  const register = (sampleBody: string, isCanary: boolean): void => {
    if (!sampleBody) return;
    rawHashes.add(sha256Hex(sampleBody));
    normHashes.add(sha256Hex(normalizeBodyForCanary(sampleBody)));
    if (isCanary) {
      lengths.push(sampleBody.length);
      const m = HTML_TITLE_RE.exec(sampleBody);
      if (m) {
        const t = m[1].replace(/\s+/g, " ").trim().toLowerCase();
        if (t) titles.add(t);
      }
    }
  };

  if (rootHtml) register(rootHtml, false);
  for (const c of canaries) {
    if (Number(c.status_code ?? 0) === 200) {
      canariesHttp200 += 1;
      register(String(c.body ?? ""), true);
    }
  }

  return {
    raw_hashes: [...rawHashes].sort(),
    norm_hashes: [...normHashes].sort(),
    lengths,
    titles: [...titles].sort(),
    canaries_http_200: canariesHttp200,
  };
}

export function isSoft200FalsePositive(
  response: HttpSample,
  baseline: Soft404Baseline,
  expectNonHtml = true,
): boolean {
  if (Number(response.status_code ?? 0) !== 200) return true;
  const body = String(response.body ?? "");
  if (!body) return true;

  const rawSet = new Set(baseline.raw_hashes ?? []);
  const normSet = new Set(baseline.norm_hashes ?? []);
  if (rawSet.has(sha256Hex(body))) return true;
  if (normSet.has(sha256Hex(normalizeBodyForCanary(body)))) return true;

  const headers: Record<string, string> = {};
  for (const [k, v] of Object.entries(response.headers ?? {})) {
    headers[k.toLowerCase()] = String(v).toLowerCase();
  }
  const contentType = headers["content-type"] ?? "";
  const startsHtml = HTML_SHELL_RE.test(body);
  if (expectNonHtml && startsHtml) return true;

  if ((baseline.canaries_http_200 ?? 0) > 0 && (startsHtml || contentType.includes("text/html"))) {
    for (const cLen of baseline.lengths ?? []) {
      if (cLen > 0 && Math.abs(body.length - cLen) <= Math.max(64, Math.round(cLen * 0.05))) {
        return true;
      }
    }
    const titleSet = new Set(baseline.titles ?? []);
    const m = HTML_TITLE_RE.exec(body);
    if (m) {
      const t = m[1].replace(/\s+/g, " ").trim().toLowerCase();
      if (t && titleSet.has(t)) return true;
    }
  }

  return false;
}

const SARIF_LEVEL_MAP: Record<string, string> = {
  critical: "error",
  high: "error",
  medium: "warning",
  low: "note",
  informational: "note",
};

export function exportSarif(
  findings: readonly Record<string, unknown>[],
  toolName = "Rikka",
  toolVersion = POLICY_VERSION,
  targetUri = "https://target.example",
): Record<string, unknown> {
  const rulesMap = new Map<string, Record<string, unknown>>();
  const results: Record<string, unknown>[] = [];

  findings.forEach((f, i) => {
    const idx = i + 1;
    const sev = String(f.severity ?? "Informational");
    const ruleId = String(f.control_id ?? f.cwe_id ?? f.finding_id ?? `RIKKA-FINDING-${idx}`);
    const title = String(f.title ?? ruleId);
    const remediation = String(f.remediation ?? "Apply vendor/OWASP hardening guidance.");
    const cvss = typeof f.cvss_v31_score === "number" ? f.cvss_v31_score : null;
    const tags = ["security", "non-destructive"];
    if (f.cwe_id) tags.push(String(f.cwe_id));
    if (f.control_id) tags.push(String(f.control_id));

    if (!rulesMap.has(ruleId)) {
      const ruleProps: Record<string, unknown> = { tags };
      if (cvss !== null) ruleProps["security-severity"] = cvss.toFixed(1);
      rulesMap.set(ruleId, {
        id: ruleId,
        name: ruleId.replace(/[^A-Za-z0-9_]/g, "") || `Rule${idx}`,
        shortDescription: { text: title.slice(0, 240) },
        help: { text: remediation.slice(0, 2000) },
        properties: ruleProps,
      });
    }

    const wb = typeof f.whitebox_witness === "object" && f.whitebox_witness !== null
      ? (f.whitebox_witness as Record<string, unknown>)
      : null;
    let locations: Record<string, unknown>[];
    if (wb && wb.file_path) {
      const startLine = Math.max(1, Number(wb.line_start ?? 1));
      const region: Record<string, unknown> = { startLine };
      if (wb.line_end) region.endLine = Math.max(startLine, Number(wb.line_end));
      locations = [{ physicalLocation: { artifactLocation: { uri: String(wb.file_path) }, region } }];
    } else {
      locations = [{ physicalLocation: { artifactLocation: { uri: targetUri } } }];
    }

    const resProps: Record<string, unknown> = {
      finding_id: String(f.finding_id ?? `F-${String(idx).padStart(3, "0")}`),
      severity: sev,
      evidence_state: String(f.evidence_state ?? "observed"),
      confidence: String(f.confidence ?? "Medium"),
    };
    if (cvss !== null) resProps.cvss_v31_score = Math.round(cvss * 10) / 10;
    if (wb) {
      resProps.guard_status = String(wb.guard_status ?? "absent");
      resProps.commit_sha = String(wb.commit_sha ?? "");
    }

    results.push({
      ruleId,
      level: SARIF_LEVEL_MAP[sev.toLowerCase()] ?? "note",
      message: { text: `${title} — ${remediation}`.slice(0, 1000) },
      locations,
      properties: resProps,
    });
  });

  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: toolName,
            version: toolVersion,
            informationUri: "https://github.com/ubenwisnu/rikka",
            rules: [...rulesMap.values()],
          },
        },
        results,
      },
    ],
  };
}

export type AssetClass = "C0" | "C1" | "C2" | "C3";
export type EngineeringMaturityLevel = "L0" | "L1" | "L2" | "L3";
export type AutomatedThreatRating = "critical_exposure" | "vulnerable" | "defended" | "resilient";
export type ProductionFitness =
  | "non_production_prototype"
  | "static_non_transactional"
  | "basic_operational"
  | "corporate_production"
  | "enterprise_critical_ready";
export type RemediationStrategy =
  | "rebuild_or_decommission"
  | "refactor_and_harden"
  | "patch_and_harden"
  | "maintain_and_monitor";

export interface MaturityResult {
  policy_version: string;
  control_id: "RIKKA-ARCH-01";
  asset_class: AssetClass;
  asset_class_label: string;
  comparable_with_transactional: boolean;
  engineering_maturity_score: number;
  engineering_maturity_level: EngineeringMaturityLevel;
  engineering_maturity_pillars: {
    architecture_code_hygiene: number;
    identity_access_engineering: number;
    active_defense_integrity: number;
    supply_chain_lifecycle: number;
  };
  automated_threat_resilience_score: number;
  automated_threat_resilience_rating: AutomatedThreatRating;
  automated_threat_pillars: {
    zero_one_shot_exposure: number;
    anti_automation_controls: number;
    blast_radius_containment: number;
    crypto_supply_chain_readiness: number;
  };
  production_fitness: ProductionFitness;
  remediation_strategy: RemediationStrategy;
  remediation_rationale: string;
  anti_patterns_detected: string[];
  positive_controls_verified: string[];
  comparability_disclaimer: string | null;
}

const MATURITY_ASSET_LABELS: Record<AssetClass, string> = {
  C0: "Static / Primitive Surface",
  C1: "Simple / Single-Role Utility (ASVS L1)",
  C2: "Standard Business Application (ASVS L2)",
  C3: "Enterprise / Mission-Critical Core (ASVS L3)",
};

const MATURITY_POSITIVE_KEYS: readonly string[] = [
  "modern_supported_framework",
  "orm_or_prepared_statements",
  "structured_validation_layer",
  "zero_hardcoded_secrets_or_debug",
  "output_escaping_and_safe_sinks",
  "auth_enforced_on_protected_routes",
  "session_rotation_and_cookie_flags",
  "multi_role_rbac_policy_verified",
  "sso_oauth_pkce_or_mfa_passkey",
  "active_rate_limiting_verified",
  "csrf_protection_verified",
  "waf_ips_or_strict_proxy_trust",
  "upload_boundary_validated",
  "audit_log_and_tx_integrity",
  "supported_runtime_and_framework",
  "supported_database_and_cache",
  "managed_lockfile_sbom",
  "zero_unpatched_kev_or_critical_cve",
];

function clampInt(val: number, lo: number, hi: number): number {
  return Math.max(lo, Math.min(hi, val));
}

export function evaluateMaturityProfile(signals: Record<string, unknown>): MaturityResult {
  const b = (k: string): boolean => Boolean(signals[k]);
  const i = (k: string): number => {
    const v = signals[k];
    if (typeof v === "boolean") return v ? 1 : 0;
    const n = Number(v ?? 0);
    return Number.isFinite(n) ? Math.max(0, Math.trunc(n)) : 0;
  };

  const targetType = String(signals.target_type ?? "web_app").trim().toLowerCase();
  const filesScanned = i("files_scanned");
  const endpointsCount = i("endpoints_count");
  const hasDatabase = b("has_database");
  const hasAuth = b("has_auth");
  const hasMultiRole = b("has_multi_role");
  const hasExternal = b("has_external_integrations");
  const modernFw = b("modern_supported_framework");

  const apSet = new Set<string>();
  const rawAp = signals.anti_patterns;
  if (Array.isArray(rawAp)) {
    for (const item of rawAp) {
      const tok = String(item ?? "").trim();
      if (tok.length >= 2) apSet.add(tok.slice(0, 120));
    }
  }
  const apSorted = [...apSet].sort();

  let assetClass: AssetClass;
  if (
    targetType === "static" ||
    targetType === "domain_dns" ||
    (!hasAuth && !hasDatabase && !modernFw && filesScanned <= 15)
  ) {
    assetClass = "C0";
  } else if ((filesScanned >= 400 || endpointsCount >= 20) && hasMultiRole && hasExternal) {
    assetClass = "C3";
  } else if (filesScanned > 150 || endpointsCount >= 12 || hasMultiRole || hasExternal) {
    assetClass = "C2";
  } else {
    assetClass = "C1";
  }

  const comparable = assetClass !== "C0";

  const arch = clampInt(
    (modernFw ? 6 : 0) +
      (b("orm_or_prepared_statements") ? 6 : 0) +
      (b("structured_validation_layer") ? 5 : 0) +
      (b("zero_hardcoded_secrets_or_debug") ? 4 : 0) +
      (b("output_escaping_and_safe_sinks") ? 4 : 0) -
      (apSet.has("framework_misuse_antipattern") ? 4 : 0) -
      (apSet.has("systemic_sqli_or_dangerous_sinks") ? 8 : 0) -
      (apSet.has("webroot_tunnel_or_webshell") ? 10 : 0) -
      (apSet.has("hardcoded_secrets") ? 6 : 0),
    0,
    25,
  );

  const iam = clampInt(
    (b("auth_enforced_on_protected_routes") ? 6 : 0) +
      (b("session_rotation_and_cookie_flags") ? 5 : 0) +
      (b("multi_role_rbac_policy_verified") ? 7 : 0) +
      (b("sso_oauth_pkce_or_mfa_passkey") ? 7 : 0) -
      (apSet.has("rbac_or_bfla_bypass") ? 12 : 0) -
      (apSet.has("weak_password_hashing") ? 6 : 0) -
      (apSet.has("session_fixation") ? 5 : 0),
    0,
    25,
  );

  const defense = clampInt(
    (b("active_rate_limiting_verified") ? 7 : 0) +
      (b("csrf_protection_verified") ? 5 : 0) +
      (b("waf_ips_or_strict_proxy_trust") ? 5 : 0) +
      (b("upload_boundary_validated") ? 4 : 0) +
      (b("audit_log_and_tx_integrity") ? 4 : 0) -
      (apSet.has("error_or_stack_trace_leak") ? 5 : 0) -
      (apSet.has("host_header_poisoning") ? 4 : 0) -
      (apSet.has("writable_upload_or_unrestricted_upload") ? 7 : 0),
    0,
    25,
  );

  const supplyChain = clampInt(
    (b("supported_runtime_and_framework") ? 8 : 0) +
      (b("supported_database_and_cache") ? 5 : 0) +
      (b("managed_lockfile_sbom") ? 6 : 0) +
      (b("zero_unpatched_kev_or_critical_cve") ? 6 : 0) -
      (apSet.has("eol_runtime_or_framework") ? 10 : 0) -
      (apSet.has("eol_database") ? 5 : 0) -
      (apSet.has("unpatched_kev_or_critical_cve") ? 10 : 0) -
      (apSet.has("vendored_legacy_libs_without_pm") ? 4 : 0),
    0,
    25,
  );

  const maturityScore = arch + iam + defense + supplyChain;
  const l3Blocked =
    apSet.has("eol_runtime_or_framework") ||
    apSet.has("rbac_or_bfla_bypass") ||
    apSet.has("webroot_tunnel_or_webshell") ||
    apSet.has("systemic_sqli_or_dangerous_sinks");

  let maturityLevel: EngineeringMaturityLevel;
  if (maturityScore >= 80 && !l3Blocked) {
    maturityLevel = "L3";
  } else if (maturityScore >= 60) {
    maturityLevel = "L2";
  } else if (maturityScore >= 35) {
    maturityLevel = "L1";
  } else {
    maturityLevel = "L0";
  }

  const oneShotVectors = i("one_shot_compromise_vectors");
  const zeroOneShot =
    oneShotVectors === 0 &&
    !apSet.has("webroot_tunnel_or_webshell") &&
    !apSet.has("unpatched_kev_or_critical_cve")
      ? 25
      : 0;

  const antiAuto = clampInt(
    (b("active_rate_limiting_verified") ? 10 : 0) +
      (b("waf_ips_or_strict_proxy_trust") ? 8 : 0) +
      (!apSet.has("error_or_stack_trace_leak") ? 7 : 0),
    0,
    25,
  );

  const blastRadius =
    assetClass === "C0"
      ? clampInt(
          (b("stress_stable_under_load") ? 8 : 0) +
            (b("cache_control_no_store_verified") ? 5 : 0),
          0,
          25,
        )
      : clampInt(
          (b("auth_enforced_on_protected_routes") && !apSet.has("rbac_or_bfla_bypass") ? 8 : 0) +
            (b("session_rotation_and_cookie_flags") && !apSet.has("session_fixation") ? 6 : 0) +
            (b("cache_control_no_store_verified") ? 5 : 0) +
            (b("stress_stable_under_load") ? 6 : 0),
          0,
          25,
        );

  const cryptoSc = clampInt(
    (b("tls_and_dns_hardened") ? 8 : 0) +
      (b("supported_runtime_and_framework") && !apSet.has("eol_runtime_or_framework") ? 7 : 0) +
      (b("supported_database_and_cache") && !apSet.has("eol_database") ? 5 : 0) +
      (b("zero_unpatched_kev_or_critical_cve") && !apSet.has("unpatched_kev_or_critical_cve") ? 5 : 0),
    0,
    25,
  );

  const autoScore = zeroOneShot + antiAuto + blastRadius + cryptoSc;
  let autoRating: AutomatedThreatRating;
  if (zeroOneShot === 0 || autoScore < 35) {
    autoRating = "critical_exposure";
  } else if (autoScore >= 80) {
    autoRating = "resilient";
  } else if (autoScore >= 60) {
    autoRating = "defended";
  } else {
    autoRating = "vulnerable";
  }

  const crit = i("critical_findings");
  const high = i("high_findings");
  const med = i("medium_findings");
  const sqliFiles = i("systemic_sqli_files");

  const hasBankruptcy =
    (apSet.has("eol_runtime_or_framework") &&
      (sqliFiles >= 10 || crit >= 3 || apSet.has("webroot_tunnel_or_webshell"))) ||
    (sqliFiles >= 25 && !modernFw);

  let strategy: RemediationStrategy;
  let rationale: string;
  if (hasBankruptcy) {
    strategy = "rebuild_or_decommission";
    rationale = `Systemic architectural bankruptcy detected (${sqliFiles} vulnerable SQLi files, ${crit} critical findings, EOL/unsupported core stack). Incremental patching is uneconomical; plan controlled decommission or ground-up rebuild on a supported stack.`;
  } else if (
    crit > 0 ||
    oneShotVectors > 0 ||
    apSet.has("rbac_or_bfla_bypass") ||
    sqliFiles >= 3 ||
    ((assetClass === "C2" || assetClass === "C3") && (maturityLevel === "L0" || maturityLevel === "L1"))
  ) {
    strategy = "refactor_and_harden";
    rationale = `Structural security gaps detected in ${assetClass} asset (Maturity ${maturityLevel} ${maturityScore}/100, ${crit} critical findings, ${oneShotVectors} one-shot vectors). Refactor authentication, query binding, and framework guards before production exposure.`;
  } else if (high > 0 || med > 0 || apSorted.length > 0) {
    strategy = "patch_and_harden";
    rationale = `Core architecture is viable for ${assetClass} (${maturityLevel} ${maturityScore}/100), but ${high} high, ${med} medium findings, and ${apSorted.length} anti-patterns require targeted configuration hardening and dependency remediation.`;
  } else {
    strategy = "maintain_and_monitor";
    rationale = `Zero unresolved critical/high/medium findings or anti-patterns in ${assetClass} asset (Maturity ${maturityLevel} ${maturityScore}/100, Automated-Threat ${autoScore}/100). Maintain continuous monitoring, dependency updates, and periodic re-verification.`;
  }

  let fitness: ProductionFitness;
  if (assetClass === "C0" && crit === 0 && high === 0 && apSorted.length === 0) {
    fitness = "static_non_transactional";
  } else if (maturityLevel === "L0" || crit > 0 || oneShotVectors > 0 || hasBankruptcy) {
    fitness = "non_production_prototype";
  } else if (maturityLevel === "L3" && high === 0 && (autoRating === "resilient" || autoRating === "defended")) {
    fitness = "enterprise_critical_ready";
  } else if ((maturityLevel === "L2" || maturityLevel === "L3") && high === 0) {
    fitness = "corporate_production";
  } else {
    fitness = "basic_operational";
  }

  let disclaimer: string | null = null;
  if (assetClass === "C0") {
    disclaimer =
      "Asset Class C0 (Static / Primitive Surface): contains no verified authentication, session state, or transactional database layer. Do NOT compare its Vulnerability Hygiene grade directly against dynamic transactional applications (C1-C3).";
  } else if (assetClass === "C1") {
    disclaimer =
      "Asset Class C1 (Simple / Single-Role Utility): smaller attack surface and lower architectural complexity than C2/C3 enterprise applications. Compare scores alongside Engineering Maturity and Asset Complexity Class.";
  }

  const positiveControls = MATURITY_POSITIVE_KEYS.filter((k) => b(k)).sort();

  return {
    policy_version: POLICY_VERSION,
    control_id: "RIKKA-ARCH-01",
    asset_class: assetClass,
    asset_class_label: MATURITY_ASSET_LABELS[assetClass],
    comparable_with_transactional: comparable,
    engineering_maturity_score: maturityScore,
    engineering_maturity_level: maturityLevel,
    engineering_maturity_pillars: {
      architecture_code_hygiene: arch,
      identity_access_engineering: iam,
      active_defense_integrity: defense,
      supply_chain_lifecycle: supplyChain,
    },
    automated_threat_resilience_score: autoScore,
    automated_threat_resilience_rating: autoRating,
    automated_threat_pillars: {
      zero_one_shot_exposure: zeroOneShot,
      anti_automation_controls: antiAuto,
      blast_radius_containment: blastRadius,
      crypto_supply_chain_readiness: cryptoSc,
    },
    production_fitness: fitness,
    remediation_strategy: strategy,
    remediation_rationale: rationale,
    anti_patterns_detected: apSorted,
    positive_controls_verified: positiveControls,
    comparability_disclaimer: disclaimer,
  };
}
