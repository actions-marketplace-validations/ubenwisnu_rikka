/**
 * Pure Web-Standards TypeScript engine for Rikka Remote MCP Server (Cloudflare Workers).
 * Zero Node.js built-ins — 100% parity with Rikka v1.5.2 standards & schemas.
 */

export const POLICY_VERSION = "1.5.2";

export type CheckStatus = "pass" | "fail" | "not_applicable" | "not_tested";
export type SafeHttpMethod = "GET" | "HEAD" | "OPTIONS";

export type PostureFinding = {
  severity?: string;
  cvss_v31_score?: number;
  confidence?: string;
  verified?: boolean;
  tags?: readonly string[];
  [key: string]: unknown;
};

const ALLOWED_METHODS = new Set<string>(["GET", "HEAD", "OPTIONS"]);

const MUTATING_TOKENS = [
  "logout", "signout", "logoff", "disconnect", "revoke",
  "delete", "destroy", "remove", "drop", "truncate", "purge",
  "update", "edit", "save", "store", "create", "insert", "reset",
  "approve", "reject", "activate", "deactivate", "toggle", "verify", "submit", "send",
];

const SENSITIVE_KEY_EXACT = new Set([
  "password", "passwd", "pwd", "secret", "token", "apikey", "api_key",
  "access_token", "refresh_token", "id_token", "authorization", "cookie",
  "set-cookie", "private_key", "client_secret", "jwt_secret", "session_token",
  "x-api-key", "x-api-token", "x-auth-token",
]);

export function isSensitiveKey(key: string): boolean {
  const norm = key.trim().toLowerCase().replace(/([a-z0-9])([A-Z])/g, "$1_$2").replace(/[-\s]+/g, "_");
  if (SENSITIVE_KEY_EXACT.has(norm)) return true;
  return /(?:^|_)(?:password|passwd|secret|token|api_key|private_key|client_secret|authorization)(?:$|_)/.test(norm);
}

export function redactSecrets(text: string): string {
  return text
    .replace(/\b(Bearer|Basic)\s+[A-Za-z0-9\-._~+/]+=*/gi, "$1 [REDACTED]")
    .replace(/\b(sk_live_|pk_live_|ghp_|gho_|glpat-|xox[baprs]-|AIza)[A-Za-z0-9_\-]{8,}\b/g, "[REDACTED]")
    .replace(/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g, "[REDACTED_PRIVATE_KEY]")
    .replace(/((?:password|passwd|pwd|secret|token|api_key|client_secret)\s*[:=]\s*["']?)[^\s"',;}{]+(["']?)/gi, "$1[REDACTED]$2");
}

export function sanitizeStructure(value: unknown): unknown {
  if (typeof value === "string") return redactSecrets(value);
  if (Array.isArray(value)) return value.map(sanitizeStructure);
  if (value && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out[k] = isSensitiveKey(k) ? "[REDACTED]" : sanitizeStructure(v);
    }
    return out;
  }
  return value;
}

export function sanitizeReadOnlyPath(path: string): string | null {
  let decoded = path.trim();
  for (let i = 0; i < 3; i++) {
    try {
      const next = decodeURIComponent(decoded);
      if (next === decoded) break;
      decoded = next;
    } catch {
      return null;
    }
  }
  if (!decoded.startsWith("/") || decoded.includes("\0") || decoded.includes("..")) return null;
  const lower = decoded.toLowerCase();
  const segments = lower.split(/[/?#&=_.\-]+/).filter(Boolean);
  for (const seg of segments) {
    if (MUTATING_TOKENS.includes(seg)) return null;
  }
  return decoded;
}

export function validateReadOnlyRequest(
  method: string,
  rawUrl: string,
  allowedHosts: readonly string[],
  allowedPorts: readonly number[] = [80, 443]
): { method: SafeHttpMethod; url: string; host: string; port: number; path: string; follow_redirects: false } | null {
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
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return null;
  if (parsed.username || parsed.password) return null;

  const host = parsed.hostname.toLowerCase();
  if (!allowSet.has(host)) return null;

  const port = parsed.port ? Number(parsed.port) : parsed.protocol === "https:" ? 443 : 80;
  if (!allowedPorts.includes(port)) return null;

  const safePath = sanitizeReadOnlyPath(parsed.pathname + parsed.search);
  if (!safePath) return null;

  return {
    method: upper as SafeHttpMethod,
    url: parsed.toString(),
    host,
    port,
    path: safePath,
    follow_redirects: false,
  };
}

export function validateScope(scope: Record<string, unknown>): string[] {
  const errs: string[] = [];
  if (!Array.isArray(scope.allowed_hosts) || scope.allowed_hosts.length === 0) {
    errs.push("allowed_hosts must be a non-empty array.");
  }
  if (typeof scope.engagement_id !== "string" || scope.engagement_id.trim() === "") {
    errs.push("engagement_id is required.");
  }
  if (typeof scope.valid_until === "string") {
    const exp = Date.parse(scope.valid_until);
    if (Number.isNaN(exp) || exp < Date.now()) {
      errs.push("Scope valid_until is expired or invalid.");
    }
  }
  return errs;
}

export function scopeAllowsRequest(scope: Record<string, unknown>, method: string, rawUrl: string): boolean {
  if (validateScope(scope).length > 0) return false;
  const hosts = Array.isArray(scope.allowed_hosts) ? scope.allowed_hosts.map(String) : [];
  const ports = Array.isArray(scope.allowed_ports) ? scope.allowed_ports.map(Number) : [80, 443];
  return validateReadOnlyRequest(method, rawUrl, hosts, ports) !== null;
}

export function derivePostureFlags(findings: readonly PostureFinding[] = []): Record<string, boolean> {
  const flags: Record<string, boolean> = {};
  let verifiedMedium = 0;
  for (const f of findings) {
    if (!f || f.verified !== true) continue;
    const sev = String(f.severity ?? "").toLowerCase();
    const cvss = Number(f.cvss_v31_score ?? 0);
    const conf = String(f.confidence ?? "").toLowerCase();
    const tags = new Set(Array.isArray(f.tags) ? f.tags.map((t) => String(t).toLowerCase()) : []);
    if (tags.has("unpatched_kev") || tags.has("exposed_sensitive_artifact") || ((sev === "critical" || cvss >= 9.0) && conf === "high")) {
      flags.critical_or_kev = true;
    }
    if (tags.has("public_oob_mgmt") || tags.has("public_database") || ((sev === "high" || (cvss >= 7.0 && cvss < 9.0)) && conf === "high")) {
      flags.high_or_oob = true;
    }
    if (tags.has("client_bundle_secret") || tags.has("writable_upload")) {
      flags.vendor_negligence = true;
    }
    if (sev === "medium" || (cvss >= 4.0 && cvss < 7.0)) {
      verifiedMedium++;
    }
  }
  if (verifiedMedium >= 2) flags.vendor_negligence = true;
  return flags;
}

const DOMAIN_WEIGHTS: Record<string, number> = {
  transport_crypto: 20,
  http_headers_cookies: 15,
  authentication_access: 20,
  exposure_supply_chain: 20,
  perimeter_waf_input: 15,
  capacity_resilience: 10,
};

export function calculatePostureScore(
  domainChecks: Record<string, readonly CheckStatus[] | null | undefined>,
  rootReachable = true,
  flags: Record<string, boolean | undefined> = {},
  findings: readonly PostureFinding[] = []
) {
  const derived = derivePostureFlags(findings);
  const merged = { ...derived, ...flags };
  const domains: Record<string, number | null> = {};
  const unassessed: string[] = [];
  const outOfScope: string[] = [];

  let inScopeWeight = 0;
  let assessedWeight = 0;
  let earnedPoints = 0;

  for (const [dom, weight] of Object.entries(DOMAIN_WEIGHTS)) {
    const checks = domainChecks[dom];
    if (dom === "capacity_resilience" && checks === null) {
      domains[dom] = null;
      outOfScope.push(dom);
      continue;
    }
    inScopeWeight += weight;
    if (!Array.isArray(checks) || checks.length === 0) {
      if (!rootReachable) {
        domains[dom] = 0;
        assessedWeight += weight;
      } else {
        domains[dom] = null;
        unassessed.push(dom);
      }
      continue;
    }
    let pass = 0;
    let denom = 0;
    for (const c of checks) {
      if (c === "not_applicable") continue;
      denom++;
      if (c === "pass") pass++;
    }
    if (denom === 0) {
      domains[dom] = null;
      unassessed.push(dom);
      continue;
    }
    const pts = Number(((pass / denom) * weight).toFixed(2));
    domains[dom] = pts;
    assessedWeight += weight;
    earnedPoints += pts;
  }

  const coverage = inScopeWeight > 0 ? Number((assessedWeight / inScopeWeight).toFixed(3)) : 0;
  let overall: number | null = assessedWeight > 0 ? Number(((earnedPoints / assessedWeight) * 100).toFixed(1)) : null;

  const caps: Array<{ cap_id: string; max_score: number; reason: string }> = [];
  if (merged.critical_or_kev) {
    caps.push({ cap_id: "HC-KEV-OR-CRITICAL", max_score: 49, reason: "Verified Critical finding or unpatched CISA KEV." });
  }
  if (merged.high_or_oob) {
    caps.push({ cap_id: "HC-OOB-MGMT-OR-HIGH", max_score: 64, reason: "Verified High finding or public DB/OOB management exposure." });
  }
  if (merged.vendor_negligence) {
    caps.push({ cap_id: "HC-VENDOR-NEGLIGENCE", max_score: 77, reason: "Verified vendor negligence or >= 2 Medium findings." });
  }
  if (coverage < 0.9) {
    caps.push({ cap_id: "HC-INSUFFICIENT-COVERAGE", max_score: 94, reason: "Coverage below 90%." });
  }

  if (overall !== null) {
    for (const c of caps) {
      if (overall > c.max_score) overall = c.max_score;
    }
  }

  let grade: "A+" | "A" | "B" | "C" | "D" | "F" | "UNASSESSED" = "UNASSESSED";
  if (overall !== null && (coverage >= 0.5 || caps.length > 0)) {
    if (overall >= 95) grade = "A+";
    else if (overall >= 88) grade = "A";
    else if (overall >= 78) grade = "B";
    else if (overall >= 65) grade = "C";
    else if (overall >= 50) grade = "D";
    else grade = "F";
  }

  return {
    policy_version: POLICY_VERSION,
    overall_score: overall,
    grade,
    coverage,
    domains,
    unassessed_domains: unassessed,
    out_of_scope_domains: outOfScope,
    triggered_hard_caps: caps,
  };
}

export function evaluateMaturityProfile(signals: Record<string, unknown>) {
  const b = (k: string) => Boolean(signals[k]);
  const i = (k: string) => Math.max(0, Number(signals[k] ?? 0) || 0);
  const clamp = (v: number, lo: number, hi: number) => Math.max(lo, Math.min(hi, v));

  const targetType = String(signals.target_type ?? "web_app").toLowerCase();
  const filesScanned = i("files_scanned");
  const endpointsCount = i("endpoints_count");
  const hasDb = b("has_database");
  const hasAuth = b("has_auth");
  const hasMultiRole = b("has_multi_role");
  const hasExternal = b("has_external_integrations");
  const modernFw = b("modern_supported_framework");

  const apSet = new Set<string>(
    Array.isArray(signals.anti_patterns) ? signals.anti_patterns.map((x) => String(x).trim()).filter(Boolean) : []
  );
  const hasAp = (k: string) => apSet.has(k);

  let assetClass: "C0" | "C1" | "C2" | "C3" = "C1";
  if (targetType === "static" || targetType === "domain_dns" || (!hasAuth && !hasDb && !modernFw && filesScanned <= 15)) {
    assetClass = "C0";
  } else if ((filesScanned >= 400 || endpointsCount >= 20) && hasMultiRole && hasExternal) {
    assetClass = "C3";
  } else if (filesScanned > 150 || endpointsCount >= 12 || hasMultiRole || hasExternal) {
    assetClass = "C2";
  }

  const arch = clamp(
    (modernFw ? 6 : 0) + (b("orm_or_prepared_statements") ? 6 : 0) + (b("structured_validation_layer") ? 5 : 0)
      + (b("zero_hardcoded_secrets_or_debug") ? 4 : 0) + (b("output_escaping_and_safe_sinks") ? 4 : 0)
      - (hasAp("framework_misuse_antipattern") ? 4 : 0) - (hasAp("systemic_sqli_or_dangerous_sinks") ? 8 : 0)
      - (hasAp("webroot_tunnel_or_webshell") ? 10 : 0) - (hasAp("hardcoded_secrets") ? 6 : 0),
    0, 25
  );
  const iam = clamp(
    (b("auth_enforced_on_protected_routes") ? 6 : 0) + (b("session_rotation_and_cookie_flags") ? 5 : 0)
      + (b("multi_role_rbac_policy_verified") ? 7 : 0) + (b("sso_oauth_pkce_or_mfa_passkey") ? 7 : 0)
      - (hasAp("rbac_or_bfla_bypass") ? 12 : 0) - (hasAp("weak_password_hashing") ? 6 : 0) - (hasAp("session_fixation") ? 5 : 0),
    0, 25
  );
  const defense = clamp(
    (b("active_rate_limiting_verified") ? 7 : 0) + (b("csrf_protection_verified") ? 5 : 0)
      + (b("waf_ips_or_strict_proxy_trust") ? 5 : 0) + (b("upload_boundary_validated") ? 4 : 0) + (b("audit_log_and_tx_integrity") ? 4 : 0)
      - (hasAp("error_or_stack_trace_leak") ? 5 : 0) - (hasAp("host_header_poisoning") ? 4 : 0) - (hasAp("writable_upload_or_unrestricted_upload") ? 7 : 0),
    0, 25
  );
  const supplyChain = clamp(
    (b("supported_runtime_and_framework") ? 8 : 0) + (b("supported_database_and_cache") ? 5 : 0)
      + (b("managed_lockfile_sbom") ? 6 : 0) + (b("zero_unpatched_kev_or_critical_cve") ? 6 : 0)
      - (hasAp("eol_runtime_or_framework") ? 10 : 0) - (hasAp("eol_database") ? 5 : 0)
      - (hasAp("unpatched_kev_or_critical_cve") ? 10 : 0) - (hasAp("vendored_legacy_libs_without_pm") ? 4 : 0),
    0, 25
  );

  const maturityScore = arch + iam + defense + supplyChain;
  const l3Blocked = hasAp("eol_runtime_or_framework") || hasAp("rbac_or_bfla_bypass") || hasAp("webroot_tunnel_or_webshell") || hasAp("systemic_sqli_or_dangerous_sinks");
  const maturityLevel = maturityScore >= 80 && !l3Blocked ? "L3" : maturityScore >= 60 ? "L2" : maturityScore >= 35 ? "L1" : "L0";

  const oneShot = i("one_shot_compromise_vectors");
  const zeroOneShot = oneShot === 0 && !hasAp("webroot_tunnel_or_webshell") && !hasAp("unpatched_kev_or_critical_cve") ? 25 : 0;
  const antiAuto = clamp((b("active_rate_limiting_verified") ? 10 : 0) + (b("waf_ips_or_strict_proxy_trust") ? 8 : 0) + (!hasAp("error_or_stack_trace_leak") ? 7 : 0), 0, 25);
  const blast = assetClass === "C0"
    ? clamp((b("stress_stable_under_load") ? 8 : 0) + (b("cache_control_no_store_verified") ? 5 : 0), 0, 25)
    : clamp(((b("auth_enforced_on_protected_routes") && !hasAp("rbac_or_bfla_bypass")) ? 8 : 0) + ((b("session_rotation_and_cookie_flags") && !hasAp("session_fixation")) ? 6 : 0) + (b("cache_control_no_store_verified") ? 5 : 0) + (b("stress_stable_under_load") ? 6 : 0), 0, 25);
  const cryptoSc = clamp((b("tls_and_dns_hardened") ? 8 : 0) + ((b("supported_runtime_and_framework") && !hasAp("eol_runtime_or_framework")) ? 7 : 0) + ((b("supported_database_and_cache") && !hasAp("eol_database")) ? 5 : 0) + ((b("zero_unpatched_kev_or_critical_cve") && !hasAp("unpatched_kev_or_critical_cve")) ? 5 : 0), 0, 25);
  const autoScore = zeroOneShot + antiAuto + blast + cryptoSc;
  const autoRating = zeroOneShot === 0 || autoScore < 35 ? "critical_exposure" : autoScore >= 80 ? "resilient" : autoScore >= 60 ? "defended" : "vulnerable";

  const crit = i("critical_findings");
  const high = i("high_findings");
  const med = i("medium_findings");
  const sqliFiles = i("systemic_sqli_files");
  const hasBankruptcy = (hasAp("eol_runtime_or_framework") && (sqliFiles >= 10 || crit >= 3 || hasAp("webroot_tunnel_or_webshell"))) || (sqliFiles >= 25 && !modernFw);

  const strategy = hasBankruptcy
    ? "rebuild_or_decommission"
    : crit > 0 || oneShot > 0 || hasAp("rbac_or_bfla_bypass") || sqliFiles >= 3 || ((assetClass === "C2" || assetClass === "C3") && (maturityLevel === "L0" || maturityLevel === "L1"))
      ? "refactor_and_harden"
      : high > 0 || med > 0 || apSet.size > 0
        ? "patch_and_harden"
        : "maintain_and_monitor";

  const fitness = assetClass === "C0" && crit === 0 && high === 0 && apSet.size === 0
    ? "static_non_transactional"
    : maturityLevel === "L0" || crit > 0 || oneShot > 0 || hasBankruptcy
      ? "non_production_prototype"
      : maturityLevel === "L3" && high === 0 && (autoRating === "resilient" || autoRating === "defended")
        ? "enterprise_critical_ready"
        : (maturityLevel === "L2" || maturityLevel === "L3") && high === 0
          ? "corporate_production"
          : "basic_operational";

  return {
    policy_version: POLICY_VERSION,
    control_id: "RIKKA-ARCH-01",
    calibration_status: "indicative_reference_weights_uncalibrated",
    asset_class: assetClass,
    comparable_with_transactional: assetClass !== "C0",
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
    production_fitness: fitness,
    remediation_strategy: strategy,
    anti_patterns_detected: [...apSet].sort(),
  };
}

export function exportSarif(findings: readonly Record<string, unknown>[], targetUri: string) {
  const rulesMap = new Map<string, Record<string, unknown>>();
  const results = findings.map((f) => {
    const ruleId = String(f.control_id ?? f.cwe_id ?? "RIKKA-FINDING");
    const title = redactSecrets(String(f.title ?? "Security Finding"));
    const sev = String(f.severity ?? "medium").toLowerCase();
    const level = sev === "critical" || sev === "high" ? "error" : sev === "medium" ? "warning" : "note";
    if (!rulesMap.has(ruleId)) {
      rulesMap.set(ruleId, {
        id: ruleId,
        shortDescription: { text: title },
      });
    }
    return {
      ruleId,
      level,
      message: { text: redactSecrets(String(f.condition ?? f.description ?? title)) },
      locations: [{ physicalLocation: { artifactLocation: { uri: String(f.file_path ?? targetUri) } } }],
    };
  });

  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "Rikka",
            version: POLICY_VERSION,
            informationUri: "https://github.com/ubenwisnu/rikka",
            rules: [...rulesMap.values()],
          },
        },
        results,
      },
    ],
  };
}
