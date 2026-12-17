---
name: rikka-va
description: >
  Evidence-based Vulnerability Assessment playbooks covering stack-aware progressive disclosure,
  Challenger false-positive triage, live primary-source CISA KEV & NIST NVD v2.0 correlation,
  OS-distro backport confidence grading, client-side supply-chain hygiene, RPKI, and Post-Quantum TLS.
layer: skill
agent: va
version: 1.5.2
author: Uben Wisnu
license: MIT
last_updated: 2026-12-17
---

# SKILL — Vulnerability Assessment Specialist (`va`)

> Stack-aware progressive disclosure playbooks, Challenger refutation criteria, primary-source threat-intelligence rules, and modern threat-surface checks aligned with `OWASP ASVS v4.0.3 / v5.0`, `CVSS v3.1 & v4.0`, `FIRST EPSS`, `CWE`, `ISO/IEC 27001:2022`, `NIST CSF 2.0`, and JSON Schemas (`schemas/scope.schema.json`, `schemas/assess.schema.json`, `schemas/challenge.schema.json`, `schemas/finding.schema.json`).
>
> **6-Layer Cognitive Assembly**: When activated standalone in an editor or via a host runner, always load sibling layers in order: `souls/va/SOUL.md` → `rules/va/RULES.md` → `skills/va/SKILL.md` → `styles/va/STYLE.md` → `workflows/va/WORKFLOW.md` → `memorys/va/MEMORY.md` + `memorys/attack-taxonomy/MEMORY.md` (or `.agents/{layer}/rikka/va/...` when synced).

---

## Playbook 1 — Stack-Aware Progressive Disclosure (Apply Only What Matches the Target)

- **Laravel / PHP Modern Frameworks**: Check read-only exposure of `/_ignition/health-check`, `/telescope`, `/horizon`, `/_debugbar/open`, `/log-viewer`, `/storage/logs/laravel.log`, `/.env`, `/composer.json`, `/composer.lock`, `APP_DEBUG` stack traces, session cookie flags (`HttpOnly`, `Secure`, `SameSite`), and `Content-Security-Policy` `frame-ancestors`/`base-uri`/`form-action`. **Collector Data-Minimization Rule**: When verifying sensitive files (`/.env`, backups, logs), cap collector reads (`<= 4 KiB`), redact structurally at collector ingress, and pass only HTTP status, SHA-256 hash, and boolean signature indicators—never forward raw secret file dumps to an LLM.
- **Legacy PHP / CodeIgniter / WordPress**: Check `/.git/HEAD`, `/phpinfo.php`, `/info.php`, `/config.php.bak`, `/config.php~`, `/backup.sql`, `/error_log`, `/application/config/database.php`, `/wp-content/debug.log`, `/wp-json/wp/v2/users`, `/uploads/` directory listing (`WSTG-CONF-04`), and raw PHP/SQL error disclosure (`display_errors`, `WSTG-ERRH-01`/`WSTG-ERRH-02`).
- **Nginx / Reverse Proxy / CDN Edge**: Audit header inheritance on static-asset `location` blocks (where `add_header Cache-Control` silently drops parent `X-Content-Type-Options: nosniff` and `Strict-Transport-Security`), `/nginx_status`, `/server-status`, pragmatic CSP tradeoffs (`'unsafe-inline'`/`'unsafe-eval'`/wildcards vs third-party compatibility), and apex-domain `DNS CAA`.
- **REST / GraphQL / Mobile Backends**: Check `/openapi.json`, `/swagger.json`, `/v3/api-docs`, `/actuator/env`, `/metrics`, GraphQL introspection (`WSTG-APIT-01`), credentialed `CORS` origin reflection (`Access-Control-Allow-Credentials: true`, `WSTG-CLNT-07`), and verbose JSON exception traces.
- **Network / Infrastructure / Servers**: Focus on perimeter isolation of management, plaintext, and database ports (`RIKKA-NET-01`: `TCP 21, 23, 445, 623, 902, 1433, 3306, 3389, 5432, 5900, 6379, 8006, 8291, 9200, 27017`), TLS 1.2/1.3 AEAD cipher strength (`WSTG-CRYP-01`), and X.509 certificate lifecycle.
- **Grey-Box Authenticated Surface & Stack-Scoped Runner Discipline**: On authenticated Grey-Box runs, inspect actual post-login `Set-Cookie` flags (`HttpOnly`, `Secure`, `SameSite`), post-login session ID rotation (`WSTG-SESS-03` / `CWE-384`), authenticated interior `Cache-Control: no-store` (`WSTG-ATHN-06`), and seed companion crawlers (`katana`, `ZAP`) from the authenticated landing route while excluding logout/mutating paths; scope CVE template passes strictly to detected stack tags so scans complete cleanly within timeout budgets.

---

## Playbook 2 — Challenger Second-Pass Triage (Anti-False-Positive Gate)

Before confirming any candidate finding, challenge it with three refutation questions and assign an explicit `evidence_state` (`verified`, `potential`, `observed`, `not_affected`, `inconclusive`):
1. Does the affected path belong to the **origin application** rather than CDN/edge infrastructure (`/cdn-cgi/*`)?
2. Does the HTTP response (`200` + verified content signature, passing **Dual-Canary Anti-Soft-200** checks against 2 random nonexistent paths + normalized SHA-256/length/title comparison + HTML-shell rejection for non-HTML artifacts, and never counting `401`/`403`/`429` access-control blocks as exposed files) prove an actual trust-boundary violation? Require strict word-bounded, format-specific markers (e.g., `<?php\b`, `\bnew\s+PDO\s*\(`, `<h1 class="p">PHP Version`, exact JSON/binary headers)—never bare substrings like `PDO`, `password`, or `"id":`.
3. Is the `CVSS v3.1` vector and `CWE` mapping proportional to demonstrated impact without double-penalizing controls covered upstream (such as `CSP frame-ancestors` replacing `X-Frame-Options`)?
4. **Edge/CDN & Public-Suffix Reconciliation**: Never flag Cloudflare Anycast proxy ports (`2082, 2083, 2086, 2087, 2095, 2096`) as origin cPanel/DB exposures; resolve registrable apex domains via a multi-label public suffix list (`dpdns.org`, `co.id`, `my.id`, `eu.org`, `github.io`, `pages.dev`) before `CAA`/`DMARC` checks; reconcile tool drift (suppressing `testssl.sh` `nosniff`/`CAA` false positives when verified final-200 HTTP/apex DNS checks pass); and deduplicate dependency advisories canonically by `GHSA-*`/`CVE-*` across lockfiles.

---

## Playbook 3 — Live Primary-Source CISA KEV, NIST NVD v2.0 & EOL Correlation

- **Mandatory Live Primary-Source Verification**: Every version-based vulnerability finding (`PHP`, `Nginx`, `Apache`, `OpenSSH`, `jQuery`, `Bootstrap`, `WordPress`, `MariaDB`, `MySQL`, `Exim`, `Redis`) must correlate against live or timestamp-cached **CISA Known Exploited Vulnerabilities (KEV)**, **NIST NVD REST API v2.0**, **FIRST EPSS**, or **Google OSV.dev / Trivy SBOM** feeds (running companion templates with non-intrusive flags such as `nuclei -etags dos,intrusive,fuzz -rl 25`). Never invent CVE IDs, and cite the primary feed verification date whenever provided in telemetry.
- **Dated Reference Examples (Snapshot 2026-12 — Always Re-Verify Against Live Feeds)**:
  - `CVE-2026-109618` (CVSS v3.1 `9.8`, CISA KEV) & `CVE-2026-109619` (CVSS v3.1 `8.1`, CISA KEV): PHP core OOM state-corruption & global request UAF (`php2shell` class) affecting PHP `< 8.2.35`, `< 8.3.36`, `< 8.4.27`, `< 8.5.12` (fixed in `8.2.35`, `8.3.36`, `8.4.27`, `8.5.12`).
  - `CVE-2026-129289` (`GHSA-qc49-hpvq-g2w6`, NIST NVD): PHP-FPM FastCGI unread request-body smuggling affecting PHP `< 8.2.36`, `< 8.3.37`, `< 8.4.28`, `< 8.5.13` (fixed in `8.2.36`, `8.3.37`, `8.4.28`, `8.5.13`).
  - `CVE-2019-11043` (CISA KEV Nginx + PHP-FPM `fastcgi_split_path_info`), `CVE-2023-44487` (CISA KEV HTTP/2 Rapid Reset), `CVE-2024-6387` (OpenSSH `regreSSHion`), and **End-of-Life (EOL)** software branches receiving zero upstream security patches.
- **OS-Distro Backport, Isolated DB EOL & Build-Time SCA Reachability Calibration**:
  - Enterprise Linux packages (`Ubuntu`, `Debian`, `RHEL`, `AlmaLinux`, `Alpine`) backport CVE fixes without incrementing upstream banner versions (e.g., `nginx/1.18.0 (Ubuntu)`). Grade banner-only matches as **`Confidence: Medium (Verify OS Backport via dpkg/rpm/apk or White-Box SBOM)`** rather than issuing an unverified Critical hard-cap.
  - **Network-Isolated Database EOL Calibration**: When an End-of-Life database/cache engine (`MariaDB`, `MySQL`, `PostgreSQL`, `Redis`) is detected via White-Box/Grey-Box specs **and** perimeter scanning confirms its service ports (`3306`, `5432`, `1433`, `1521`, `27017`, `6379`) are NOT publicly exposed, calibrate severity to **`Medium` (`AV:A/AC:H`, e.g., `5.8`)** rather than `High` (`7.5`); keep `High` (`7.5+`) when a database port is exposed.
  - **Build-Time / Dev-Server-Only SCA Reachability**: When `OSV-Scanner` or `Trivy` flags a development-server-only advisory in a build-time frontend bundler (`vite`, `webpack-dev-server`, `esbuild`, `rollup`, `laravel-vite-plugin`, `storybook`, `vitest`, `jest`) on a compiled production application without an exposed dev server, calibrate severity to **`Low` (`AV:L/AC:H`, Build-Time / Dev Server Only)** while keeping **full Critical/High severity** on all runtime server libraries (`laravel/*`, `symfony/*`, `phpoffice/*`, `phenx/*`, `next`, `express`, `django`, `fastapi`, `axios`, `jquery`).

---

## Playbook 4 — Vendor Negligence, Client-Side Bundle & Supply-Chain Hygiene (`RIKKA-CLNT-01`)

- **Production Source-Map Exposure (`CWE-540`, `RIKKA-CLNT-01`)**: Verify whether `/assets/*.js` exposes downloadable `.js.map` files (`HTTP 200` with `"version":3` and `"sources"`), leaking full proprietary frontend source code.
- **Hardcoded Secrets in Client Bundles (`CWE-798`, `RIKKA-CLNT-01` / Gitleaks)**: Detect leaked cloud keys, payment gateway secrets, bot tokens, private keys, or internal `RFC1918` endpoints inside public JS/HTML—**always redact matches (`[REDACTED]`)** before prompt/report serialization.
- **Third-Party Script Supply-Chain Risk (`CWE-829`, `RIKKA-CLNT-01`)**: Flag unpinned `@latest` CDN URLs, high-risk polyfill domains, or third-party scripts loaded on authenticated/transactional pages without Subresource Integrity (`integrity="sha384-..."`).
- **Non-Destructive Upload & FastCGI Precursors (`WSTG-CONF-06`, `WSTG-CONF-09`, `CWE-434` / `CWE-436`)**: Passively check via `HTTP OPTIONS` whether `/uploads/` or `/storage/` advertises write verbs (`PUT`, `MOVE`, `PROPFIND`) and whether `/index.php/nonexistent.ico` triggers PHP execution (`cgi.fix_pathinfo=1`) **without ever uploading a file**.

---

## Playbook 5 — Advanced Threat Surface (Identity, BMC/Edge, BOLA/SSRF, RPKI & Post-Quantum)

- **Identity & Session-Replay Window (`RIKKA-IDN-01`, `WSTG-SESS-02`)**: Inspect `/.well-known/openid-configuration` for deprecated `implicit`/`password` grants or missing `PKCE S256`, record positive `FIDO2/WebAuthn Passkey` presence, flag session cookies with `Max-Age`/`Expires > 30 days`, and flag unencrypted serialized PHP/Java objects (`O:\d+:"` / `rO0AB`) in `Set-Cookie` (`CWE-502`).
- **Out-of-Band Management & Edge Appliances (`WSTG-CONF-05`)**: Flag signature-verified public exposure of admin/BMC/hypervisor consoles (`Redfish /redfish/v1/`, `iDRAC`, `iLO`, `VMware ESXi /ui/`, `Proxmox`, `RouterOS WebFig`) as `High`, and note internet-facing VPN/firewall portals (`Fortinet`, `Ivanti`, `Citrix`, `Palo Alto`) for strict CISA KEV patch SLA enforcement.
- **BOLA & SSRF Surface Mapping (`WSTG-ATHZ-04`, `WSTG-INPV-19`)**: Record sequential numeric object IDs (`/api/v1/orders/123`) and URL-fetching parameters (`url`, `webhook`, `callback`, `fetch`) honestly as `potential` (`needs_validation`) candidates—**never send SSRF payloads**.
- **BGP RPKI & Post-Quantum TLS 1.3 (`RIKKA-CRYP-01`)**: Validate public IP prefix **RPKI ROA** status (`RFC 6811`, `valid` vs `invalid`) and check TLS 1.3 hybrid post-quantum key-exchange readiness (**`X25519MLKEM768` — NIST FIPS 203 ML-KEM + IETF RFC 10024**) as a strategic `Informational` crypto-agility indicator.

---

## Playbook 6 — Defensive API, Auth/SSO & Supply-Chain / SBOM Checklists (`RIKKA-API-01`, `RIKKA-AUTH-01`, `RIKKA-SUP-01`)

All checks below remain strictly read-only and non-destructive; never issue state-mutating writes, mass-assignment payloads, token forgery attacks, or exploitation scripts.

- **API Security Defensive Audit (`RIKKA-API-01`, `WSTG-APIT-01`, `WSTG-CLNT-07`)**:
  - Inspect read-only schema and documentation exposure (`/openapi.json`, `/swagger.json`, `/v3/api-docs`, GraphQL introspection `WSTG-APIT-01`) and shadow/deprecated API versions (`/api/v1` still active alongside `/api/v2`, OWASP API8/API9).
  - Review read-only JSON responses for excessive object property disclosure (BOPLA / OWASP API3, e.g., internal hashes, PII fields, or role flags leaking beyond UI need) and verbose exception traces (`WSTG-ERRH-01`/`WSTG-ERRH-02`).
  - Record sequential numeric resource routes (`/api/v1/orders/123`, OWASP API1 BOLA candidates) as `potential` (`needs_validation`) unless verified via authorized multi-account read-only comparison, verify presence of rate-limit telemetry (`X-RateLimit-*` / `Retry-After` / `HTTP 429`, OWASP API4), and check credentialed `CORS` origin reflection (`WSTG-CLNT-07`).
- **Federated Auth, SSO, OAuth 2.1 / OIDC / SAML / JWT Audit (`RIKKA-AUTH-01`, `RIKKA-IDN-01`, `WSTG-SESS-02`, `WSTG-SESS-03`)**:
  - Audit OIDC/OAuth discovery metadata (`/.well-known/openid-configuration`, `jwks_uri`) to confirm deprecated `implicit` and `password` grants are disabled and `PKCE S256` is advertised (`OWASP ASVS V2/V3`).
  - Verify strict exact-match `redirect_uri` policy (no wildcard host/path drift or open redirects `WSTG-CLNT-04`), and passively inspect observed JWT headers for unsafe algorithm metadata (`alg: none`, unexpected symmetric fallback, opaque `kid` hygiene) and bounded token expiration (`exp`).
  - On Grey-Box/White-Box runs, verify pre/post-login session ID rotation (`WSTG-SESS-03`, comparing SHA-256 hashes only), post-login `HttpOnly`/`Secure`/`SameSite` cookie attributes (`WSTG-SESS-02`), authenticated `Cache-Control: no-store` (`WSTG-ATHN-06`), SSO logout/revocation propagation (`WSTG-SESS-06`), and RBAC middleware consistency.
- **Supply-Chain, Dependency Lockfile SBOM & CI/CD Audit (`RIKKA-SUP-01`, `RIKKA-CLNT-01`)**:
  - When authorized repository, container, or lockfile access is available (White-Box / Grey-Box), generate CycloneDX/SPDX SBOMs from lockfiles (`composer.lock`, `package-lock.json`, `pnpm-lock.yaml`, `requirements.txt`, `go.sum`, `Cargo.lock`) and correlate findings via **Trivy** or **OSV-Scanner** against **CISA KEV** and **FIRST EPSS**.
  - Flag End-of-Life (EOL) runtimes, frameworks, and frontend libraries (`CWE-1104`), unpinned third-party CDN scripts lacking Subresource Integrity (`SRI`, `CWE-829`), exposed production `.js.map` source maps (`CWE-540`), hardcoded secrets (always redacted at collector ingress, `CWE-798`), and CI/CD workflows lacking commit-SHA action pinning or least-privilege `permissions: read`.
- **AI / LLM & MCP Server Defensive Audit (`RIKKA-AI-01`)**:
  - Passively audit AI/LLM endpoints and Model Context Protocol (MCP) servers for unauthenticated tool exposure, untrusted data mixed into system prompts without delimiter fencing (`MITRE ATLAS AML.T0051`), overly broad write/shell tool permissions (excessive agency), unredacted secrets in LLM telemetry/prompts, and unsanitized model output rendering (XSS/SSRF).
- **White-Box Taint Witness, Malware/Secret Hunter, Polyglot SAST & SARIF v2.1.0 Provenance (`schemas/finding.schema.json`)**:
  - When authorized read-only source access is provided (local path, shallow Git HTTPS/SSH clone, or read-only SSH/SFTP snapshot excluding `.env*`, framework `system/` cores, third-party asset bundles, and binaries—while still inspecting upload/media directories strictly for planted executable scripts `*.php/*.phtml/*.phar/*.jsp/*.aspx` and flagging leftover webroot `*.sql/*.bak/*~` artifacts by metadata only), execute **four layered static/contextual stages**:
    1. **Malware, Webshell, Backdoor & Supply-Chain Hook Hunter (`CWE-506`, `CWE-434`)**: Hunt obfuscated `eval/assert(base64_decode/gzinflate/str_rot13)`, `preg_replace('/.../e')`, superglobal dynamic execution, file droppers, reverse shells (`/dev/tcp`, `fsockopen`), known webshell signatures, executable scripts planted in upload/media directories or double extensions (`*.jpg.php`), JS obfuscated skimmers/crypto-miners, and anomalous `composer.json`/`package.json` `scripts`/`autoload.files` hooks.
    2. **Deep Cross-Language Secret Hunter (`CWE-798`, `CWE-321`)**: Hunt PEM private keys, AWS/Stripe/GitHub/Google/Slack/SendGrid keys, literal DB/Broker DSN passwords, hardcoded JWTs, and client-exposed `NEXT_PUBLIC_*`/`VITE_*` secrets across all source/config files—always redacting matched secrets before persistence.
    3. **Framework Sharp-Edges & 100+ Rule Polyglot SAST**: Cover **PHP Native** (`extract($_REQUEST)`, Type Juggling `==`, arbitrary `unlink`/`readfile`, weak PRNG), **CodeIgniter 3/4** (missing controller auth, `Filters.php` CSRF, `Cookie.php`, `$allowedFields` privilege columns, `escape=FALSE`), **Laravel/Livewire** (`TrustProxies` wildcard `X-Forwarded-Host`, `$guarded=[]`, `DB::unprepared`/`whereRaw`, CSRF wildcard `except`, Livewire unauth mutating actions, `response()->download`, Open Redirect), **JS/TS** (`eval`/`Function`, `jwt.decode` without `verify`, Vue `v-html`, Prototype Pollution, NoSQLi, CORS, SSRF), **Go** (`template.HTML`, `ParseUnverified`, `ListenAndServe` Slowloris), **Rust**, **Java/Spring** (`csrf().disable()`, `/actuator/** permitAll`, SpEL), **Flutter/Dart** (WebView unrestricted, `SharedPreferences` secrets), **Python** (SSTI `render_template_string`, Django `DEBUG`/`mark_safe`, `extractall` Zip/Tar Slip), and **Dockerfile/CI-CD IaC** + lockfile SCA (**Trivy/OSV-Scanner/OSV.dev + FIRST EPSS + endoflife.date**).
    4. **Stage-2 Contextual Deep Code Review**: Read-and-reason review of highest-risk files (`Auth`, `Middleware/RBAC`, `Upload/Download`, core transactional/business controllers, `Routes`) under `AML.T0051` fencing to surface Business Logic Flaws, Contextual IDOR/BOLA, and TOCTOU Race Conditions—enforcing a strict **zero-hallucination gate** that rejects any finding whose file path or line number cannot be verified inside the acquired workspace.
  - Attach a structured `whitebox_witness` object (`commit_sha`, `source`, `sink`, `dataflow_path`, `guard_status`, `file_path`, `line_start`, `snippet_hash_sha256`), record ruled-out leads with explicit `kill_reason` & `guard_status` in `schemas/challenge.schema.json`, and surface explicit `coverage_caveats` whenever requested White-Box or Form Auth execution fails so posture scores remain honest and export cleanly to **OASIS SARIF v2.1.0**.

- **4-Dimensional Architectural Maturity & Anti-Pattern Evidence (`RIKKA-ARCH-01`)**: Record deterministic positive security engineering controls (ORM/prepared statements, structured validation, enforced auth/RBAC policies, SSO/PKCE/MFA, active rate-limiting, CSRF, lockfile SBOM, supported runtime/DB) alongside verified framework misuse anti-patterns (`TrustProxies='*'`, `$guarded=[]`, raw SQL, `extract()`, `eval`, weak MD5/SHA1 password hashing, stack-trace disclosure, webroot tunnels/webshells, EOL stacks) so `evaluate_maturity_profile` (`schemas/maturity.schema.json`) scores Asset Complexity Class (`C0`–`C3`), Engineering Maturity (`L0`–`L3`), Automated-Threat Resilience, and Production Fitness objectively without crediting framework labels blindly or granting free credit to `N/A` domains on static sites.

---

## Playbook 7 — Dynamic Standards & Regulatory Mapping

Connect verified findings to `OWASP ASVS v4.0`, `OWASP API Security Top 10:2023`, `CWE`, `CVSS v3.1`, `ISO/IEC 27001:2022 (A.8.8, A.8.20, A.8.24, A.8.28, A.8.29, A.8.30)`, `NIST CSF 2.0`, and any jurisdiction- or sector-specific frameworks injected at runtime via `regulatory_context`.
