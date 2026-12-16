# Security Policy, Threat Model & Non-Destructive Rules of Engagement

## 1. Authorized Defensive Scope & Machine-Readable RoE (`schemas/scope.schema.json`)

**Rikka** (`ubenwisnu/rikka`) is a **defensive, evidence-gated 6-layer cognitive knowledge framework** for authorized security and resilience assessments. Every cognitive layer, JSON Schema, and reference host guard enforces strict **Non-Destructive Rules of Engagement (RoE)**:

1. **Written & Machine-Checked Authorization**: Only assess systems, domains, APIs, and infrastructure covered by a valid, non-expired authorization manifest (`schemas/scope.schema.json`). Default to `probing_mode: "passive_only"` unless `"active_readonly"` is explicitly approved.
2. **Zero Exploitation / Zero Mutation**: Rikka never generates weaponized exploit payloads, reverse shells, destructive SQL/command injections, file uploads/webshells, credential brute-force attacks, or unauthorized DoS floods.
3. **Mandatory Load-Test Kill-Switches (`stress`)**: Spike and soak `k6` runs require explicit `stress_kill_switch` thresholds (`abortOnFail: true` when `HTTP 5xx` or timeout ratios breach safety limits) and written maintenance-window sign-off before targeting `Production`.
4. **Non-Intrusive Companion Scanner Configurations**:
   - **OWASP ZAP**: Run in passive/baseline mode (`zap-baseline.py`) without destructive active-attack scanners.
   - **Nuclei**: Exclude intrusive tags (`-etags dos,intrusive,fuzz`) and enforce explicit rate caps (`-rl 25`).
   - **Katana / ffuf**: Enforce bounded crawl depth, `GET`/`HEAD` only, and strict RPS caps (`-rate 15`).

---

## 2. Architectural Threat Model & Security Boundaries

| Threat Vector | Residual Risk If Prompt-Only | Mandatory Deterministic Mitigation in Host Runner |
|---|---|---|
| **SSRF, DNS Rebinding, Redirects, Ports & IP Obfuscation** (e.g., `::ffff:169.254.169.254`, `0177.0.0.1`, `2130706433`, `:8443`, or `302` redirect to internal metadata) | Critical | `RikkaGuard::validateReadOnlyRequest()` enforces `GET`/`HEAD`/`OPTIONS`, explicit `allowedPorts` (`[80, 443]` default), host allowlists, full IANA non-global IPv4/IPv6/mapped-IPv4/CGNAT/obfuscated-IP blocking, pre-connection DNS `A`/`AAAA` resolution pinning (`resolveDns: true`), and `follow_redirects: false`, backed by an OS/container egress firewall. |
| **LLM Proposes State-Mutating GET Path** (e.g., `/%252e%252e/etc/passwd`, `/deleteUser`, `/api/userdelete`) | High | Enforce `allowed_path_prefixes` catalog allowlists where possible, plus 3-pass URL-decoding, camelCase splitting, and 35-token/14-substring checks from `standards/mutating-tokens.json`. |
| **Raw Target Secrets Leaked to Third-Party LLM API** (e.g., `/.env`, JSON `{"password": "..."}`, `Cookie`, DSN URLs, `sk_live_`, `AIza`) | High | Cap collector reads (`<= 4 KiB`), never forward raw `/.env` dumps to an LLM (record HTTP status, SHA-256 hash, and boolean signature flags only), and run recursive pre-JSON key+value redaction (`sanitizeStructure()`). |
| **Payload Truncation Corrupts JSON or UTF-8** | Medium | `wrapUntrustedTelemetry()` caps array/key/string sizes before serialization and wraps oversized payloads in a valid UTF-8 JSON envelope (`{"_truncated": true, "original_bytes": ..., "preview": "..."}`). |
| **Indirect Prompt Injection & Confused-Deputy Exfiltration (`MITRE ATLAS AML.T0051`)** | Medium–High | Use per-session random delimiter nonces (`sessionNonce` → `<untrusted_target_telemetry_NONCE>`), strip Unicode Tag/BiDi smuggling characters, strip Markdown/HTML image beacons, and render reports through an HTML sanitizer (DOMPurify/bleach) under `Content-Security-Policy: default-src 'none'; img-src 'self';`. |
| **Malicious Workspace Symlink or Poisoned `.rikka-manifest`** | Medium | `RikkaGuard` and `scripts/sync-to-project.sh` inspect every ancestor directory segment for symlinks (`assert_no_symlink_chain`) and verify canonical path containment inside the project root. |

---

## 3. Known Limitations & Atomic Transport Usage

- **Host-runner responsibilities**: Always invoke the atomic transport adapter (`executeScopedReadOnlyRequest()` in PHP/TypeScript/Go or `execute_scoped_readonly_request()` in Python) rather than calling `scopeAllowsRequest()` and an unpinned HTTP client separately. The atomic adapter enforces: (a) `scopeAllowsAndResolveRequest()` with mandatory DNS A/AAAA pre-resolution and non-global IP/NAT64 (`64:ff9b::/96` & `64:ff9b:1::/48`) blocking, (b) direct socket dialing to `pinned_ips[0]` while keeping the original hostname for TLS SNI/certificate verification, (c) `follow_redirects: false` and immunity to `HTTP_PROXY`/`HTTPS_PROXY` environment variables, and (d) bounded body reads with dual-hash provenance (`raw_sha256` and `redacted_sha256`). Hosts still MUST generate `sessionNonce` via a CSPRNG (never reusing it across sessions) and pair host guards with an OS/container egress firewall and rate limiter.
- **Prompt-level rules are not security boundaries**: Markdown `RULES` labelled "immutable" can still be influenced by model context; critical controls live in the deterministic guards, atomic transport adapter, and JSON Schemas above.
- **Heuristic scanners**: The Markdown prompt-injection scan in `tests/run-tests.py` is a heuristic detector, not a formal proof.
- **Not a Replacement for Dedicated Scanners or Accredited Human Auditors**: Formal compliance certifications (PCI DSS v4.0.1 QSA, ISO/IEC 27001 certification audits) require accredited human auditors.
- **HTTP `GET` Semantics Depend on Target Design**: Poorly designed legacy targets can mutate state on `GET`. Combine `mutating-tokens.json` with `probing_mode: "passive_only"` or `allowed_path_prefixes` on unfamiliar legacy systems.
- **Regex Redaction Is Defense-in-Depth**: Anchored key and pattern redaction must always be paired with collector-side data minimization.

---

## 4. Reporting a Vulnerability & Response SLA

- Report privately via **GitHub Security Advisories**: `https://github.com/ubenwisnu/rikka/security/advisories/new`.
- **Triage SLA**: Acknowledgment within **48 hours**; verified fix and regression test targeted within **7 days**, credited in `CHANGELOG.md`.
