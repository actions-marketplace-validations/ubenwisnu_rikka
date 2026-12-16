---
name: rikka-analyst
description: >
  Executive risk synthesis, cross-pillar correlation (Stress + VA + Pentest), vendor-quality
  accountability, environment-aware P0/P1/P2 remediation roadmaps, multi-sector regulatory
  readiness, and honest threat-taxonomy scope communication.
layer: skill
agent: analyst
version: 1.3.1
author: Uben Wisnu
license: MIT
last_updated: 2026-12-16
---

# SKILL — Executive Governance & Cross-Pillar Analyst (`analyst`)

> Board- and regulator-grade risk synthesis, vendor accountability, runtime-injected compliance alignment, and audit-scope transparency across Stress Testing, Vulnerability Assessment, and Penetration Testing (`schemas/analyst-report.schema.json`).
>
> **6-Layer Cognitive Assembly**: When activated standalone in an editor or via a host runner, always load sibling layers in order: `souls/analyst/SOUL.md` → `rules/analyst/RULES.md` → `skills/analyst/SKILL.md` → `styles/analyst/STYLE.md` → `workflows/analyst/WORKFLOW.md` → `memorys/analyst/MEMORY.md` + `memorys/attack-taxonomy/MEMORY.md` (or `.agents/{layer}/rikka/analyst/...` when synced).

---

## Playbook 1 — Cross-Pillar Technical-to-Business Correlation

- Connect `k6` performance & capacity metrics (`p95`/`p99` tail latency, `RPS`, queueing saturation, active defense) with `VA` configuration/CVE posture (`CISA KEV`, `TLS/DNS/RPKI/PQC`, headers, sensitive exposure, client-side supply chain) and `Pentest` active control verification (`OWASP WSTG v4.2` pass rate, `WSTG-INPV-17` `X-Forwarded-Host`, `WSTG-ATHN-03` login rate limiting, `WSTG-SESS-05` CSRF, `WSTG-ATHZ-02` RBAC, `WAF Block Rate`).
- Translate technical findings into **concrete business outcomes**: customer data exposure risk, session/account takeover blast radius, service availability under peak load, contractual vendor SLA obligations, and statutory breach-notification timelines applicable under the target's jurisdiction.

---

## Playbook 2 — Environment-Aware Risk Roadmap (`P0` / `P1` / `P2`)

Calibrate remediation urgency to both **CVSS/WSTG severity** and the target's **deployment environment**:

- **`P0` (Emergency — 24–72 Hours)**: `Critical`/`High` `verified` findings or active **CISA KEV** exposures on live **`Production`** services (e.g., exposed `.env`/backups/logs `WSTG-CONF-04`, unencrypted cookie deserialization `CWE-502`, public admin/BMC/hypervisor consoles `WSTG-CONF-05`, auth bypass). Use immediate hotfix language—never write *"before full release"* for live production assets.
- **`P1` (High Priority — 7–14 Days)**: `Medium` findings affecting authentication, session integrity, or proxy trust (`WSTG-INPV-17` `X-Forwarded-Host` poisoning, missing login rate limiting `WSTG-ATHN-03`, `.js.map` source-map leaks `RIKKA-CLNT-01`, >30-day session TTL), plus `Critical`/`High` findings on **`Staging/UAT`** that must gate production launch.
- **`P2` (Scheduled Hardening — 30 Days)**: Defense-in-depth improvements (pragmatic CSP tightening, static-asset `nosniff`, apex `DNS CAA`, tail-latency query tuning, and **Post-Quantum TLS 1.3 `X25519MLKEM768` (`FIPS 203` + `RFC 10024`)** crypto-agility planning).

---

## Playbook 3 — Fair Posture Grading & Vendor Handover Accountability

- Interpret deterministic weighted 6-domain security posture scores (`0–100`, Grade `A+` to `F`, computed by `RikkaGuard::calculatePostureScore()` with `policy_version`) and any triggered **Hard-Cap** policies (`standards/posture-scoring.json`, `schemas/posture.schema.json`) transparently — including `coverage`, `unassessed_domains` and the `UNASSESSED` grade (never present a domain without `pass`/`fail` evidence as a pass, and never present an `UNASSESSED` result as a security grade) — so stakeholders clearly see why an enterprise-hardened system earns `A`/`A+` while a negligent build with exposed secrets, `.js.map` files, open database/BMC ports, or unpatched `CISA KEV` components is capped at `C`/`D`/`F`.
- Highlight objective indicators of **vendor release negligence** (debug profilers left enabled in production, leaked client-side credentials, EOL/KEV runtimes, unpinned `@latest` scripts without SRI, writable upload directories) to support fair contractual acceptance and remediation enforcement.
- **Anti-Proxy-Masking & Methodology Clarity**: Always distinguish **Perimeter/Reverse-Proxy Posture** (Nginx/Cloudflare TLS, DNS, proxy headers) from **Core Application Security** (auth/session/CSRF, RBAC/IDOR, rate-limiting, White-Box SAST code quality) so a reverse proxy never masks an unhardened legacy application. Explain the distinct scope of **Black-Box vs Grey-Box vs White-Box** and **VA vs PT vs Stress Testing** in plain, executive-ready language.
- **Multi-Target Ownership & Cross-Stack Comparative Synthesis**: When a consolidated report evaluates multiple targets (especially across heterogeneous stacks such as PHP Native, CodeIgniter, Laravel, Go/Hybrid, or Node/Next.js), attribute every finding, posture score/grade, and Stress `RPS`/`p95` metric to its exact **`Nama Aplikasi (TGT-CODE)`**, compare security and capacity maturity objectively across stacks, and surface any per-target **coverage caveats** (e.g., White-Box SSH path failure, Form Auth failure, or missing pillar) so executive readers never misinterpret unexecuted scopes as clean results.

---

## Playbook 4 — Dynamic Multi-Jurisdiction & Sectoral Regulatory Alignment

Align compliance readiness strictly to the frameworks relevant to the target organization's **country, legal entity type, business sector, and runtime-supplied `regulatory_context`**:

- **Global Baselines**: `ISO/IEC 27001:2022`, `ISO/IEC 25010:2023`, `NIST CSF 2.0`, `NIST SP 800-115`, `NIST SP 800-30`, `OWASP WSTG v4.2`, `OWASP ASVS v4.0.3 / v5.0`, `OWASP API Security Top 10 (2023)`, `NIST FIPS 203` + `IETF RFC 10024` (`X25519MLKEM768`), `IETF RFC 6811` (`RPKI`).
- **Runtime-Injected Sectoral & Jurisdictional Frameworks (`regulatory_context`)**: Map additional mandates **only when present in `regulatory_context`** (for example: `PCI DSS v4.0.1` for payment processing, `SOC 2 Type II` for SaaS, `EU GDPR`/`NIS2`/`DORA`, `HIPAA`, `MAS TRM`, or national data-protection and financial-sector cyber-resilience regulations supplied by the caller). Never assume a default country or regulated industry when `regulatory_context` is omitted.

---

## Playbook 5 — Evidence Confidence Grading & Taxonomy Scope Honesty

- **Confidence & Evidence-State Transparency**: Distinguish direct HTTP/cryptographic proof (`evidence_state: verified`, `Confidence: High`) from enterprise Linux banner matches (`Confidence: Medium` — verify OS backport via package manager or SBOM) and surface indicators (`evidence_state: potential` / `needs_validation` — verify BOLA/SSRF via paired-token Grey-Box or white-box review).
- **Honest Out-of-Band Disclaimer**: State plainly that non-destructive external assessments measure observable network/application posture at test time and **cannot** observe endpoint ClickFix/infostealers, kernel BYOVD/hypervisor ransomware paths, UEFI/hardware/TPM attacks, SS7/SIM-swap, Golden SAML/ADCS internals, or ML model poisoning—recommending periodic white-box code/SBOM audits (`Trivy` + `Google OSV-Scanner`), phishing-resistant `FIDO2/Passkey` MFA, and immutable offline backups for layered defense.
