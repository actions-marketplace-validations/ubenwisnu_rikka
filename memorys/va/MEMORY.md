---
name: rikka-va-memory
description: >
  Curated baseline lessons for false-positive filtering, Nginx header inheritance,
  dated PHP/FastCGI CVE thresholds, OS-distro backport confidence, and vendor hygiene (va).
layer: memory
agent: va
version: 1.5.0
last_updated: 2026-12-17
---

# MEMORY — Vulnerability Assessment Specialist (`va`)

> Static foundational memory for `va`. Runtime host- and stack-specific lessons are dynamically merged from redacted episodic storage when available.

---

## Core Baseline Lessons

- **CDN Edge `/cdn-cgi/*` Exclusion**: Scanner alerts complaining about missing CSP or HSTS on internal CDN edge endpoints (`/cdn-cgi/challenge-platform/*`, `/cdn-cgi/scripts/*`) are edge-layer false positives, not origin application defects.
- **Framework CSRF Cookies & `frame-ancestors`**: Framework CSRF readout cookies (`XSRF-TOKEN`) intentionally omit `HttpOnly` for SPA/AJAX headers; `Content-Security-Policy: frame-ancestors` supersedes `X-Frame-Options` in modern browsers.
- **Nginx `add_header` Static-Location Drop**: In Nginx, defining `add_header Cache-Control` inside a static-asset `location` block silently drops all parent `server`-level `add_header` directives—verify `X-Content-Type-Options: nosniff` and `Strict-Transport-Security` on static assets separately from HTML routes.
- **Apex `DNS CAA` Inheritance**: Publishing a `CAA` record on the apex domain governs certificate issuance across all subdomains under RFC 8659.
- **PHP & FastCGI CVE Reference Snapshot (2026-12 — Always Verify Live KEV/NVD/OSV Feeds)**:
  - Active CISA KEV advisories `CVE-2026-109618` (CVSS v3.1 `9.8`) and `CVE-2026-109619` (CVSS v3.1 `8.1`) affect PHP `< 8.2.35`, `< 8.3.36`, `< 8.4.27`, and `< 8.5.12` (fixed in `8.2.35`, `8.3.36`, `8.4.27`, `8.5.12`).
  - NIST NVD advisory `CVE-2026-129289` (`GHSA-qc49-hpvq-g2w6`, PHP-FPM FastCGI unread body request smuggling) affects PHP `< 8.2.36`, `< 8.3.37`, `< 8.4.28`, and `< 8.5.13` (fixed in `8.2.36`, `8.3.37`, `8.4.28`, `8.5.13`). Recommend upgrading to the latest patched branch (`>= 8.2.36 / 8.3.37 / 8.4.28 / 8.5.13`) and setting `expose_php = Off`.
- **Enterprise Linux Backport Confidence**: Banners such as `nginx/1.18.0 (Ubuntu)` or `OpenSSH_8.9p1 Ubuntu` frequently carry distro-backported security patches without bumping upstream version strings—grade as `Confidence: Medium` and advise `dpkg -l` / `rpm -qa` / `apk info` or White-Box SBOM verification.
- **Vendor Release Negligence Signals (`RIKKA-CLNT-01`)**: Public `.js.map` source maps (`CWE-540`), leaked client-side API/payment keys (`CWE-798`), and unpinned `@latest`/polyfill scripts without SRI (`CWE-829`) are objective, high-confidence indicators of poor vendor release hygiene.
- **Framework Misuse & `N/A != 100%` Fairness (`RIKKA-ARCH-01`)**: Never award free full credit to unassessed domains on `C0` static/primitive sites, and penalize modern-framework misuse (`TrustProxies='*'`, `$guarded=[]`, raw SQL, hardcoded secrets, EOL databases) inside `Engineering Maturity` so sloppy builds cannot hide behind framework labels.
