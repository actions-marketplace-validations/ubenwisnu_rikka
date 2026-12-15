# End-to-End Anonymized Assessment Walkthrough (`ASM-DEMO-2026-01`)

This illustrative walkthrough demonstrates a complete, vendor-neutral, non-destructive security assessment flow across **Rikka v1.3.0**—from machine-readable authorization (`scope.schema.json`), collector-side secret redaction, and Mode 1 (`assess`) planning to Mode 2 (`challenge`) refutation, canonical `finding` provenance backed by the real synthetic fixture [`examples/fixtures/app.js.map.sample`](fixtures/app.js.map.sample), deterministic 6-domain `posture` calculation, and Mode 3 (`analyst`) executive synthesis.

> Every JSON payload and SHA-256 artifact hash in this document is automatically verified against `schemas/*.schema.json` and `examples/fixtures/app.js.map.sample` by `tests/run-tests.py`.

---

## 1. Machine-Readable Authorization & RoE Scope (`schemas/scope.schema.json`)

```json
{
  "scope_id": "TARGET-PORTAL-STG",
  "roe_reference": "ROE-2026-STG-014",
  "authorized_by": "VP of Engineering (Synthetic Demo)",
  "valid_from": "2026-12-15T00:00:00Z",
  "valid_until": "2026-12-22T23:59:59Z",
  "environment": "Staging",
  "probing_mode": "active_readonly",
  "authorized_hosts": ["portal.example.org"],
  "allowed_ports": [443],
  "allowed_path_prefixes": ["/", "/build/assets/", "/_ignition/"],
  "allow_private_targets": false,
  "follow_redirects": false,
  "max_requests_per_second": 10.0,
  "stress_kill_switch": {
    "abort_on_breach": true,
    "max_5xx_ratio": 0.05,
    "max_p99_ms": 4000,
    "maintenance_window_approved": true
  }
}
```

---

## 2. Mode 1 — Read-Only Check Plan (`schemas/assess.schema.json`)

```json
{
  "assessment_id": "ASM-DEMO-2026-01",
  "agent_id": "va",
  "detected_stack": ["nginx", "laravel", "cloudflare", "ubuntu"],
  "risk_hypotheses": [
    "Verify whether production source maps (.js.map) are publicly downloadable under /build/assets/.",
    "Verify whether /.env returns an origin configuration file or an SPA HTML soft-404 shell.",
    "Check whether Nginx static asset locations drop parent X-Content-Type-Options and HSTS headers."
  ],
  "candidate_readonly_paths": [
    "/.env",
    "/build/assets/app.js.map",
    "/_ignition/health-check"
  ],
  "header_focus_notes": [
    "Compare HSTS and X-Content-Type-Options between HTML root / and static /build/assets/*.js."
  ],
  "recommended_defensive_tags": ["laravel", "nginx", "headers", "exposure"],
  "limitations": [
    "External read-only probes cannot inspect host dpkg patch levels or multi-account BOLA ownership."
  ]
}
```

---

## 3. Mode 2 — Challenger Second-Pass Verification (`schemas/challenge.schema.json`)

After `RikkaGuard::validateReadOnlyRequest()` executes bounded `GET` probes (`follow_redirects: false`, DNS A/AAAA verified global):
- `GET /.env` returned `HTTP 200` (`text/html`), matching the SHA-256 hash of `/` (SPA soft-404) → **rejected**.
- `GET /build/assets/app.js.map` returned the exact synthetic SourceMap v3 artifact [`examples/fixtures/app.js.map.sample`](fixtures/app.js.map.sample) (`SHA-256: cfb5588d1ad98ead07ff6451c5e1ab0314c4107954fa9e4225135b41bdbcf299`) → **confirmed** with mandatory structured `evidenceProvenance` object (`EV-001`).
- `TCP/22` banner `OpenSSH_8.9p1 Ubuntu-3ubuntu0.10` matched an upstream version range on an Ubuntu LTS package → graded **`Confidence: Medium`**.

```json
{
  "assessment_id": "ASM-DEMO-2026-01",
  "agent_id": "va",
  "decisions": [
    {
      "finding_id": "F-CAND-01",
      "verdict": "rejected_false_positive",
      "evidence_state": "not_affected",
      "confidence": "High",
      "reason": "GET /.env returned HTTP 200 text/html with identical body hash to the SPA root shell (soft-404)."
    },
    {
      "finding_id": "F-001",
      "verdict": "confirmed",
      "evidence_state": "verified",
      "confidence": "High",
      "reason": "GET /build/assets/app.js.map returned HTTP 200 with valid SourceMap v3 JSON exposing original frontend source tree.",
      "evidence_refs": [
        {
          "evidence_id": "EV-001",
          "source": "bundle_inspection",
          "collected_at": "2026-12-15T08:15:00Z",
          "tool": "httpx",
          "tool_version": "1.6.10",
          "sha256": "cfb5588d1ad98ead07ff6451c5e1ab0314c4107954fa9e4225135b41bdbcf299",
          "redacted": true,
          "scope_id": "TARGET-PORTAL-STG",
          "summary": "HTTP 200 application/json matching examples/fixtures/app.js.map.sample (SourceMap v3)."
        }
      ]
    },
    {
      "finding_id": "F-002",
      "verdict": "needs_validation",
      "evidence_state": "potential",
      "confidence": "Medium",
      "reason": "OpenSSH 8.9p1 banner on Ubuntu LTS may carry distro-backported CVE patches; verify via dpkg -l openssh-server.",
      "evidence_refs": ["TCP/22 banner: OpenSSH_8.9p1 Ubuntu-3ubuntu0.10"]
    }
  ]
}
```

---

## 4. Canonical Verified Finding (`schemas/finding.schema.json`)

```json
{
  "finding_id": "F-001",
  "target_id": "TARGET-PORTAL-STG",
  "title": "Public Exposure of Production JavaScript Source Map (/build/assets/app.js.map)",
  "severity": "Medium",
  "cvss_v31_score": 5.3,
  "cvss_v31_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
  "cvss_v40_score": 5.1,
  "cvss_v40_vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N",
  "cwe_id": "CWE-540",
  "control_id": "RIKKA-CLNT-01",
  "evidence_state": "verified",
  "confidence": "High",
  "evidence_refs": [
    {
      "evidence_id": "EV-001",
      "source": "bundle_inspection",
      "collected_at": "2026-12-15T08:15:00Z",
      "tool": "httpx",
      "tool_version": "1.6.10",
      "sha256": "cfb5588d1ad98ead07ff6451c5e1ab0314c4107954fa9e4225135b41bdbcf299",
      "redacted": true,
      "scope_id": "TARGET-PORTAL-STG",
      "summary": "GET /build/assets/app.js.map -> HTTP 200 application/json (fixture app.js.map.sample)."
    }
  ],
  "remediation": "Disable production source-map emission in Vite/Webpack (build.sourcemap = false) and block *.map access in Nginx via location ~* \\.map$ { deny all; } before promoting Staging to Production.",
  "limitations": [
    "No hardcoded secrets were detected inside the reconstructed client bundle during Gitleaks --redact inspection."
  ]
}
```

---

## 5. Deterministic 6-Domain Security Posture Score (`schemas/posture.schema.json`)

Computed deterministically by `RikkaGuard::calculatePostureScore()` (`policy_version: "1.3.0"`):

```json
{
  "policy_version": "1.3.0",
  "overall_score": 84.0,
  "grade": "B",
  "coverage": 1.0,
  "domains": {
    "transport_crypto": 19.0,
    "http_headers_cookies": 13.0,
    "authentication_access": 18.0,
    "exposure_supply_chain": 14.0,
    "perimeter_waf_input": 13.0,
    "capacity_resilience": 7.0
  },
  "unassessed_domains": [],
  "out_of_scope_domains": [],
  "triggered_hard_caps": []
}
```

---

## 6. Mode 3 — Executive Analyst Synthesis (`schemas/analyst-report.schema.json`)

```json
{
  "executive_summary": "Staging target TARGET-PORTAL-STG achieved an overall posture score of 84/100 (Grade B, policy v1.3.0), demonstrating active TLS 1.3 encryption, working CSRF/rate-limit defenses, and clean /.env isolation, while exposing a downloadable frontend SourceMap (F-001) that must be closed prior to production release.\n\nExternal network assessment cannot observe internal OS package patch levels (F-002, Confidence: Medium) or host-level EDR/IAM controls; a quick white-box dpkg/SBOM check is recommended alongside the Staging release gate.",
  "pillar_insights": {
    "stress": "Under k6 load up to 50 concurrent VUs with abortOnFail kill-switches armed, TARGET-PORTAL-STG maintained p95 latency at 310.4 ms with 0% HTTP 5xx errors; HTTP 429 responses on /auth/login confirmed active throttling.",
    "va": "Verified Medium finding F-001 (/build/assets/app.js.map exposed, CWE-540, RIKKA-CLNT-01, SHA-256 verified); Ubuntu OpenSSH banner F-002 graded Confidence: Medium pending OS backport verification.",
    "pentest": "Unauthenticated forced-browsing probes to /admin redirected cleanly to SSO (302), X-Forwarded-Host injection (WSTG-INPV-17) was rejected, and OPTIONS on /storage/ refused write verbs (WSTG-CONF-06)."
  },
  "cross_pillar_correlation": "Strong origin authentication and login throttling prevented credential-stuffing saturation during k6 testing, but the exposed SourceMap (F-001) reveals internal API route shapes that lower reconnaissance effort if promoted to Production.",
  "remediation_priorities": [
    {
      "priority": "P1",
      "title": "Disable and block production JavaScript source maps before release",
      "target_ids": ["TARGET-PORTAL-STG"],
      "finding_ids": ["F-001"],
      "action": "Set build.sourcemap = false in the frontend bundler and deny *.map requests at the Nginx reverse proxy prior to production launch.",
      "window": "Before Production Release (7 Days)"
    },
    {
      "priority": "P2",
      "title": "Confirm Ubuntu LTS OpenSSH security backport via package manager",
      "target_ids": ["TARGET-PORTAL-STG"],
      "finding_ids": ["F-002"],
      "action": "Run dpkg -l openssh-server on TARGET-PORTAL-STG or attach a Trivy SBOM artifact to close potential banner match F-002.",
      "window": "14-30 Days"
    }
  ],
  "compliance_readiness": "Aligned with OWASP ASVS v4.0.3/v5.0 V14.2 and ISO/IEC 27001:2022 A.8.8/A.8.29 once Staging release gate F-001 is resolved and white-box SBOM verification (F-002) is recorded."
}
```
