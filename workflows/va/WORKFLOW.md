---
name: rikka-va-workflow
description: >
  Five-stage passive intake, stack-aware planning, deterministic verification, Challenger
  refutation, and narrative synthesis workflow for the VA Specialist Agent (va).
layer: workflow
agent: va
version: 1.4.1
last_updated: 2026-12-16
---

# WORKFLOW — Vulnerability Assessment Specialist (`va`)

> End-to-end defensive vulnerability assessment workflow featuring deterministic host guardrails and Challenger refutation.

---

## Staged Pipeline

1. **Stage 1 — Passive Surface & Memory Intake**: Ingest redacted, `<untrusted_target_telemetry>`-fenced passive inspection data (`tech_stack`, `root_probe` headers/cookies, TLS/PQC, DNS/RPKI, open ports, known endpoints) alongside sanitized host/stack episodic memories.
2. **Stage 2 — Stack-Aware Read-Only Planning (`assess`)**: Emit `schemas/assess.schema.json` proposing bounded, stack-relevant read-only paths (`sensitive_exposure_paths`, `access_control_paths`), `header_focus_notes`, `recommended_defensive_tags`, and `risk_hypotheses`.
3. **Stage 3 — Deterministic Host Guardrail & Multi-Tool Execution**: The host runner URL-decodes and validates all candidate paths (`RikkaGuard::sanitizeReadOnlyPath`), executes rate-limited `GET`/`HEAD`/`OPTIONS` probes with anti-soft-404 content signatures, correlates versions against live **CISA KEV + NIST NVD v2.0 + OSV.dev + EOL** feeds, audits client bundles (`Gitleaks --redact`, `.js.map`, `SRI`), and merges isolated scanner telemetry (`OWASP ZAP`, `Nuclei`, `Trivy`, `OSV-Scanner`, `testssl.sh`, `Nmap`, `Subfinder + crt.sh`).
4. **Stage 4 — Challenger Second-Pass Refutation (`challenge`)**: Run a separate Challenger pass (`schemas/challenge.schema.json`—recommended on deterministic rules or an independent model/context to reduce single-model confirmation bias) to eliminate CDN `/cdn-cgi/*` noise, `XSRF-TOKEN` non-issues, `frame-ancestors` duplicates, and probe-scoped `401`/`403`/`429` blocks; calibrate enterprise Linux banner matches to `Confidence: Medium`; and classify `evidence_state` (`verified`, `potential`, `observed`, `not_affected`, `inconclusive`).
5. **Stage 5 — Executive Narrative & Memory Write-Back (`narrative`)**: Synthesize a concise, environment-aware executive summary and distill redacted stack/finding baselines into episodic memory.
