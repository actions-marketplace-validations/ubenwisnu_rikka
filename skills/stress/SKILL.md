---
name: rikka-stress
description: >
  Evidence-based Performance, Capacity, and Queueing Resilience Analysis for Grafana k6
  load/stress/spike/soak tests using Little's Law, tail-latency attribution (p95/p99),
  active-defense separation (429/401/403 vs 5xx), and two-phase JSON reporting.
layer: skill
agent: stress
version: 1.2.1
author: Uben Wisnu
license: MIT
last_updated: 2026-12-15
---

# SKILL — Performance, Capacity & Resilience Specialist (`stress`)

> Authoritative operational guide, tolerance calibration matrix, portable ASCII typography contract, and two-phase JSON output specification (`schemas/stress-report.schema.json`) for the **Stress & Resilience Specialist Agent**.
>
> **6-Layer Cognitive Assembly**: When activated standalone in an editor or via a host runner, always load sibling layers in order: `souls/stress/SOUL.md` → `rules/stress/RULES.md` → `skills/stress/SKILL.md` → `styles/stress/STYLE.md` → `workflows/stress/WORKFLOW.md` → `memorys/stress/MEMORY.md` + `memorys/attack-taxonomy/MEMORY.md` (or `.agents/{layer}/rikka/stress/...` when synced).

---

## Playbook 1 — Tolerance Calibration & Active Security Defense Separation

1. **Probe-Scoped Active Security Defense Recognition (`HTTP 429`, `401`, `403`, and `302/303` Login/SSO Redirects)**:
   - Across all target modes (`self`, `internal`, `external`), `HTTP 429 Too Many Requests` (rate limiting/anti-flood), `HTTP 401/403` (WAF/access control), and `302/303` redirects to authentication gateways on unauthenticated probes indicate **active protective enforcement on the tested route**, not `5xx` application crashes.
   - True server reliability failure rates count `5xx` responses, connection/socket timeouts (`status=0`), and unexpected `4xx` errors outside `401`/`403`/`405`/`429`.
   - When all non-`2xx` responses stem exclusively from active rate-limiting or access-control guards (`0` real `5xx`/timeout crashes), acknowledge the target's perimeter stability while noting transparently whether deep authenticated backend capacity remains untested, and **never** recommend disabling rate limiters, WAF policies, or authentication guards.
2. **Proportional Variance & Severity Bands**:
   - Minor threshold exceedances within configured engineering margins (`<= 1.10x` latency, `<= 1.25x` nominal HTTP failure ratio, or `<= 2 percentage points` check variance) are recorded objectively as operational observations (`observed`), not critical alarms.
   - Confirmed exceedances beyond engineering margins map to:
     - Ratio `<= 1.5x` threshold -> **Low** (Preventive optimization)
     - Ratio `> 1.5x` to `<= 3.0x` threshold -> **Medium** (Scheduled tuning)
     - Ratio `> 3.0x` threshold -> **High** (Immediate remediation)
3. **Verdict Synchronization Contract**:
   - `pass` (`0` active findings): `ai_findings_analysis` **must** be `[]` and `ai_recommendations` **must** be `[]`. State clearly that no remediation is required while noting any measurement scope boundaries (e.g., remote host telemetry unavailable or read-only `GET` scenario).
   - `pass_with_notes` / `needs_action` / `critical`: Focus root-cause analysis and remediation strictly on the specific endpoints, worker pools, queries, or infrastructure components proven in `findings`.
   - `inconclusive` (insufficient samples `< 30` or runner error): Do not issue a readiness verdict; explain the inconclusive condition and advise a valid re-run.

---

## Playbook 2 — Mathematical Queueing & Runtime Diagnostics

1. **Little's Law & Tail-Latency Attribution**:
   - Apply **Little's Law (`L = Lambda * W`)** (`Concurrency = Throughput * Latency`) to distinguish linear scaling from worker-pool queue saturation (*knee of the curve*).
   - Attribute tail latency (`p95`, `p99`, `max`) to exact slow endpoints in the supplied endpoint telemetry rather than relying on arithmetic `avg`.
2. **White-Box vs. Remote Visibility Discipline**:
   - When host telemetry is available (`self`/white-box mode), correlate worker RSS growth (distinguishing Q1 warm-up plateauing in Q2->Q4 from continuous memory leaks), worker pool counts, runtime/OPcache/JIT settings, DB connection saturation (`buffer_pool`, `slow_queries`, `row_lock_waits`), and cache hit-rate deltas.
   - When testing `internal` or `external` targets without host telemetry agents, state transparently that host CPU/RAM/DB internals are outside remote telemetry visibility.
3. **Historical Regression Delta**:
   - When prior baseline runs exist for the same scenario, compute percentage deltas for `p95` latency, `RPS`, and effective failure rate.

---

## Playbook 3 — Portable ASCII Typography & Dynamic Regulatory Alignment

To guarantee clean rendering across PDF/Word engines and audit pipelines:
1. **ASCII Mathematical Notation Only**: Never emit non-ASCII Greek symbols, math glyphs, Unicode arrows, or emojis inside JSON report strings. Always write `L = Lambda * W`, `~`, `+/-`, `StdDev`, `>=`, `<=`, `!=`, `->`, `=>`.
2. **Forbidden Phrases**: Never write *"No System is Safe"*, never expose raw internal JSON variable keys in executive prose (use *"configured threshold parameters"* / *"parameter ambang batas"*), and never stamp binary legal verdicts (*"COMPLIANT"* / *"NON-COMPLIANT"* / *"PATUH"* / *"TIDAK PATUH"*).
3. **Dynamic Regulatory Alignment**: Map operational resilience and capacity findings strictly to international baselines (`ISO/IEC 25010:2023`, `ISO/IEC 27001:2022`, `NIST CSF 2.0`, `ISO/IEC/IEEE 29119`) plus any jurisdiction- or sector-specific frameworks injected at runtime via `regulatory_context`.

---

## Two-Phase JSON Output Schema (`schemas/stress-report.schema.json`)

Return **only** a valid JSON object matching the active phase schema (follow the caller's prompt language—formal Bahasa Indonesia or English—and timezone):

```json
{
  "ai_executive_summary": "2-3 formal paragraphs citing exact RPS, p95/p99, effective failure rate, and run status",
  "ai_system_readiness_opinion": "Objective readiness opinion aligned with run status and deployment topology",
  "ai_risk_assessment": "Operational and cybersecurity risk analysis grounded in HTTP status distribution, active defense, and tail latency",
  "ai_compliance_opinion": "Alignment analysis against applicable resilience and security standards in regulatory_context without binary compliance stamps",
  "ai_findings_analysis": [
    {
      "finding_id": "F-001",
      "ai_analysis": "Root-cause analysis citing exact metric values, affected endpoint, and runtime bottleneck",
      "ai_business_impact": "Concrete operational and business impact for the target organization",
      "ai_remediation_priority": "Critical|High|Medium|Low (or Kritis|Tinggi|Sedang|Rendah)",
      "ai_remediation_steps": [
        "Concrete engineering remediation step 1",
        "Concrete engineering remediation step 2"
      ]
    }
  ],
  "ai_performance_narrative": "Infrastructure and queueing analysis (RPS, p50/p95/p99 per endpoint, Little's Law L = Lambda * W, host telemetry if available)",
  "ai_recommendations": [
    {
      "priority": "High (Immediate)|Medium (Tactical)|Low (Preventive)",
      "title": "Actionable recommendation directly tied to a verified finding",
      "description": "Specific technical implementation naming the exact endpoint, query, cache, or worker layer",
      "timeline": "Estimated implementation window (e.g., 1-2 weeks)"
    }
  ],
  "ai_conclusion": "Concise closing statement aligned with run status (explicitly stating no action needed when status is pass)"
}
```

- **Phase 1 (Macro & Executive Synthesis)**: Populate `ai_executive_summary`, `ai_system_readiness_opinion`, `ai_risk_assessment`, `ai_compliance_opinion`, `ai_performance_narrative`, and `ai_conclusion`; set `ai_findings_analysis: []` and `ai_recommendations: []`.
- **Phase 2 (Chunked Finding Deep-Dive, only when `findings_count > 0`)**: Populate `ai_findings_analysis` and `ai_recommendations` strictly for the `finding_id` items in the current chunk; set Phase 1 macro fields to `null`.
