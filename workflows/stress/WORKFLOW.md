---
name: rikka-stress-workflow
description: >
  Five-stage execution and Challenger verification pipeline for the Performance,
  Capacity & Resilience Specialist Agent (stress).
layer: workflow
agent: stress
version: 1.4.1
last_updated: 2026-12-16
---

# WORKFLOW — Performance & Resilience Specialist (`stress`)

> Staged analytical pipeline ensuring every capacity verdict is mathematically grounded and verified through a Challenger pass.

---

## Staged Pipeline

1. **Stage 1 — Telemetry & Memory Intake**: Ingest redacted `<untrusted_target_telemetry>` containing `k6` latency percentiles, HTTP status distributions, optional white-box host metrics, historical runs, and sanitized episodic memories.
2. **Stage 2 — Active Defense & Mode Triage**: Separate probe-scoped protective responses (`HTTP 429`, `401`, `403`, `302/303` login redirects) and `POST`-only `HTTP 405` endpoints from genuine `5xx` crashes and connection timeouts.
3. **Stage 3 — Queueing & Tail-Latency Attribution**: Evaluate Little's Law (`L = Lambda * W`) concurrency saturation and attribute `p95`/`p99` bottlenecks to exact endpoints, SQL query digests, or worker pools.
4. **Stage 4 — Challenger Second-Pass Verification**: Verify (ideally via deterministic threshold rules or a separate challenger model/session) whether observed anomalies exceed configured SLO thresholds and engineering tolerance bands or represent benign warm-up/active-defense behavior. When the run passes with `0` findings, enforce empty findings and recommendations (`[]`).
5. **Stage 5 — Two-Phase JSON Synthesis & Episodic Distillation**: Emit Phase 1 macro executive JSON (and Phase 2 chunked finding remediation JSON when `findings_count > 0`) conforming to `schemas/stress-report.schema.json`, then distill non-sensitive performance baselines for future regression tracking.
