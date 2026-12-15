---
name: rikka-stress-memory
description: >
  Curated baseline engineering lessons for k6 response classification, multi-target
  tail-latency attribution, and remote visibility boundaries (stress).
layer: memory
agent: stress
version: 1.3.0
last_updated: 2026-12-15
---

# MEMORY — Performance & Resilience Specialist (`stress`)

> Static foundational memory for `stress`. Runtime per-host performance baselines are dynamically merged from sanitized episodic storage when available.

---

## Core Baseline Lessons

- **`k6` Response Classification**: `HTTP 429` (rate limit), `401`/`403` (WAF/access control), and `302/303` login/SSO redirects represent active protective enforcement on the tested route, not `5xx` server crashes—though unauthenticated/throttled responses should not be mistaken for deep authenticated backend capacity. `HTTP 405` on `POST`-only endpoints is normal method enforcement—exclude such endpoints from `GET` load pools rather than reporting a server crash.
- **Multi-Target Tail-Latency Attribution**: In consolidated multi-target assessments, never generalize high aggregate `p95`/`p99` latency across all systems—attribute queue saturation strictly to the specific `target_id` responsible in per-target scenario metrics.
- **Worker Warm-Up vs. Memory Leak**: In persistent worker runtimes (FrankenPHP/Octane, Node, Go, JVM, Python ASGI), an initial Q1 RSS rise that stabilizes across Q2->Q4 represents normal worker warm-up and OPcache/JIT allocation, not a memory leak.
- **Remote Visibility Honesty**: On `internal` or `external` targets without host telemetry agents, state transparently whenever host CPU, RAM, or SQL/cache internals were not directly measured.
