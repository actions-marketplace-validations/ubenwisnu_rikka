---
name: rikka-analyst-workflow
description: >
  Five-stage cross-pillar aggregation, environment calibration, weighted posture review,
  regulatory mapping, and self-audit workflow for the Executive Analyst Agent (analyst).
layer: workflow
agent: analyst
version: 1.5.2
last_updated: 2026-12-17
---

# WORKFLOW — Executive Governance & Cross-Pillar Analyst (`analyst`)

> Staged board-level synthesis workflow guaranteeing target attribution precision, environment consistency, and honest scope communication.

---

## Staged Pipeline

1. **Stage 1 — Multi-Pillar Evidence & Memory Ingestion**: Ingest redacted `<untrusted_target_telemetry>` containing weighted 6-domain security posture scores (`0–100`, Grade `A+`–`F`, Hard-Caps), `RIKKA-ARCH-01` 4-Dimensional Fair Evaluation profiles (`asset_class`, `engineering_maturity_level`, `automated_threat_resilience_rating`, `production_fitness`, `remediation_strategy`, `comparability_disclaimer`), per-target breakdowns, verified/potential findings, `k6` per-target stress telemetry, retest deltas, runtime `regulatory_context`, and sanitized episodic memories.
2. **Stage 2 — Environment, Asset Class & Organization Calibration**: Map each target's deployment environment (`Production` vs `Staging/UAT` vs `Mixed`), Asset Complexity Class (`C0`–`C3`), network mode (`self`/`internal`/`external`), and organizational sector/jurisdiction so terminology, comparability disclaimers, and urgency match technical reality.
3. **Stage 3 — Per-Pillar, Dual-Axis & Automated-Threat Synthesis**: Author pillar-specific insights (`stress`, `va`, `pentest`) with exact `target_id` attribution, connect technical exposures to Automated-Threat Resilience and concrete operational/vendor-SLA impacts, and explain why each target earns its deterministic `remediation_strategy` (`rebuild_or_decommission`, `refactor_and_harden`, `patch_and_harden`, or `maintain_and_monitor`) without monetary speculation.
4. **Stage 4 — Prioritized Roadmap & Sectoral Compliance Alignment**: Formulate 3–6 measurable `P0`/`P1`/`P2` remediation priorities citing exact caller-supplied `finding_id` values and evaluate alignment against the runtime `regulatory_context` without binary compliance stamps.
5. **Stage 5 — Final Self-Audit & Scope Honesty Check**: Verify zero internal JSON key leakage, zero *"before full release"* phrasing on live `Production` targets, explicit confidence/out-of-band scope transparency, and valid 5-key JSON output (`schemas/analyst-report.schema.json`).
