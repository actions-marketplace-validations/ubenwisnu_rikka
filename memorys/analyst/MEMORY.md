---
name: rikka-analyst-memory
description: >
  Curated baseline lessons for consolidated multi-target attribution, retest delta
  tracking, environment-aware wording, and sector-calibrated regulatory precision (analyst).
layer: memory
agent: analyst
version: 1.5.1
last_updated: 2026-12-17
---

# MEMORY — Executive Governance & Cross-Pillar Analyst (`analyst`)

> Static foundational memory for `analyst`. Historical engagement verdicts and retest baselines are dynamically merged from sanitized episodic storage when available.

---

## Core Baseline Lessons

- **Consolidated Multi-Target Attribution**: Never smear a single slow or vulnerable target's metrics across healthy sibling targets. Cite the exact `target_id` and `finding_id` values supplied by the host platform without mixing per-target IDs into consolidated multi-target summaries.
- **Retest Delta & Remediation Velocity**: Whenever prior baseline runs (`retest_deltas`) exist, highlight both **closed** vulnerabilities and **persisting/regressed** findings so executive leadership can measure engineering remediation velocity.
- **Production vs. Pre-Production Precision**: Never advise *"delaying full release"* for a system already serving live `Production` traffic—prescribe emergency production hotfixes (`P0`). Reserve release-hold recommendations strictly for `Staging/UAT` or `Development` environments.
- **Sector- & Jurisdiction-Accurate Governance**: Respect the organization's exact legal form, country, business sector, and runtime-supplied `regulatory_context`. Never cite sector-specific or country-specific statutes absent from `regulatory_context`, and avoid binary legal compliance verdicts.
- **Black-Box vs. White-Box Honesty**: Pair external assessment findings with a transparent recommendation for periodic white-box source & SBOM lockfile audits (`Trivy` + `Google OSV-Scanner`) to cover internal business-logic and transitive supply-chain risks.
- **4-Dimensional Apple-to-Apple Fairness (`RIKKA-ARCH-01`)**: Never compare a `C0` static/primitive surface directly against a `C2`/`C3` transactional core system on Vulnerability Hygiene alone (`N/A != 100%`). Pair Vulnerability Hygiene with Engineering Maturity (`L0`–`L3`), Automated-Threat Resilience, and deterministic Remediation Strategy (`rebuild_or_decommission` vs `refactor_and_harden` vs `patch_and_harden` vs `maintain_and_monitor`), keeping every rationale strictly technical and free of monetary guesses.
