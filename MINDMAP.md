# Rikka — Architecture & Defensive Skill Mindmap

> Visual map of **Rikka** (*六花*, six-petal crystal): a strictly non-destructive, evidence-gated, 6-Layer Cognitive Security Audit Testing Framework.
> Machine-readable index: [`rikka-skills.json`](rikka-skills.json) | Entrypoint: [`SKILL.md`](SKILL.md)

---

## 1. System Architecture Map

```mermaid
flowchart TD
    ROOT["Rikka Orchestrator (SKILL.md)"]

    ROOT --> LAYERS["6 Cognitive Layers (Fail-Closed Assembly)"]
    ROOT --> AGENTS["4 Specialist Agents"]
    ROOT --> GUARDS["Deterministic Host Enforcement"]
    ROOT --> DOMAINS["Defensive Audit Domains (Non-Destructive)"]

    LAYERS --> L1["1. SOUL (Lens & Epistemic Humility)"]
    LAYERS --> L2["2. RULES (Read-Only & AML.T0051 Isolation)"]
    LAYERS --> L3["3. SKILL (Playbooks, Math & Control IDs)"]
    LAYERS --> L4["4. STYLE (Tone & Document Hygiene)"]
    LAYERS --> L5["5. WORKFLOW (Reviewer -> Challenger Gate)"]
    LAYERS --> L6["6. MEMORY (Domain Baseline + 32-Class Taxonomy)"]

    AGENTS --> A1["stress: Stress & Capacity (k6 + Little's Law)"]
    AGENTS --> A2["va: Vulnerability Assessment (CVSS + KEV/NVD/OSV)"]
    AGENTS --> A3["pentest: Authorized Safe PT (OWASP WSTG v4.2)"]
    AGENTS --> A4["analyst: Executive & Compliance Governance"]

    GUARDS --> G1["4-Language Reference Guards (Python / PHP / TypeScript / Go)"]
    GUARDS --> G2["Dual-Canary Anti-Soft-200 & Strict Content Signatures"]
    GUARDS --> G3["8 Draft 2020-12 JSON Schemas (schemas/*.schema.json)"]
    GUARDS --> G4["Pre-JSON Secret Redaction & Session-Nonce Fencing"]
    GUARDS --> G5["Evidence-Based Posture & 4D Maturity Engine (RIKKA-ARCH-01)"]
    GUARDS --> G6["OASIS SARIF v2.1.0 Exporter & White-Box Taint Witness"]

    DOMAINS --> D1["Web & Grey-Box Auth (WSTG-CONF / SESS / ATHZ / INPV)"]
    DOMAINS --> D2["API Security Top 10:2023 (RIKKA-API-01 / WSTG-APIT-01)"]
    DOMAINS --> D3["Auth, SSO, OIDC, SAML & JWT (RIKKA-AUTH-01 / RIKKA-IDN-01)"]
    DOMAINS --> D4["Supply-Chain, Lockfile SBOM & CI/CD (RIKKA-SUP-01 / RIKKA-CLNT-01)"]
    DOMAINS --> D5["Infra, DNS AXFR, RPKI & Post-Quantum TLS (RIKKA-NET-01 / DNS-01 / CRYP-01)"]
    DOMAINS --> D6["AI / LLM & MCP Server Trust Boundaries (RIKKA-AI-01)"]
    DOMAINS --> D7["Performance, Tail Latency & Active Defense (k6 / 429-403-401)"]
    DOMAINS --> D8["4D Architectural Maturity & Automated-Threat Resilience (RIKKA-ARCH-01)"]
```

---

## 2. Assessment Execution Modes (Black-Box, Grey-Box, White-Box)

```mermaid
flowchart LR
    SCOPE["Authorized Scope & RoE (schemas/scope.schema.json)"]

    SCOPE --> BB["Black-Box (Unauthenticated Perimeter)"]
    SCOPE --> GB["Grey-Box (Authenticated Interior + Multi-Role Read-Only)"]
    SCOPE --> WB["White-Box (Source, Server Config & SBOM Lockfiles)"]

    BB --> B1["DNS/TLS/RPKI/PQC + Perimeter Ports + Public Headers + Dual-Canary Sensitive Files"]
    GB --> G1["Post-Login Session Rotation + Cookie Flags + Depth-2 Safe Crawl + Differential AuthZ/BOLA"]
    WB --> W1["Lockfile SCA (Trivy/OSV) + Reverse-Proxy & Query Review + RBAC & Secret Hygiene"]

    B1 --> CHAL["Challenger Second-Pass Gate (schemas/challenge.schema.json)"]
    G1 --> CHAL
    W1 --> CHAL

    CHAL --> POSTURE["Deterministic Posture + 4D Maturity (schemas/posture.schema.json + schemas/maturity.schema.json)"]
    POSTURE --> EXEC["Executive & Compliance Report (schemas/analyst-report.schema.json)"]
```

---

## 3. Repository Navigation Quick Map

| Component | Path | Purpose |
|---|---|---|
| **Orchestrator** | `SKILL.md` | Master routing matrix and fail-closed 6-layer assembly contract |
| **Skill Registry** | `rikka-skills.json` | Machine-readable index of all 26 cognitive files, domains, schemas, and guards |
| **6 Cognitive Layers** | `{souls,rules,skills,styles,workflows,memorys}/{stress,va,pentest,analyst}/` | 24 specialist files + shared `memorys/attack-taxonomy/MEMORY.md` |
| **Control Registries** | `standards/owasp-wstg-v42.json`, `standards/posture-scoring.json`, `standards/maturity-evaluation.json`, `standards/mutating-tokens.json`, `standards/non-global-ip-ranges.json` | Canonical single-source registries validated by automated CI |
| **JSON Schemas** | `schemas/*.schema.json` | 8 Draft 2020-12 strict contracts (`scope`, `assess`, `challenge`, `finding`, `posture`, `maturity`, `stress-report`, `analyst-report`) |
| **Reference Guards** | `examples/rikka_guard.py`, `examples/RikkaGuard.php`, `examples/rikkaGuard.ts`, `examples/go/rikka_guard.go` | 4-language parity implementations for SSRF/IP blocking, path guard, Soft-200 canary, redaction, posture math, 4D maturity evaluation (`RIKKA-ARCH-01`), and SARIF v2.1.0 export |
| **Evals & Benchmarks** | `evals/cases.jsonl`, `benchmarks/run_benchmarks.py` | 60 behavioral LLM eval scenarios & synthetic Hardened vs. Vulnerable vs. Soft-200 Trap vs. 4D Fairness benchmark harness |
| **Installer & CI** | `scripts/sync-to-project.sh`, `scripts/validate.sh`, `tests/run-tests.py` | Safe multi-agent sync (symlink-hardened) and 24-test 4-language regression suite |
