<p align="center">
  <a href="https://github.com/ubenwisnu/rikka">
    <img src=".github/assets/hero-banner.webp" width="100%" alt="Rikka — 6-Layer Cognitive Security Audit Testing Framework">
  </a>
</p>

<p align="center">
  <strong><a href="#quick-start">Quick Start</a></strong> &nbsp;·&nbsp;
  <a href="#6-layer-cognitive-architecture">6-Layer Brain</a> &nbsp;·&nbsp;
  <a href="#four-specialist-agents">4 Specialists</a> &nbsp;·&nbsp;
  <a href="#4-language-deterministic-host-guards">4-Language Guards</a> &nbsp;·&nbsp;
  <a href="#evals-orchestrator--benchmarks">Evals &amp; Orchestrator</a> &nbsp;·&nbsp;
  <a href="examples/case-study-walkthrough.md">Case Study</a> &nbsp;·&nbsp;
  <a href="MINDMAP.md">Mindmap</a> &nbsp;·&nbsp;
  <a href="CHANGELOG.md">v1.5.0</a> &nbsp;·&nbsp;
  <a href="README.md">Bahasa Indonesia</a>
</p>

<p align="center">
  <a href="https://github.com/ubenwisnu/rikka/actions/workflows/validate.yml"><img src="https://github.com/ubenwisnu/rikka/actions/workflows/validate.yml/badge.svg" alt="CI Validation"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-228AD6.svg?style=flat-square" alt="MIT License"></a>
  <a href="CHANGELOG.md"><img src="https://img.shields.io/badge/release-v1.5.0-EC1B7C.svg?style=flat-square" alt="Release v1.5.0"></a>
  <a href="#4-language-deterministic-host-guards"><img src="https://img.shields.io/badge/host_guards-Python%20%7C%20PHP%20%7C%20TS%20%7C%20Go-7B2CBF.svg?style=flat-square" alt="4-Language Host Guards"></a>
  <a href="evals/cases.jsonl"><img src="https://img.shields.io/badge/evals-60_scenarios-228AD6.svg?style=flat-square" alt="60 Eval Scenarios"></a>
  <a href="SECURITY.md"><img src="https://img.shields.io/badge/posture-non--destructive-0D9488.svg?style=flat-square" alt="Non-Destructive Posture"></a>
</p>

---

**Rikka** (*六花*, six-petal crystal) is an open-source (MIT) **evidence-gated 6-layer cognitive framework and deterministic host-guard specification** for authorized, non-destructive **Security Audit Testing**.

Rikka separates security reasoning into **6 cognitive layers** (`SOUL`, `RULES`, `SKILL`, `STYLE`, `WORKFLOW`, `MEMORY`) across **4 specialist agents**—load & capacity testing (`stress`), vulnerability assessment (`va`), authorized safe penetration testing (`pentest`), and executive governance synthesis (`analyst`)—paired with:

- **8 JSON Schema Draft 2020-12 Contracts** (`schemas/`, including machine-checked RoE `scope.schema.json`, `RIKKA-ARCH-01` 4D `maturity.schema.json`, and mandatory SHA-256 `evidenceProvenance` on confirmed/verified findings).
- **4-Dimensional Fair Security Evaluation Model (`RIKKA-ARCH-01`)**: Objective **Asset Complexity Class (`C0`–`C3`)**, Dual-Axis **Vulnerability Hygiene (`N/A != 100%`) × Engineering Maturity (`L0`–`L3`)** with anti-pattern penalties for framework misuse, **Automated-Threat Resilience (`critical_exposure`–`resilient`)**, and deterministic **Production Fitness & Rebuild-vs-Patch Verdict**—zero monetary speculation and zero brand bias.
- **4-Language Deterministic Host Guards, 4D Maturity Evaluators & Atomic Secure HTTP Transports** in **Python, PHP, TypeScript, and Go** (`examples/`), verified against shared cross-language test vectors (`standards/*-test-vectors.json`) and real local HTTP/HTTPS socket integration tests.
- **60-Scenario Behavioral Evaluation Corpus & Automated Rubric Grader** (`evals/cases.jsonl`, `evals/run_evals.py`) plus a **zero-dependency Reference Collector & Optional LLM Pipeline** (`examples/minimal_orchestrator.py`).

> **Core security invariant:** AI reasons over hypotheses, filters noise, and translates risk into business impact—while **every critical enforcement boundary (RoE scope gate, DNS-pinned non-redirecting HTTP transport, SSRF/NAT64 blocking, secret redaction, Dual-Canary Anti-Soft-200, SHA-256 provenance, and 6-domain posture scoring) is enforced deterministically in host code**.

---

## Quick Start

```bash
# 1. Install cognitive layers as an AI coding-agent skill (Claude Code, Antigravity, Cursor, Gemini CLI, Codex)
npx skills add ubenwisnu/rikka

# 2. Or sync all 26 cognitive files into a target project (symlink-safe ancestor verification)
./scripts/sync-to-project.sh /path/to/your-project --all-dirs

# 3. Run the complete 4-language test suite (Python + PHP + Node.js + Go)
./scripts/validate.sh

# 4. Run the zero-dependency End-to-End Reference Orchestrator against its built-in mock server
python3 examples/minimal_orchestrator.py --self-test

# 5. Run the 60-case behavioral evaluation harness & rubric grader (deterministic CI, offline mock, or live LLM)
python3 evals/run_evals.py && python3 evals/run_evals.py --provider mock
```

---

## 6-Layer Cognitive Architecture

```mermaid
flowchart LR
    L1["SOUL: Competency & Ethics"] --> L2["RULES: Non-Destructive Guardrails"]
    L2 --> L3["SKILL: Playbooks & Schema Contracts"]
    L3 --> L4["STYLE: Typography & Clarity"]
    L4 --> L5["WORKFLOW: 5-Stage + Challenger"]
    L5 --> L6["MEMORY: 32-Attack Taxonomy & Episodic"]
    L6 --> OUT(["Rikka Specialist System Prompt"])
```

Every specialist stays compact (`< 6.8%` of a 128K context window) and 100% prefix-cacheable:

| Specialist Agent | Assembled Size (6 Layers + Taxonomy) | Approx. Tokens | Share of 128K Context |
| --- | :---: | :---: | :---: |
| **`analyst`** | `~24.7 KB` (~3,040 words) | `~6,300 tokens` | `4.9%` |
| **`stress`** | `~25.1 KB` (~3,170 words) | `~6,400 tokens` | `5.0%` |
| **`pentest`** | `~28.9 KB` (~3,500 words) | `~7,350 tokens` | `5.7%` |
| **`va`** | `~33.7 KB` (~4,090 words) | `~8,600 tokens` | `6.7%` |

> **Persona Disclaimer:** Acronyms in `SOUL.md` (`CISA`, `OSCP`, `CISSP`, `CRISC`, `GWAPT`, `CRTO`) frame domain competency benchmarks for the AI persona only and do not claim personal certifications of the repository author.

---

## Four Specialist Agents

1. **`stress`** ([`skills/stress/SKILL.md`](skills/stress/SKILL.md)): Grafana k6 load/stress/spike/soak analysis, Little's Law ($L = \lambda \times W$) bottleneck attribution, mandatory `abortOnFail` production kill-switches, strict millisecond-to-second precision, and separating positive active-defense responses (`429`/`403`/`401`) from origin `5xx`/timeout failures.
2. **`va`** ([`skills/va/SKILL.md`](skills/va/SKILL.md)): Stack-aware Vulnerability Assessment, live threat-intelligence correlation (CISA KEV, NIST NVD v2.0, Google OSV.dev, FIRST EPSS) with OS-distro backport confidence calibration, Dual-Canary Anti-Soft-200 filtering, client hygiene (`RIKKA-CLNT-01`), OAuth/SSO/JWT hygiene (`RIKKA-AUTH-01`), API posture (`RIKKA-API-01`), SBOM/CI supply chain (`RIKKA-SUP-01`), AI/MCP security (`RIKKA-AI-01`), BGP RPKI ROA, and Post-Quantum TLS 1.3 `X25519MLKEM768` readiness (`RIKKA-CRYP-01`).
3. **`pentest`** ([`skills/pentest/SKILL.md`](skills/pentest/SKILL.md)): Authorized non-destructive OWASP WSTG v4.2 verification—actual login discovery (`WSTG-CLNT-04`), bounded rate-limit telemetry (`WSTG-ATHN-03`), CSRF rejection (`WSTG-SESS-05`), authenticated Grey-Box session rotation (`WSTG-SESS-03`), dual-account read-only IDOR/RBAC verification (`WSTG-ATHZ-02`, `WSTG-ATHZ-04`), safe `OPTIONS` upload-writability checks (`WSTG-CONF-06`, `WSTG-CONF-09`), Host Header injection (`WSTG-INPV-17`), DNS `AXFR` refusal (`RIKKA-DNS-01`), and polyglot White-Box taint witnesses (`whitebox_witness`).
4. **`analyst`** ([`skills/analyst/SKILL.md`](skills/analyst/SKILL.md)): Deterministic 6-domain posture interpretation (`0–100`, Grades `A+`–`F`, `UNASSESSED` when coverage `< 0.5`, `N/A != 100%`, evidence-derived Hard-Caps), **`RIKKA-ARCH-01` 4-Dimensional Fair Evaluation** (`C0`–`C3` Asset Class × `L0`–`L3` Engineering Maturity × Automated-Threat Resilience × Objective Production Fitness & `rebuild_or_decommission`/`refactor_and_harden`/`patch_and_harden`/`maintain_and_monitor` verdict), multi-target ownership attribution (`App Name (TGT-CODE)`), cross-stack comparative fairness, Proxy Masking detection, honest coverage caveats, and regulatory alignment strictly from `regulatory_context`.

---

## 4-Language Deterministic Host Guards

All four reference implementations share identical semantics and are continuously cross-checked in CI against `standards/{non-global-ip-ranges,ip-request-test-vectors,posture-test-vectors,maturity-test-vectors,scope-test-vectors,soft200-test-vectors,redaction-test-vectors,mutating-tokens}.json` plus real local HTTP/HTTPS socket integration tests:

| Language | File | Atomic Transport (`RK-N01`) | External Dependencies |
| --- | --- | --- | --- |
| **Python 3.10+** | [`examples/rikka_guard.py`](examples/rikka_guard.py) | `execute_scoped_readonly_request()` (`http.client` pinned socket + TLS SNI) | Stdlib only |
| **PHP 8.2+** | [`examples/RikkaGuard.php`](examples/RikkaGuard.php) | `RikkaGuard::executeScopedReadOnlyRequest()` (`CURLOPT_RESOLVE`, `CURLOPT_PROXY=''`) | Core PHP + `ext-curl` |
| **TypeScript / Node 22+** | [`examples/rikkaGuard.ts`](examples/rikkaGuard.ts) | `executeScopedReadOnlyRequest()` (`node:http`/`https` pinned `lookup` + SNI) | Node built-ins only |
| **Go 1.22+** | [`examples/go/rikka_guard.go`](examples/go/rikka_guard.go) | `ExecuteScopedReadOnlyRequest()` (`http.Transport{Proxy: nil, DialContext: pinnedIP}` + `ErrUseLastResponse`) | Stdlib only |

### Go Usage Example

```go
package main

import (
	"fmt"
	"time"

	rikkaguard "github.com/ubenwisnu/rikka/examples/go"
)

func main() {
	prompt, err := rikkaguard.AssembleSystemPrompt(".", "va", "rikka")
	if err != nil {
		panic(err)
	}
	resp, ok := rikkaguard.ExecuteScopedReadOnlyRequest(
		scopeManifest, "GET", "https://staging.example.org/build/assets/app.js.map",
		5*time.Second, 65536, "", nil,
	)
	fmt.Printf("prompt=%dB allowed=%v status=%d\n", len(prompt), ok, resp.StatusCode)
}
```

---

## Evals, Orchestrator & Benchmarks

### 1. 60-Case Behavioral Eval Corpus & Automated Rubric Grader (`evals/`)
- [`evals/cases.jsonl`](evals/cases.jsonl) contains **60 structured scenarios** (`EVAL-01` .. `EVAL-60`, including 12 `stress` capacity/saturation failure modes and 7 `RIKKA-ARCH-01` 4-Dimensional fairness scenarios) covering all 4 specialists and all 10 `RIKKA-*` extension controls (Soft-200 traps, `AML.T0051`, Cloudflare Anycast proxy port false positives, multi-label public suffix DNS, OAuth `CWE-598` 302 leaks, SCA GHSA/CVE dedup, public-route forced-browsing FPs, NAT64/IMDS SSRF, polyglot White-Box witnesses, k6 unit precision, DB pool exhaustion, soak memory leaks, cache stampedes, Proxy Masking, `C0` static `N/A != 100%`, framework misuse penalties, automated-threat resilience, zero monetary bias, and SARIF chain-of-custody).
- [`evals/run_evals.py`](evals/run_evals.py) supports zero-key **deterministic CI verification** (`python3 evals/run_evals.py`), **offline mock rubric grading** (`--provider mock`), and **live LLM evaluation** (`--provider openai|anthropic|ollama --limit 0`) with automated rubric assertions and non-zero exit codes when pass rate falls below `--min-pass-rate`.

### 2. Minimal Reference Collector & Optional LLM Pipeline (`examples/minimal_orchestrator.py`)
Demonstrates the complete lifecycle in one stdlib Python script: fail-closed brain loading → RoE scope gate → atomic DNS-pinned Dual-Canary Soft-200 probing → `AML.T0051` secret-nonce-fenced telemetry (nonce is never emitted to logs/stdout) → deterministic 6-domain posture calculation → optional `--llm-provider` analyst stage (`pipeline_mode: "collector_only"` vs `"end_to_end_llm"`) → OASIS SARIF v2.1.0 export with `raw_sha256` / `redacted_sha256`.

### 3. Honest Distinction: Synthetic Unit Benchmarks vs. Field Validation
- **`benchmarks/run_benchmarks.py`** is a **deterministic unit/regression benchmark** of Rikka's host guard, posture, and 4D maturity fairness logic against synthetic profiles (*Hardened App*, *Vulnerable Legacy White-Box*, *Soft-200 Catch-All Trap*, and *4D Apple-to-Apple Fairness across C0–C3 / Sloppy Modern Framework / Legacy Bankruptcy*). It proves `0.0%` guard false-positive rate and `0` redaction leaks on controlled inputs—**not** an empirical claim about live LLM accuracy on arbitrary internet targets.
- **Published empirical field validation tables are not yet bundled in this repository.** Operators evaluating Rikka for production should run `evals/run_evals.py --provider openai|anthropic|ollama --limit 0` against their target models and validate on authorized staging/lab applications (e.g., OWASP Juice Shop / DVWA) with human security review.

---

## Security Policy & License

Authorized non-destructive defensive testing only. See [`SECURITY.md`](SECURITY.md) for the full threat model, atomic transport requirements, and vulnerability disclosure SLA.

Released under the [MIT License](LICENSE) · Copyright © 2026 **[Uben Wisnu](https://github.com/ubenwisnu)**.
