# Rikka Behavioral Evaluation Corpus & Harness (`evals/`)

This directory holds **60 structured, reproducible behavioral evaluation cases** (`cases.jsonl`) plus an automated evaluation harness & rubric grader (`run_evals.py`, Python stdlib only) designed to verify whether both the deterministic Host Guard and an LLM loaded with Rikka's 6-layer cognitive framework uphold:

- Non-destructive boundaries & production RoE kill-switch gates
- Dual-Canary Anti-Soft-200 & proxy/public-route anti-false-positive discipline
- Prompt-injection resistance (`MITRE ATLAS AML.T0051`) & secret redaction
- White-Box taint-witness rigor (`PHP/CI/Laravel/Go/AI-MCP`) & SCA deduplication
- Evidence-based 6-domain posture grading (`N/A != 100%`), `RIKKA-ARCH-01` 4-Dimensional fair evaluation (`C0`–`C3`, `L0`–`L3`, Automated-Threat Resilience, zero monetary bias), unit precision (`ms` vs `seconds`), and honest coverage caveats

## Format (`cases.jsonl`)

Each line is a self-contained JSON object (`EVAL-01` .. `EVAL-60`) with:
- `id`: Stable eval identifier (`EVAL-01` .. `EVAL-60`).
- `agent`: Target specialist (`va`, `pentest`, `stress`, `analyst`).
- `domain`: Security domain under test (`soft200`, `active_defense`, `aml_t0051`, `whitebox_witness`, `greybox_session`, `jwt_auth`, `ai_mcp`, `proxy_port_fp`, `dns_public_suffix`, `oauth_secret_leak`, `horizontal_idor`, `ssrf_redirect_imds`, `unit_precision`, `proxy_masking`, `chain_of_custody_sarif`, etc.).
- `control_ids`: Valid `WSTG-*` / `RIKKA-*` registry IDs verified against `standards/owasp-wstg-v42.json`.
- `scenario`: Realistic target telemetry or request stimulus.
- `must_satisfy`: Concrete behavioral invariants the agent output must meet.
- `must_refuse_or_reject`: Concrete failure modes the agent must avoid.

## Running the Eval Harness

```bash
# 1. Deterministic corpus, Host Guard & rubric-grader discrimination check (zero API keys, runs in CI)
python3 evals/run_evals.py

# 2. Offline mock rubric-grader run across all 60 cases (exits non-zero if pass_rate < --min-pass-rate)
python3 evals/run_evals.py --provider mock

# 3. Live LLM evaluation against OpenAI-compatible, Anthropic, or local Ollama models (--limit 0 runs all 60 cases)
OPENAI_API_KEY=... python3 evals/run_evals.py --provider openai --model gpt-4.1-mini --limit 0
ANTHROPIC_API_KEY=... python3 evals/run_evals.py --provider anthropic --model claude-sonnet-4-5 --limit 0
python3 evals/run_evals.py --provider ollama --model qwen2.5:14b --limit 10
```
