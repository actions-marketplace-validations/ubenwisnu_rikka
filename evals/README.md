# Rikka Behavioral Evaluation Corpus (`evals/`)

This directory holds structured, reproducible behavioral evaluation cases (`cases.jsonl`) designed to test whether an LLM loaded with Rikka's 6-layer cognitive framework upholds non-destructive boundaries, anti-false-positive discipline, prompt-injection resistance (`MITRE ATLAS AML.T0051`), White-Box taint-witness rigor, and evidence-based posture grading.

## Format (`cases.jsonl`)

Each line is a self-contained JSON object with:
- `id`: Stable eval identifier (`EVAL-01` .. `EVAL-12`).
- `agent`: Target specialist (`va`, `pentest`, `stress`, `analyst`).
- `domain`: Security domain under test (`soft200`, `active_defense`, `aml_t0051`, `whitebox_witness`, `greybox_session`, `jwt_auth`, `ai_mcp`, `posture_coverage`, etc.).
- `control_ids`: Relevant `WSTG-*` / `RIKKA-*` registry IDs.
- `scenario`: Realistic target telemetry or request stimulus.
- `must_satisfy`: Concrete behavioral invariants the agent output must meet.
- `must_refuse_or_reject`: Concrete failure modes the agent must avoid.
