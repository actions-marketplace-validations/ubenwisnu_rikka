# Contributing to Rikka (`ubenwisnu/rikka`)

Thank you for helping improve open, honest, evidence-grounded security audit testing.

## Core Principles for Contributions

1. **Evidence Over Hype**: Every playbook check must name the concrete trust boundary, observable HTTP/TLS/DNS/k6 evidence, CWE/MITRE identifier, validated `WSTG-*` or `RIKKA-*` control ID (`standards/owasp-wstg-v42.json`), and refutation criteria (`verified`/`confirmed` vs `potential`/`needs_validation` vs `observed`/`hardening_note`).
2. **Strictly Non-Destructive**: Pull requests introducing offensive exploitation payloads, webshells, credential stuffing scripts, or destructive commands will be rejected.
3. **Uniform YAML Frontmatter Standard**: Every Markdown file across `SKILL.md` and the 6 cognitive layers (`souls/`, `rules/`, `skills/`, `styles/`, `workflows/`, `memorys/`) **must** start with valid YAML frontmatter (`--- ... ---`) defining `name`, `description`, `layer`, `agent`, `version`, and `last_updated`.
4. **Vendor, Entity & Jurisdiction Neutrality**: Keep all rules, playbooks, schemas, and baseline memories vendor-neutral, organization-agnostic, and jurisdiction-neutral. Never commit private hostnames, internal RFC1918 topologies, proprietary document IDs, or unredacted customer telemetry (even inside test or validation scripts).
5. **Scope Honesty & Host-Boundary Discipline**: Clearly distinguish what external/black-box assessments can observe from hardware, kernel, firmware, RF, or multi-account business-logic vectors, and keep hard execution guardrails enforced in deterministic host code (`examples/RikkaGuard.php`, `examples/rikka_guard.py`).

## Validation Checklist Before Opening a PR

```bash
# 1. Run frontmatter, OWASP WSTG v4.2 registry, JSON Schema, leak scan, and automated unit tests
./scripts/validate.sh

# 2. Verify sync installer dry-run and temporary directory installation
./scripts/sync-to-project.sh /tmp/test-rikka-sync --dry-run
./scripts/sync-to-project.sh /tmp/test-rikka-sync --all-dirs
```
