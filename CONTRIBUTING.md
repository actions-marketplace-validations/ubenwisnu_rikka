# Contributing to Rikka (`ubenwisnu/rikka`)

Thank you for helping improve open, honest, evidence-grounded security audit testing.

## Core Principles for Contributions

1. **Evidence Over Hype & Semantic Control Review**: Every playbook check must name the concrete trust boundary, observable HTTP/TLS/DNS/k6 evidence, CWE/MITRE identifier, validated `WSTG-*` or `RIKKA-*` control ID (`standards/owasp-wstg-v42.json`), and refutation criteria (`verified`/`confirmed` vs `potential`/`needs_validation` vs `observed`/`hardening_note`). Reviewers must verify not only that a cited `WSTG-*` ID exists in the registry, but also that its official OWASP test scope semantically matches the check being described.
2. **Strictly Non-Destructive & Centralized Mutating Tokens**: Pull requests introducing offensive exploitation payloads, webshells, credential stuffing scripts, or destructive commands will be rejected. All forbidden path-mutation tokens live in one single source of truth (`standards/mutating-tokens.json`) and are enforced identically across PHP, Python, TypeScript, and Go host guards.
3. **Uniform YAML Frontmatter & Prompt-Injection Hygiene**: Every Markdown file across `SKILL.md` and the 6 cognitive layers (`souls/`, `rules/`, `skills/`, `styles/`, `workflows/`, `memorys/`) **must** start with valid YAML frontmatter (`--- ... ---`) defining `name`, `description`, `layer`, `agent`, `version`, and `last_updated`, and is scanned automatically in CI against embedded prompt-injection or score-override directives.
4. **Vendor, Entity & Jurisdiction Neutrality**: Keep all rules, playbooks, schemas, and baseline memories vendor-neutral, organization-agnostic, and jurisdiction-neutral. Never commit private hostnames, internal RFC1918 topologies, proprietary document IDs, or unredacted customer telemetry.
5. **Scope Honesty & Host-Boundary Discipline**: Clearly distinguish what external/black-box assessments can observe from hardware, kernel, firmware, RF, or multi-account business-logic vectors, and keep hard execution guardrails enforced in deterministic host code (`examples/RikkaGuard.php`, `examples/rikka_guard.py`, `examples/rikkaGuard.ts`, `examples/go/rikka_guard.go`).

## Validation Checklist Before Opening a PR

```bash
# 1. Run frontmatter, OWASP WSTG v4.2 registry, Draft 2020-12 JSON Schema instances,
#    4-language RikkaGuard parity (Python/PHP/TS/Go), 4D maturity fairness,
#    Markdown supply-chain scan, eval grader self-tests, and sync traversal tests
RIKKA_REQUIRE_ALL=1 ./scripts/validate.sh

# 2. Verify sync installer dry-run and temporary directory installation (6 layers + schemas + standards)
./scripts/sync-to-project.sh /tmp/test-rikka-sync --dry-run
./scripts/sync-to-project.sh /tmp/test-rikka-sync --all-dirs
```
