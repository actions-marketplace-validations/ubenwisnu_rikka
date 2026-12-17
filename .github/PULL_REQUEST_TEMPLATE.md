## Summary

Describe the purpose of this Pull Request clearly and link any related issue.

## Type of Change

- [ ] Bug fix / parity correction
- [ ] New defensive control, schema, or Host Guard capability
- [ ] Cognitive layer / playbook enrichment (keeping vendor neutrality)
- [ ] Evaluation corpus (`evals/cases.jsonl`) or benchmark update
- [ ] Documentation / community standards update

## Mandatory Rikka Checklist

- [ ] Strictly non-destructive & defensive (zero exploit payloads, zero webshells, zero bypasses)
- [ ] 100% vendor-neutral & free of internal corporate data, secrets, or monetary speculation
- [ ] Uniform YAML frontmatter (`version`, `last_updated`) preserved across all 26 cognitive Markdown files
- [ ] 4-language parity maintained (Python, PHP, TypeScript, Go) where applicable
- [ ] `./scripts/validate.sh` passes cleanly (all 24+ regression tests, schema checks, and secret scans)
- [ ] `python3 evals/run_evals.py --provider mock` passes cleanly (if evals/controls touched)
