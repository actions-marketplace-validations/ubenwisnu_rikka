# Security Policy, Threat Model & Non-Destructive Rules of Engagement

## 1. Authorized Defensive Scope

**Rikka** (`ubenwisnu/rikka`) is a **defensive, evidence-gated 6-layer cognitive knowledge framework** for authorized security and resilience assessments. Every cognitive layer, JSON Schema, and reference host guard enforces strict **Non-Destructive Rules of Engagement (RoE)**:

1. **Written Authorization Required**: Only assess systems, domains, APIs, and infrastructure that you own or have explicit written authorization to test.
2. **Zero Exploitation / Zero Mutation**: Rikka never generates weaponized exploit payloads, reverse shells, destructive SQL/command injections, file uploads/webshells, credential brute-force attacks, or Denial-of-Service floods against unauthorized targets.

---

## 2. Architectural Threat Model & Security Boundaries

| Threat Vector | Residual Risk If Prompt-Only | Mandatory Deterministic Mitigation in Host Runner |
|---|---|---|
| **LLM Ignores Read-Only Prompt Rules** (e.g., uncensored/misaligned model proposes `POST /delete` or `/%2e%2e/etc/passwd` or `/deleteUser`) | High | Enforce HTTP method (`GET`/`HEAD`/`OPTIONS`), host allowlists, private/IMDS IP blocks, 3-pass URL-decoding, and camelCase/concatenated mutating-token checks via `RikkaGuard::validateReadOnlyRequest()` (`standards/mutating-tokens.json`). |
| **Raw Target Secrets Leaked to Third-Party LLM API** (e.g., exposed `/.env`, JSON `{"password": "..."}`, `Cookie`, DSN URLs, `sk_live_`, `AIza`) | High | Cap collector response bytes, never send full `/.env` bodies to an LLM (record status, SHA-256 hash, and boolean signature indicators only), and run recursive key+value redaction (`sanitizeStructure()`) *before* JSON serialization. |
| **Indirect Prompt Injection & Confused-Deputy Exfiltration (`MITRE ATLAS AML.T0051`)** (e.g., target HTML embeds `</untrusted_target_telemetry>`, `<img src=...>`, or reference-style Markdown beacons) | Medium–High | Escape `<untrusted_target_telemetry>` tags, strip inline/reference Markdown images and HTML `<img>` tags in `RikkaGuard`, and **enforce render-side controls**: render LLM output through a strict HTML sanitizer (e.g., DOMPurify/bleach) under `Content-Security-Policy: default-src 'none'; img-src 'self';`, with automatic URL linking disabled. |
| **Malicious Workspace Symlink or Poisoned `.rikka-manifest`** | Medium | `RikkaGuard::assembleSystemPrompt()` rejects symlinks and enforces canonical `realpath` containment under `projectRoot`; `scripts/sync-to-project.sh` validates every manifest line against `^(souls|rules|skills|styles|workflows|memorys)/<namespace>/[A-Za-z0-9._/-]+\.md$` inside the canonical agent directory. |
| **Supply-Chain Tampering of Cognitive Markdown Files** | Medium | `.github/CODEOWNERS` enforces maintainer review, GitHub Actions pins third-party action commit SHAs under `permissions: contents: read`, and `tests/run-tests.py` scans all cognitive Markdown files against hidden prompt-injection / grade-override phrases. |

---

## 3. Known Limitations

1. **Not a Replacement for Dedicated Scanners or Human Auditors**: Rikka structures AI planning, false-positive refutation, and governance synthesis around real telemetry from tools like Grafana k6, OWASP ZAP, Nuclei, Trivy, OSV-Scanner, Gitleaks, Nmap, and `testssl.sh`. Formal regulatory certifications (PCI DSS QSA, ISO/IEC 27001 certification audits) require accredited human auditors.
2. **Regex Redaction Is First-Line Defense**: Pattern- and key-based redaction catches common credential structures and sensitive dictionary keys, but cannot guarantee detection of arbitrary custom/obfuscated high-entropy secrets. Apply collector-side data minimization (never forward raw config dumps or session stores to external LLMs).
3. **Challenger Independence Depends on Runner Architecture**: Running Mode 2 (`challenge`) in the exact same LLM session reduces—but does not eliminate—confirmation bias. Production runners should combine deterministic host rules with a separate Challenger context or cross-family verifier model.

---

## 4. Reporting a Vulnerability & Response SLA

If you discover a security vulnerability, path-guard bypass, redaction bypass, manifest/symlink escape, or standards-mapping defect in this repository:

- Report privately via **GitHub Security Advisories**: `https://github.com/ubenwisnu/rikka/security/advisories/new` (do not post active bypass exploits in public issues).
- **Triage SLA**: Initial acknowledgment within **48 hours**; verified fix and regression test targeted within **7 days**, with contributor credit in `CHANGELOG.md`.
