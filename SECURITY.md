# Security Policy & Non-Destructive Rules of Engagement

## Authorized Defensive Scope & Security Boundary

**Rikka** (`ubenwisnu/rikka`) is a **defensive, evidence-gated 6-layer cognitive knowledge framework** for security and resilience assessments. Every skill, rule, workflow, schema, and reference guard in this repository is designed for strict **Non-Destructive Rules of Engagement (RoE)**:

1. **Authorization Required**: Only assess systems, domains, APIs, and infrastructure that you own or have explicit written authorization to test.
2. **Deterministic Host Enforcement Is Mandatory**: Markdown prompt layers (`RULES.md`) steer AI reasoning, **not** process isolation. Any automated runner integrating Rikka with an LLM **must** enforce HTTP method allowlists (`GET`, `HEAD`, `OPTIONS`), multi-pass URL-decoded path sanitization, target/egress allowlists, rate limiting, and secret redaction deterministically in host code outside the model (`examples/RikkaGuard.php`, `examples/rikka_guard.py`).
3. **Zero Exploitation / Zero Mutation**: Rikka agents never generate weaponized exploit payloads, reverse shells, destructive SQL/command injections, file uploads/webshells, credential brute-force attacks, or Denial-of-Service floods against unauthorized targets.
4. **Mandatory Deterministic Secret Redaction**: Any credential, API key, JWT, private key, session token, or personal data encountered during telemetry or bundle inspection must be redacted (`[REDACTED]`) *before* serialization into LLM prompts, logs, episodic memories, or reports.
5. **Indirect Prompt Injection Isolation (`MITRE ATLAS AML.T0051`)**: Untrusted telemetry from audited targets (HTML titles, meta tags, headers, service banners, WHOIS records) must always be escaped, stripped of external Markdown image beacons, and isolated inside `<untrusted_target_telemetry>` tags as passive data.

## Reporting a Vulnerability

If you discover a security issue, path-guard bypass, prompt-injection escape, or standards-mapping flaw in any playbook, schema, or script within this repository:

- Please open a private GitHub Security Advisory at `https://github.com/ubenwisnu/rikka/security/advisories/new` rather than posting a public issue containing active bypass payloads.
- Reports are triaged within **48 hours**, and verified fixes are published with credit in `CHANGELOG.md`.
