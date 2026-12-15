# Rikka Synthetic Defensive Benchmark Harness (`benchmarks/`)

Self-contained, zero-network, reproducible benchmark verifying Rikka's deterministic detection accuracy, Soft-200 false-positive immunity, secret redaction, posture scoring, White-Box witness handling, and SARIF v2.1.0 output across three synthetic target profiles:

1. **Profile 1 — Hardened Production App**: Strong TLS 1.3 + PQC, complete headers/cookies, active WAF `429`/`403`, zero exposed artifacts → expects **Grade `A+`**, **0 False Positives**.
2. **Profile 2 — Vulnerable Legacy App (Grey-Box + White-Box)**: Real `/error_log`, `.js.map`, `CISA KEV`, unrotated session cookie, `alg: none` JWT, and White-Box SQLi witness → expects **100% True Positive Recall**, **Hard-Cap triggered**, **valid SARIF v2.1.0 output**.
3. **Profile 3 — Soft-200 Catch-All Trap App**: Every nonexistent path (`/.env`, `/koneksi.php~`, `/wp-config.php.bak`, `/phpinfo.php`, `/_debugbar/open`) returns `HTTP 200` login HTML containing `bootstrap-hover-dropdown`, `<input type="password">`, and `"id":`, while `/error_log` returns a real PHP log → expects **0% False Positive Rate** and **100% True Positive Recall**.

## Usage

```bash
python3 benchmarks/run_benchmarks.py
```
