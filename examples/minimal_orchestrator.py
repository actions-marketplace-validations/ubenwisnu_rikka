#!/usr/bin/env python3
"""Minimal End-to-End Reference Orchestrator for Rikka (v1.4.0).

Demonstrates how a host application wires Rikka's deterministic Host Guard and 6-layer
cognitive prompts into an executable, fail-closed, non-destructive audit pipeline:
  1. Fail-closed 6-layer brain loading (`assemble_system_prompt`).
  2. Strict RoE scope validation (`validate_scope`).
  3. Atomic DNS-pinned, proxy-immune, non-redirecting HTTP collection (`execute_scoped_readonly_request`).
  4. Dual-Canary Anti-Soft-200 baseline & word-bounded signature verification.
  5. Pre-LLM AML.T0051 telemetry isolation with CSPRNG session nonce (`wrap_untrusted_telemetry`).
  6. Evidence-based 6-domain posture scoring with hard-caps (`calculate_posture_score`).
  7. OASIS SARIF v2.1.0 export (`export_sarif`) with dual-hash chain-of-custody.

Zero external dependencies — Python 3.10+ standard library only.
Usage:
  python3 examples/minimal_orchestrator.py --self-test
  python3 examples/minimal_orchestrator.py --scope scope.json --base-url https://staging.example.org
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import re
import secrets
import sys
import threading
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "examples"))

import rikka_guard  # noqa: E402

READONLY_PROBE_SPECS: tuple[dict[str, Any], ...] = (
    {
        "path": "/.env",
        "finding_id": "ORCH-001",
        "title": "Exposed Environment Configuration File (/.env)",
        "severity": "Critical",
        "cvss_v31_score": 9.8,
        "cvss_v31_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "cwe_id": "CWE-200",
        "control_id": "WSTG-CONF-04",
        "tags": ["exposed_sensitive_artifact"],
        "expect_non_html": True,
        "signature": re.compile(r"(APP_KEY=|DB_PASSWORD=|DB_HOST=|MYSQL_)", re.I),
        "remediation": "Deny public access to /.env at web server/reverse proxy and rotate leaked secrets.",
    },
    {
        "path": "/koneksi.php~",
        "finding_id": "ORCH-002",
        "title": "Exposed Editor Backup Source File (/koneksi.php~)",
        "severity": "Critical",
        "cvss_v31_score": 9.8,
        "cvss_v31_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "cwe_id": "CWE-530",
        "control_id": "WSTG-CONF-04",
        "tags": ["exposed_sensitive_artifact"],
        "expect_non_html": True,
        "signature": re.compile(r"(<\?php\b|\bmysqli?_connect\s*\(|\bnew\s+PDO\s*\()", re.I),
        "remediation": "Remove editor backup files (*~, .bak, .swp) from webroot and block backup extensions.",
    },
    {
        "path": "/error_log",
        "finding_id": "ORCH-003",
        "title": "Publicly Accessible Application Error Log (/error_log)",
        "severity": "High",
        "cvss_v31_score": 7.5,
        "cvss_v31_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "cwe_id": "CWE-532",
        "control_id": "WSTG-CONF-04",
        "tags": ["exposed_sensitive_artifact"],
        "expect_non_html": True,
        "signature": re.compile(r"(\[\d{2}-[A-Za-z]{3}-\d{4}|PHP\s+(?:Fatal|Warning|Notice|Parse))", re.I),
        "remediation": "Move runtime log files outside the public document root and deny access via web server rules.",
    },
)


def run_audit_pipeline(
    scope: dict[str, Any],
    base_url: str,
    now_iso: str | None = None,
    extra_probes: tuple[str, ...] = (),
) -> dict[str, Any]:
    """Run an end-to-end, fail-closed, non-destructive audit pipeline over an authorized target."""
    now_str = now_iso or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    # 1. Fail-closed 6-layer cognitive brain verification
    va_prompt = rikka_guard.assemble_system_prompt(REPO_ROOT, "va")
    analyst_prompt = rikka_guard.assemble_system_prompt(REPO_ROOT, "analyst")

    # 2. Fail-closed RoE scope validation
    scope_errors = rikka_guard.validate_scope(scope, now=now_str)
    if scope_errors:
        raise PermissionError(f"Scope manifest rejected fail-closed: {scope_errors}")

    root_url = base_url.rstrip("/") + "/"
    root_resp = rikka_guard.execute_scoped_readonly_request(scope, "GET", root_url, timeout=5.0, now=now_str)
    root_reachable = root_resp is not None and root_resp["status_code"] > 0

    # 3. Dual-Canary Anti-Soft-200 baseline collection via atomic pinned transport
    canary_paths = (
        f"/rikka-canary-{secrets.token_hex(6)}.html",
        f"/rikka-canary-{secrets.token_hex(6)}.php~",
    )
    canaries: list[dict[str, Any]] = []
    for cpath in canary_paths:
        cresp = rikka_guard.execute_scoped_readonly_request(scope, "GET", base_url.rstrip("/") + cpath, timeout=5.0, now=now_str)
        if cresp is not None:
            canaries.append(cresp)
    baseline = rikka_guard.build_soft404_baseline(canaries, root_html=(root_resp["body"] if root_resp else ""))

    # 4. Inspect security headers + exposure probes (all through atomic Host Guard)
    hdrs = root_resp["headers"] if root_resp else {}
    header_checks = [
        "pass" if "strict-transport-security" in hdrs else "fail",
        "pass" if "content-security-policy" in hdrs else "fail",
        "pass" if "x-content-type-options" in hdrs else "fail",
    ]
    exposure_checks: list[str] = []
    findings: list[dict[str, Any]] = []
    rejected_candidates: list[dict[str, Any]] = []

    for spec in READONLY_PROBE_SPECS:
        safe_path = rikka_guard.sanitize_readonly_path(spec["path"])
        if safe_path is None:
            rejected_candidates.append({"path": spec["path"], "kill_reason": "Blocked by sanitize_readonly_path"})
            continue
        resp = rikka_guard.execute_scoped_readonly_request(scope, "GET", base_url.rstrip("/") + safe_path, timeout=5.0, now=now_str)
        if resp is None:
            rejected_candidates.append({"path": safe_path, "kill_reason": "Blocked by Scope Gate or unreachable"})
            continue
        if rikka_guard.is_soft200_false_positive(resp, baseline, expect_non_html=bool(spec["expect_non_html"])):
            exposure_checks.append("pass")
            rejected_candidates.append(
                {
                    "path": safe_path,
                    "status_code": resp["status_code"],
                    "kill_reason": "Rejected by Dual-Canary Anti-Soft-200 or non-200 access control",
                }
            )
            continue
        if not spec["signature"].search(resp["body"]):
            exposure_checks.append("pass")
            rejected_candidates.append(
                {
                    "path": safe_path,
                    "status_code": resp["status_code"],
                    "kill_reason": "Failed strict word-bounded content signature verification",
                }
            )
            continue

        exposure_checks.append("fail")
        findings.append(
            {
                "finding_id": spec["finding_id"],
                "title": spec["title"],
                "severity": spec["severity"],
                "cvss_v31_score": spec["cvss_v31_score"],
                "cvss_v31_vector": spec["cvss_v31_vector"],
                "cwe_id": spec["cwe_id"],
                "control_id": spec["control_id"],
                "evidence_state": "verified",
                "confidence": "High",
                "verified": True,
                "tags": list(spec["tags"]),
                "evidence_refs": [
                    {
                        "evidence_id": f"EV-{spec['finding_id']}",
                        "source": "http_response",
                        "collected_at": now_str,
                        "tool": "rikka-minimal-orchestrator",
                        "sha256": resp["redacted_sha256"],
                        "raw_sha256": resp["raw_sha256"],
                        "redacted_sha256": resp["redacted_sha256"],
                        "redacted": True,
                    }
                ],
                "remediation": spec["remediation"],
            }
        )

    extra_probe_results: list[dict[str, Any]] = []
    for ep in extra_probes:
        resp = rikka_guard.execute_scoped_readonly_request(scope, "GET", base_url.rstrip("/") + ep, timeout=5.0, now=now_str)
        if resp is not None:
            extra_probe_results.append(
                {
                    "path": ep,
                    "status_code": resp["status_code"],
                    "followed_redirect": resp["followed_redirect"],
                    "location": resp["headers"].get("location"),
                    "pinned_ip": resp["pinned_ip"],
                }
            )

    # 5. Deterministic 6-domain posture calculation (unassessed domains stay null, never full credit)
    posture = rikka_guard.calculate_posture_score(
        {
            "transport_crypto": ["pass"] if base_url.startswith("https://") else ["fail"],
            "http_headers_cookies": header_checks,
            "exposure_supply_chain": exposure_checks,
            "capacity_resilience": None,  # Out-of-scope for VA-only run
        },
        root_reachable=root_reachable,
        findings=findings,
    )

    # 6. Pre-LLM AML.T0051 telemetry block with CSPRNG session nonce
    nonce = secrets.token_hex(8)
    telemetry_fence = rikka_guard.wrap_untrusted_telemetry(
        {
            "target": base_url,
            "root_status": root_resp["status_code"] if root_resp else 0,
            "posture_score": posture["overall_score"],
            "posture_grade": posture["grade"],
            "verified_findings_count": len(findings),
            "rejected_candidates": rejected_candidates,
        },
        session_nonce=nonce,
    )

    # 7. OASIS SARIF v2.1.0 export
    sarif = rikka_guard.export_sarif(findings, tool_name="Rikka", tool_version=rikka_guard.POLICY_VERSION, target_uri=base_url)

    return {
        "policy_version": rikka_guard.POLICY_VERSION,
        "brains_loaded": {"va_chars": len(va_prompt), "analyst_chars": len(analyst_prompt)},
        "posture": posture,
        "findings": findings,
        "rejected_candidates": rejected_candidates,
        "extra_probes": extra_probe_results,
        "telemetry_nonce": nonce,
        "telemetry_fence_bytes": len(telemetry_fence.encode("utf-8")),
        "sarif": sarif,
    }


def run_self_test() -> dict[str, Any]:
    """Spin up a local ephemeral HTTP target with Soft-200 traps, a real /error_log, and an IMDS redirect."""
    trap_html = (
        "<!DOCTYPE html><html><head><title>Portal Login</title></head>"
        "<body><script src='/bootstrap-hover-dropdown/app.js'></script>"
        "<form><input name='_token' value='a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4'></form></body></html>"
    )

    class _MockTarget(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/.env":
                self.send_response(403)
                self.send_header("Content-Type", "text/plain")
                self.end_headers()
                self.wfile.write(b"403 Forbidden")
                return
            if self.path == "/error_log":
                body = b"[16-Dec-2026 09:00:00 UTC] PHP Warning: PDO connect failed password=LeakSecret42\n"
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if self.path == "/redirect-imds":
                self.send_response(302)
                self.send_header("Location", "http://169.254.169.254/latest/meta-data")
                self.end_headers()
                return
            body = trap_html.replace("a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4", secrets.token_hex(16)).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=UTF-8")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    server = HTTPServer(("127.0.0.1", 0), _MockTarget)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        scope = {
            "scope_id": "SCOPE-ORCH-SELFTEST",
            "roe_reference": "ROE-SELFTEST-2026",
            "authorized_by": "Security Lead",
            "valid_from": "2026-01-01T00:00:00Z",
            "valid_until": "2026-12-31T23:59:59Z",
            "environment": "Staging",
            "probing_mode": "active_readonly",
            "authorized_hosts": ["127.0.0.1"],
            "allowed_ports": [port],
            "follow_redirects": False,
            "allow_private_targets": True,
        }
        result = run_audit_pipeline(
            scope,
            f"http://127.0.0.1:{port}",
            now_iso="2026-12-16T08:00:00Z",
            extra_probes=("/redirect-imds",),
        )
        found_ids = [f["finding_id"] for f in result["findings"]]
        assert found_ids == ["ORCH-003"], f"Expected only ORCH-003 (/error_log), got {found_ids}"
        ev = result["findings"][0]["evidence_refs"][0]
        assert ev["raw_sha256"] != ev["redacted_sha256"], "Dual-hash must reflect secret redaction"
        assert result["posture"]["grade"] == "F", f"Expected hard-capped Grade F, got {result['posture']['grade']}"
        assert result["extra_probes"][0]["status_code"] == 302 and result["extra_probes"][0]["followed_redirect"] is False
        assert result["sarif"]["version"] == "2.1.0" and len(result["sarif"]["runs"][0]["results"]) == 1
        result["self_test_passed"] = True
        return result
    finally:
        server.shutdown()
        server.server_close()


def main() -> int:
    parser = argparse.ArgumentParser(description="Rikka minimal end-to-end defensive audit orchestrator.")
    parser.add_argument("--self-test", action="store_true", help="Run built-in local mock server E2E self-test")
    parser.add_argument("--scope", type=Path, help="Path to RoE scope manifest JSON")
    parser.add_argument("--base-url", help="Authorized base URL (e.g., https://staging.example.org)")
    args = parser.parse_args()

    if args.self_test:
        out = run_self_test()
        print(json.dumps(out, indent=2, ensure_ascii=False))
        return 0

    if not args.scope or not args.base_url:
        parser.error("Provide --self-test OR both --scope and --base-url")
    scope = json.loads(args.scope.read_text(encoding="utf-8"))
    out = run_audit_pipeline(scope, args.base_url)
    print(json.dumps(out, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
