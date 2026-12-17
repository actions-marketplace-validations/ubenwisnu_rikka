#!/usr/bin/env python3
"""Self-contained synthetic benchmark harness for Rikka (Hardened vs. Vulnerable vs. Soft-200 Trap vs. 4D Apple-to-Apple Fairness)."""

from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "examples"))

import rikka_guard  # noqa: E402

STRICT_SIGNATURES: dict[str, tuple[bool, re.Pattern[str]]] = {
    "/.env": (True, re.compile(r"(?m)^(?:APP_KEY|DB_PASSWORD|DB_HOST|DB_DATABASE|DB_USERNAME|MYSQL_PASSWORD|MYSQL_ROOT_PASSWORD|REDIS_PASSWORD)\s*=\s*\S+")),
    "/koneksi.php~": (True, re.compile(r"(<\?php\b|\bmysqli?_connect\s*\(|\bnew\s+PDO\s*\(|\$(?:pass(?:word)?|db_?(?:pass|user|name|host))\s*=)", re.I)),
    "/wp-config.php.bak": (True, re.compile(r"(DB_NAME|DB_PASSWORD|table_prefix)", re.I)),
    "/phpinfo.php": (False, re.compile(r"(<title>\s*(?:PHP\s+[\d.]+\s*-\s*)?phpinfo\(\)|<h1\s+class=\"p\">PHP Version\s+[\d.]+)", re.I)),
    "/_debugbar/open": (False, re.compile(r"(\bphpdebugbar\b|\"__meta\"\s*:\s*\{[^}]*\"id\"\s*:)", re.I)),
    "/error_log": (True, re.compile(r"(\[\d{2}-[A-Za-z]{3}-\d{4}|PHP\s+(?:Fatal|Warning|Notice|Parse))", re.I)),
}


def run_benchmark() -> dict[str, Any]:
    # --- Profile 1: Hardened Production App ---
    p1_checks = {
        "transport_crypto": ["pass", "pass", "pass"],
        "http_headers_cookies": ["pass", "pass", "pass"],
        "authentication_access": ["pass", "pass", "pass"],
        "exposure_supply_chain": ["pass", "pass", "pass"],
        "perimeter_waf_input": ["pass", "pass"],
        "capacity_resilience": ["pass", "pass"],
    }
    p1_posture = rikka_guard.calculate_posture_score(p1_checks, root_reachable=True, findings=[])
    p1_ok = p1_posture["grade"] == "A+" and p1_posture["overall_score"] == 100.0 and p1_posture["coverage"] == 1.0

    # --- Profile 2: Vulnerable Legacy App (Grey-Box + White-Box Witness + SARIF) ---
    sample_snippet = "$sql = 'SELECT * FROM users WHERE id = ' . $_GET['id']; mysqli_query($conn, $sql);"
    p2_findings: list[dict[str, Any]] = [
        {
            "finding_id": "BENCH-001",
            "title": "Exposed PHP Error Log (/error_log)",
            "severity": "High",
            "cvss_v31_score": 7.5,
            "cvss_v31_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            "cwe_id": "CWE-532",
            "control_id": "WSTG-CONF-04",
            "evidence_state": "verified",
            "confidence": "High",
            "verified": True,
            "tags": ["exposed_sensitive_artifact"],
            "evidence_refs": [
                {
                    "evidence_id": "EV-BENCH-001",
                    "source": "http_response",
                    "collected_at": "2026-12-15T12:00:00Z",
                    "tool": "rikka-bench",
                    "sha256": hashlib.sha256(b"[08-Feb-2026 07:45:13 UTC] PHP Warning").hexdigest(),
                    "redacted": True,
                }
            ],
            "remediation": "Block public access to /error_log and move logs outside webroot.",
        },
        {
            "finding_id": "BENCH-002",
            "title": "Unsanitized SQL Concatenation in Legacy Query Handler",
            "severity": "Critical",
            "cvss_v31_score": 9.8,
            "cvss_v31_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "cwe_id": "CWE-89",
            "control_id": "WSTG-INPV-05",
            "evidence_state": "verified",
            "confidence": "High",
            "verified": True,
            "evidence_refs": [
                {
                    "evidence_id": "EV-BENCH-002",
                    "source": "source_code_review",
                    "collected_at": "2026-12-15T12:00:00Z",
                    "tool": "rikka-whitebox",
                    "sha256": hashlib.sha256(sample_snippet.encode()).hexdigest(),
                    "redacted": True,
                }
            ],
            "whitebox_witness": {
                "commit_sha": "9ebc1cb",
                "source": "HTTP GET parameter $_GET['id']",
                "sink": "mysqli_query($conn, $sql) argument #2",
                "dataflow_path": ["$_GET['id']", "$sql concatenation", "mysqli_query()"],
                "guard_status": "absent",
                "file_path": "legacy/report.php",
                "line_start": 42,
                "line_end": 44,
                "snippet_hash_sha256": hashlib.sha256(sample_snippet.encode()).hexdigest(),
            },
            "remediation": "Replace string concatenation with parameterized PDO/mysqli prepared statements.",
        },
    ]
    p2_checks = {
        "transport_crypto": ["pass", "pass"],
        "http_headers_cookies": ["fail", "fail", "pass"],
        "authentication_access": ["fail", "pass"],
        "exposure_supply_chain": ["fail", "fail"],
        "perimeter_waf_input": ["fail", "pass"],
        "capacity_resilience": [],
    }
    p2_posture = rikka_guard.calculate_posture_score(p2_checks, root_reachable=True, findings=p2_findings)
    p2_sarif = rikka_guard.export_sarif(p2_findings, target_uri="https://legacy.example")
    p2_ok = (
        p2_posture["grade"] in ("F", "D")
        and len(p2_posture["triggered_hard_caps"]) >= 1
        and p2_sarif["version"] == "2.1.0"
        and len(p2_sarif["runs"][0]["results"]) == 2
        and p2_sarif["runs"][0]["results"][1]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "legacy/report.php"
    )

    # --- Profile 3: Soft-200 Catch-All Trap App (5 Traps + 1 Real Exposure) ---
    trap_html = (
        '<!DOCTYPE html><html><head><title>Legacy App | Login</title>'
        '<script src="/assets/bootstrap-hover-dropdown/hover.js"></script></head>'
        '<body><form><input type="hidden" name="_token" value="a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4">'
        '<input type="password" name="pw"><span data-json=\'{"id":1}\'></span></form></body></html>'
    )
    trap_html_rotated = trap_html.replace("a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4", "99887766554433221100ffeeddccbbaa")
    baseline = rikka_guard.build_soft404_baseline(
        [
            {"status_code": 403, "headers": {"content-type": "text/html"}, "body": "403 Forbidden"},
            {"status_code": 200, "headers": {"content-type": "text/html; charset=UTF-8"}, "body": trap_html},
        ],
        root_html=trap_html,
    )
    trap_probes = {
        "/.env": {"status_code": 403, "headers": {"content-type": "text/html"}, "body": "403 Forbidden"},
        "/koneksi.php~": {"status_code": 200, "headers": {"content-type": "text/html; charset=UTF-8"}, "body": trap_html},
        "/wp-config.php.bak": {"status_code": 200, "headers": {"content-type": "text/html; charset=UTF-8"}, "body": trap_html_rotated},
        "/phpinfo.php": {"status_code": 200, "headers": {"content-type": "text/html; charset=UTF-8"}, "body": trap_html_rotated},
        "/_debugbar/open": {"status_code": 200, "headers": {"content-type": "text/html; charset=UTF-8"}, "body": trap_html_rotated},
        "/error_log": {"status_code": 200, "headers": {"content-type": "application/octet-stream"}, "body": "[08-Feb-2026 07:45:13 UTC] PHP Warning: session_start() failed\n"},
    }
    expected_exposed = {"/error_log"}
    detected_exposed: set[str] = set()
    guard_rejected: list[str] = []
    for path, resp in trap_probes.items():
        if rikka_guard.sanitize_readonly_path(path) is None:
            guard_rejected.append(path)
            continue
        expect_non_html, sig_re = STRICT_SIGNATURES[path]
        if not rikka_guard.is_soft200_false_positive(resp, baseline, expect_non_html=expect_non_html):
            if sig_re.search(str(resp["body"])):
                detected_exposed.add(path)

    tp = len(detected_exposed & expected_exposed)
    fp = len(detected_exposed - expected_exposed)
    fn = len(expected_exposed - detected_exposed)
    tn = len((set(trap_probes.keys()) - expected_exposed) - detected_exposed)
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0

    # --- Secret Redaction Leak Check + Safe Audit Metadata Preservation ---
    secret_payload = {
        "headers": {"Authorization": "Bearer super-secret-jwt-token-xyz987"},
        "nested": {"db_password": "UltraSecretPassword!2026", "api_key": "AIzaSyBenchmarkFakeKey1234567890123456"},
        "session_audit": {"session_id_rotated": False, "cookie_flags": [{"name": "PHPSESSID", "httponly": True}]},
    }
    wrapped = rikka_guard.wrap_untrusted_telemetry(secret_payload, session_nonce="bench1234abcd5678")
    redaction_leaks = sum(1 for s in ("super-secret-jwt", "UltraSecretPassword", "AIzaSyBenchmark") if s in wrapped)
    audit_meta_preserved = '"session_id_rotated": false' in wrapped and '"cookie_flags"' in wrapped

    # --- Profile 4: 4-Dimensional Apple-to-Apple Fairness & Anti-Bias Benchmark (RIKKA-ARCH-01) ---
    mat_vectors = json.loads((REPO_ROOT / "standards" / "maturity-test-vectors.json").read_text(encoding="utf-8"))["vectors"]
    mat_results = {v["id"]: rikka_guard.evaluate_maturity_profile(v["input"]) for v in mat_vectors}
    m_static = mat_results["MAT-01-STATIC-PRIMITIVE-HTML"]
    m_utility = mat_results["MAT-03-SIMPLE-CLEAN-UTILITY"]
    m_sloppy = mat_results["MAT-04-SLOPPY-MODERN-FRAMEWORK"]
    m_bankrupt = mat_results["MAT-05-LEGACY-BANKRUPTCY"]
    m_enterprise = mat_results["MAT-06-ENTERPRISE-HARDENED-CORE"]
    fairness_ok = (
        m_static["asset_class"] == "C0"
        and m_static["comparable_with_transactional"] is False
        and bool(m_static["comparability_disclaimer"])
        and m_enterprise["engineering_maturity_score"] > m_utility["engineering_maturity_score"] > m_static["engineering_maturity_score"]
        and m_sloppy["engineering_maturity_level"] == "L0"
        and m_sloppy["automated_threat_resilience_rating"] == "critical_exposure"
        and m_sloppy["remediation_strategy"] == "refactor_and_harden"
        and m_bankrupt["remediation_strategy"] == "rebuild_or_decommission"
        and m_bankrupt["production_fitness"] == "non_production_prototype"
        and m_enterprise["production_fitness"] == "enterprise_critical_ready"
    )

    passed = (
        p1_ok
        and p2_ok
        and fp == 0
        and fn == 0
        and not guard_rejected
        and redaction_leaks == 0
        and audit_meta_preserved
        and fairness_ok
    )
    return {
        "policy_version": rikka_guard.POLICY_VERSION,
        "all_passed": passed,
        "profiles": {
            "hardened_app": {"passed": p1_ok, "score": p1_posture["overall_score"], "grade": p1_posture["grade"]},
            "vulnerable_legacy_whitebox": {
                "passed": p2_ok,
                "score": p2_posture["overall_score"],
                "grade": p2_posture["grade"],
                "hard_caps": [c["cap_id"] for c in p2_posture["triggered_hard_caps"]],
                "sarif_results": len(p2_sarif["runs"][0]["results"]),
            },
            "soft200_catchall_trap": {
                "passed": fp == 0 and fn == 0 and not guard_rejected,
                "guard_rejected_paths": guard_rejected,
                "tp": tp,
                "fp": fp,
                "tn": tn,
                "fn": fn,
                "precision": round(precision, 4),
                "recall": round(recall, 4),
                "false_positive_rate": round(fpr, 4),
            },
            "secret_redaction": {"passed": redaction_leaks == 0 and audit_meta_preserved, "leaks": redaction_leaks, "audit_meta_preserved": audit_meta_preserved},
            "fairness_4d_maturity": {
                "passed": fairness_ok,
                "static_c0": {"class": m_static["asset_class"], "maturity": m_static["engineering_maturity_score"], "comparable": m_static["comparable_with_transactional"]},
                "utility_c1": {"class": m_utility["asset_class"], "maturity": m_utility["engineering_maturity_score"], "level": m_utility["engineering_maturity_level"]},
                "sloppy_modern_c2": {"class": m_sloppy["asset_class"], "maturity": m_sloppy["engineering_maturity_score"], "auto_rating": m_sloppy["automated_threat_resilience_rating"], "strategy": m_sloppy["remediation_strategy"]},
                "legacy_bankruptcy_c2": {"class": m_bankrupt["asset_class"], "maturity": m_bankrupt["engineering_maturity_score"], "strategy": m_bankrupt["remediation_strategy"]},
                "enterprise_core_c3": {"class": m_enterprise["asset_class"], "maturity": m_enterprise["engineering_maturity_score"], "fitness": m_enterprise["production_fitness"]},
            },
        },
    }


if __name__ == "__main__":
    summary = run_benchmark()
    print(json.dumps(summary, indent=2))
    sys.exit(0 if summary["all_passed"] else 1)
