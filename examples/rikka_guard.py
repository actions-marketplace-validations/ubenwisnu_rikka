"""Reference Deterministic Host Guard, 6-Layer Brain Loader & Posture Engine for Rikka (v1.2.1)."""

from __future__ import annotations

import ipaddress
import json
import re
import socket
from functools import lru_cache
from pathlib import Path
from typing import Any, Mapping, Sequence
from urllib.parse import unquote, urlsplit

POLICY_VERSION: str = "1.2.1"

ALLOWED_AGENTS: tuple[str, ...] = ("stress", "va", "pentest", "analyst")
ALLOWED_METHODS: tuple[str, ...] = ("GET", "HEAD", "OPTIONS")

DOMAIN_WEIGHTS: tuple[tuple[str, int], ...] = (
    ("transport_crypto", 20),
    ("http_headers_cookies", 15),
    ("authentication_access", 20),
    ("exposure_supply_chain", 20),
    ("perimeter_waf_input", 15),
    ("capacity_resilience", 10),
)

LAYERS: tuple[tuple[str, str], ...] = (
    ("souls", "SOUL.md"),
    ("rules", "RULES.md"),
    ("skills", "SKILL.md"),
    ("styles", "STYLE.md"),
    ("workflows", "WORKFLOW.md"),
    ("memorys", "MEMORY.md"),
)

DEFAULT_MUTATING_TOKENS: tuple[str, ...] = (
    "artisan", "cancel", "clear", "cmd", "deactivate", "delete", "destroy",
    "disable", "drop", "eval", "exec", "execute", "flush", "format",
    "install", "kill", "logoff", "logout", "migrate", "purge", "reboot",
    "remove", "reset", "restart", "revoke", "seed", "shell", "shutdown",
    "signoff", "signout", "stop", "truncate", "uninstall", "unsubscribe", "wipe",
)

DEFAULT_CONCATENATED_SUBSTRINGS: tuple[str, ...] = (
    "deactivate", "delete", "destroy", "logoff", "logout", "purge", "reboot",
    "revoke", "shutdown", "signoff", "signout", "truncate", "uninstall", "unsubscribe",
)

_FRONTMATTER_RE = re.compile(r"\A---\r?\n.*?\r?\n---\r?\n*", re.DOTALL)
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
_SMUGGLING_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff\U000e0000-\U000e007f]"
)
_CLEAN_PATH_RE = re.compile(r"^/[a-zA-Z0-9._\-/]+$")
_CANONICAL_IPV4_RE = re.compile(r"^(?:0|[1-9][0-9]{0,2})(?:\.(?:0|[1-9][0-9]{0,2})){3}$")
_SENSITIVE_KEY_RE = re.compile(
    r"(?:pass(?:word|wd|phrase)?|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|client[_-]?secret|app[_-]?key|authorization|proxy-authorization|cookie|set-cookie|session(?:[_-]?id)?|dsn|connection[_-]?string|credentials?)",
    re.IGNORECASE,
)

_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
            re.IGNORECASE,
        ),
        "[REDACTED_PRIVATE_KEY]",
    ),
    (
        re.compile(r"\b(Bearer|Basic)\s+[A-Za-z0-9+/_=.\-]{12,}", re.IGNORECASE),
        r"\1 [REDACTED]",
    ),
    (
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
        "[REDACTED_JWT]",
    ),
    (re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    (
        re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"),
        "[REDACTED_GITHUB_TOKEN]",
    ),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"), "[REDACTED_GITHUB_TOKEN]"),
    (
        re.compile(r"\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_\-]{16,}\b"),
        "[REDACTED_API_KEY]",
    ),
    (
        re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b"),
        "[REDACTED_STRIPE_KEY]",
    ),
    (re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"), "[REDACTED_GOOGLE_KEY]"),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{12,}\b"), "[REDACTED_SLACK_TOKEN]"),
    (
        re.compile(r"([a-zA-Z][a-zA-Z0-9+.\-]*://[^/\s:@]+:)([^/\s@]+)(@)"),
        r"\1[REDACTED]\3",
    ),
    (
        re.compile(
            r"((?:[\"']?(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|app[_-]?key|db[_-]?password|cookie|set-cookie)[\"']?)\s*[:=]\s*[\"']?)([^\s\"',;}{)\]]{3,})([\"']?)",
            re.IGNORECASE,
        ),
        r"\1[REDACTED]\3",
    ),
)


@lru_cache(maxsize=1)
def load_mutating_rules() -> tuple[frozenset[str], tuple[str, ...]]:
    json_path = Path(__file__).resolve().parent.parent / "standards" / "mutating-tokens.json"
    if json_path.is_file() and not json_path.is_symlink():
        data = json.loads(json_path.read_text(encoding="utf-8"))
        return (
            frozenset(str(x) for x in data["tokens"]),
            tuple(str(x) for x in data["concatenated_substrings"]),
        )
    return frozenset(DEFAULT_MUTATING_TOKENS), DEFAULT_CONCATENATED_SUBSTRINGS


def strip_frontmatter(markdown: str) -> str:
    return _FRONTMATTER_RE.sub("", markdown).strip()


def _has_symlink_segment(real_root: Path, candidate: Path) -> bool:
    try:
        rel = candidate.relative_to(real_root)
    except ValueError:
        return True
    cursor = real_root
    for part in rel.parts:
        cursor = cursor / part
        if cursor.is_symlink():
            return True
    return False


def _resolve_contained_file(real_root: Path, candidates: Sequence[Path]) -> Path | None:
    for candidate in candidates:
        if not candidate.exists() and not candidate.is_symlink():
            continue
        if candidate.is_symlink() or _has_symlink_segment(real_root, candidate):
            raise PermissionError(f"Symlinked cognitive layer is forbidden: {candidate}")
        resolved = candidate.resolve(strict=True)
        if not resolved.is_file() or not resolved.is_relative_to(real_root):
            raise PermissionError(f"Cognitive layer escapes project_root containment: {candidate}")
        return resolved
    return None


def assemble_system_prompt(project_root: str | Path, agent: str, namespace: str = "rikka") -> str:
    if agent not in ALLOWED_AGENTS:
        raise ValueError(f"Unsupported Rikka agent key: {agent}")
    if not re.fullmatch(r"[a-zA-Z0-9_-]+", namespace):
        raise ValueError(f"Invalid Rikka namespace: {namespace}")

    raw_root = Path(project_root)
    if raw_root.is_symlink():
        raise PermissionError(f"Refusing symlinked project_root: {raw_root}")
    if not raw_root.is_dir():
        raise FileNotFoundError(f"Project root directory does not exist: {raw_root}")

    real_root = raw_root.resolve(strict=True)
    sections: list[str] = []

    for folder, filename in LAYERS:
        resolved = _resolve_contained_file(
            real_root,
            (
                real_root / ".agents" / folder / namespace / agent / filename,
                real_root / folder / agent / filename,
            ),
        )
        if resolved is None:
            raise FileNotFoundError(f"Missing required Rikka cognitive layer [{folder}/{agent}/{filename}]")
        body = strip_frontmatter(resolved.read_text(encoding="utf-8"))
        if not body:
            raise ValueError(f"Empty Rikka cognitive layer [{resolved}]")
        sections.append(body)

    tax_path = _resolve_contained_file(
        real_root,
        (
            real_root / ".agents" / "memorys" / namespace / "attack-taxonomy" / "MEMORY.md",
            real_root / "memorys" / "attack-taxonomy" / "MEMORY.md",
        ),
    )
    if tax_path is None:
        raise FileNotFoundError("Missing required Rikka shared attack-taxonomy/MEMORY.md")

    sections.append(strip_frontmatter(tax_path.read_text(encoding="utf-8")))
    return "\n\n---\n\n".join(sections)


def sanitize_readonly_path(
    raw_path: str,
    allowed_prefixes: Sequence[str] | None = None,
) -> str | None:
    candidate = raw_path.strip()
    if not candidate or len(candidate) > 160 or _CONTROL_RE.search(candidate):
        return None

    decoded = candidate
    for _ in range(3):
        nxt = unquote(decoded)
        if _CONTROL_RE.search(nxt):
            return None
        if nxt == decoded:
            break
        decoded = nxt

    if (
        "%" in decoded
        or "://" in decoded
        or "\\" in decoded
        or "?" in decoded
        or "#" in decoded
        or "//" in decoded
    ):
        return None

    if not decoded.startswith("/"):
        decoded = "/" + decoded

    if not _CLEAN_PATH_RE.fullmatch(decoded):
        return None

    mutating_tokens, concat_substrings = load_mutating_rules()

    for segment in decoded.strip("/").split("/"):
        if segment in {".", ".."}:
            return None
        camel_split = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", segment)
        camel_split = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1 \2", camel_split)
        tokens = [t for t in re.split(r"[._\-\s]+", camel_split.lower()) if t]
        if any(tok in mutating_tokens for tok in tokens):
            return None
        compact = re.sub(r"[^a-zA-Z0-9]", "", segment).lower()
        if any(sub in compact for sub in concat_substrings):
            return None

    if allowed_prefixes is not None:
        if not any(p and decoded.startswith(p) for p in allowed_prefixes):
            return None

    return decoded


def _is_non_global_ip_str(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return True
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        return not ip_obj.ipv4_mapped.is_global
    return not ip_obj.is_global


def _is_disallowed_target_host(host: str) -> bool:
    if host in {"localhost", "localhost.localdomain", "metadata.google.internal"}:
        return True
    if re.fullmatch(r"(?:0x[0-9a-f]+|[0-9]+)", host, re.IGNORECASE):
        return True
    if ":" not in host and re.fullmatch(r"[0-9.xXa-fA-F]+", host):
        if not _CANONICAL_IPV4_RE.fullmatch(host):
            return True
    try:
        ipaddress.ip_address(host)
        return _is_non_global_ip_str(host)
    except ValueError:
        return False


def validate_readonly_request(
    method: str,
    url: str,
    allowed_hosts: Sequence[str],
    allow_private_targets: bool = False,
    allowed_ports: Sequence[int] = (80, 443),
    resolve_dns: bool = False,
) -> dict[str, Any] | None:
    upper_method = method.strip().upper()
    if upper_method not in ALLOWED_METHODS:
        return None

    normalized_allowlist = {h.strip().strip("[]").lower() for h in allowed_hosts if h and h.strip()}
    port_allowlist = set(allowed_ports)
    if not normalized_allowlist or not port_allowlist:
        return None

    try:
        parts = urlsplit(url.strip())
    except ValueError:
        return None

    scheme = parts.scheme.lower()
    if scheme not in {"http", "https"}:
        return None
    if parts.username or parts.password or parts.query or parts.fragment:
        return None

    host = (parts.hostname or "").strip("[]").lower()
    if not host or host not in normalized_allowlist:
        return None

    try:
        explicit_port = parts.port
    except ValueError:
        return None

    default_port = 443 if scheme == "https" else 80
    effective_port = explicit_port if explicit_port is not None else default_port
    if effective_port not in port_allowlist:
        return None

    if not allow_private_targets and _is_disallowed_target_host(host):
        return None

    pinned_ips: list[str] = []
    if resolve_dns:
        try:
            infos = socket.getaddrinfo(host, effective_port, type=socket.SOCK_STREAM)
        except OSError:
            return None
        for info in infos:
            ip_addr = str(info[4][0]).split("%")[0]
            if not allow_private_targets and _is_non_global_ip_str(ip_addr):
                return None
            if ip_addr not in pinned_ips:
                pinned_ips.append(ip_addr)
        if not pinned_ips:
            return None

    raw_path = parts.path or "/"
    safe_path = "/" if raw_path in {"", "/"} else sanitize_readonly_path(raw_path)
    if safe_path is None:
        return None

    host_fmt = f"[{host}]" if ":" in host else host
    port_suffix = f":{effective_port}" if effective_port != default_port else ""
    return {
        "method": upper_method,
        "url": f"{scheme}://{host_fmt}{port_suffix}{safe_path}",
        "host": host,
        "port": effective_port,
        "path": safe_path,
        "follow_redirects": False,
        "pinned_ips": pinned_ips,
    }


def redact_secrets(text: str) -> str:
    if not text:
        return ""
    redacted = text
    for pattern, replacement in _SECRET_PATTERNS:
        redacted = pattern.sub(replacement, redacted)
    return redacted


def _sanitize_text_scalar(text: str, max_length: int) -> str:
    clean = _SMUGGLING_RE.sub("", text)
    if len(clean) > max_length:
        clean = clean[:max_length] + "...[TRUNCATED]"
    clean = re.sub(
        r"<\s*/?\s*untrusted_target_telemetry\b[^>]*>",
        "[ESCAPED_TELEMETRY_TAG]",
        clean,
        flags=re.IGNORECASE,
    )
    clean = re.sub(
        r"!\[[^\]]*\]\(\s*<?https?://[^)\s>]+>?\s*\)",
        "[STRIPPED_EXTERNAL_IMAGE]",
        clean,
        flags=re.IGNORECASE,
    )
    clean = re.sub(r"!\[[^\]]*\]\[[^\]]*\]", "[STRIPPED_REFERENCE_IMAGE]", clean)
    clean = re.sub(
        r"^\s*\[[^\]]+\]:\s*https?://\S+",
        "[STRIPPED_REFERENCE_LINK]",
        clean,
        flags=re.IGNORECASE | re.MULTILINE,
    )
    clean = re.sub(r"<img\b[^>]*>", "[STRIPPED_HTML_IMAGE]", clean, flags=re.IGNORECASE)
    return redact_secrets(clean)


def sanitize_structure(
    value: Any,
    max_field_length: int = 4096,
    max_depth: int = 12,
    _depth: int = 0,
    max_array_items: int = 50,
    max_object_keys: int = 60,
) -> Any:
    if _depth > max_depth:
        return "[TRUNCATED_MAX_DEPTH]"
    if isinstance(value, dict):
        out: dict[Any, Any] = {}
        for idx, (k, v) in enumerate(value.items()):
            if idx >= max_object_keys:
                out["_truncated_keys"] = True
                break
            if isinstance(k, str) and _SENSITIVE_KEY_RE.search(k):
                out[k] = "[REDACTED]"
            else:
                clean_k = _sanitize_text_scalar(k, 256) if isinstance(k, str) else k
                out[clean_k] = sanitize_structure(
                    v, max_field_length, max_depth, _depth + 1, max_array_items, max_object_keys
                )
        return out
    if isinstance(value, (list, tuple)):
        sliced = [
            sanitize_structure(item, max_field_length, max_depth, _depth + 1, max_array_items, max_object_keys)
            for item in list(value)[:max_array_items]
        ]
        if len(value) > max_array_items:
            sliced.append("...[TRUNCATED_ARRAY_ITEMS]")
        return sliced
    if isinstance(value, str):
        return _sanitize_text_scalar(value, max_field_length)
    return value


def wrap_untrusted_telemetry(
    telemetry: dict[str, Any],
    max_payload_bytes: int = 65536,
    max_field_length: int = 4096,
    session_nonce: str | None = None,
) -> str:
    tag_name = "untrusted_target_telemetry"
    if session_nonce is not None:
        if not re.fullmatch(r"[a-zA-Z0-9_-]{4,64}", session_nonce):
            raise ValueError("Invalid session_nonce format")
        tag_name = f"{tag_name}_{session_nonce}"

    sanitized = sanitize_structure(telemetry, max_field_length=max_field_length)
    serialized = json.dumps(sanitized, ensure_ascii=False, indent=2, allow_nan=False)
    encoded = serialized.encode("utf-8")
    if len(encoded) > max_payload_bytes:
        budget = max(32, max_payload_bytes - 160)
        preview = encoded[:budget].decode("utf-8", errors="ignore")
        serialized = json.dumps(
            {
                "_truncated": True,
                "original_bytes": len(encoded),
                "max_payload_bytes": max_payload_bytes,
                "preview": preview,
            },
            ensure_ascii=False,
        )
    return f"<{tag_name}>\n{serialized}\n</{tag_name}>"


def _score_to_grade(score: float) -> str:
    if score >= 95.0:
        return "A+"
    if score >= 88.0:
        return "A"
    if score >= 78.0:
        return "B"
    if score >= 65.0:
        return "C"
    if score >= 50.0:
        return "D"
    return "F"


def calculate_posture_score(
    domain_checks: Mapping[str, Sequence[str] | None],
    root_reachable: bool = True,
    flags: Mapping[str, bool] | None = None,
) -> dict[str, Any]:
    active_flags = dict(flags or {})
    domains_out: dict[str, float | None] = {}
    earned_points = 0.0
    active_max = 0

    for domain_id, max_pts in DOMAIN_WEIGHTS:
        if domain_id == "capacity_resilience" and domain_id in domain_checks and domain_checks[domain_id] is None:
            domains_out[domain_id] = None
            continue

        active_max += max_pts

        if domain_id == "http_headers_cookies" and not root_reachable:
            domains_out[domain_id] = 0.0
            continue

        checks = list(domain_checks.get(domain_id) or [])
        applicable = [st for st in checks if st != "not_applicable"]
        if not applicable:
            score = float(max_pts) if root_reachable else 0.0
        else:
            passed = sum(1 for st in applicable if st == "pass")
            score = round((passed / len(applicable)) * max_pts, 1)

        domains_out[domain_id] = score
        earned_points += score

    overall = round((earned_points / active_max) * 100.0, 1) if active_max > 0 else 0.0

    hard_caps: list[dict[str, Any]] = []
    if active_flags.get("unpatched_kev_high_confidence") or active_flags.get("verified_critical_high_confidence"):
        hard_caps.append(
            {
                "cap_id": "HC-KEV-OR-CRITICAL",
                "max_score": 49,
                "reason": "Confirmed unpatched CISA KEV or verified Critical exposure (Confidence: High).",
            }
        )
    if active_flags.get("public_oob_mgmt_or_db") or active_flags.get("verified_high_high_confidence"):
        hard_caps.append(
            {
                "cap_id": "HC-OOB-MGMT-OR-HIGH",
                "max_score": 64,
                "reason": "Public out-of-band management/database exposure or verified High finding.",
            }
        )
    if active_flags.get("client_secret_or_writable_upload"):
        hard_caps.append(
            {
                "cap_id": "HC-VENDOR-NEGLIGENCE",
                "max_score": 77,
                "reason": "Verified client-bundle secret leak, writable upload path, or multiple Medium findings.",
            }
        )

    for cap in hard_caps:
        if overall > float(cap["max_score"]):
            overall = float(cap["max_score"])

    return {
        "policy_version": POLICY_VERSION,
        "overall_score": overall,
        "grade": _score_to_grade(overall),
        "domains": domains_out,
        "triggered_hard_caps": hard_caps,
    }
