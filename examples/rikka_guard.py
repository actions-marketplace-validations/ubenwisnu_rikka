"""Reference Deterministic Host Guard, 6-Layer Brain Loader, Posture Engine, Scope Gate, 4D Maturity Evaluator & Secure HTTP Transport for Rikka (v1.5.2)."""

from __future__ import annotations

import hashlib
import http.client
import ipaddress
import json
import re
import socket
import ssl
import time
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence
from urllib.parse import unquote, urlsplit

POLICY_VERSION: str = "1.5.2"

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
_CLEAN_PATH_RE = re.compile(r"^/[a-zA-Z0-9._\-~/]+$")
_CANONICAL_IPV4_RE = re.compile(r"^(?:0|[1-9][0-9]{0,2})(?:\.(?:0|[1-9][0-9]{0,2})){3}$")
_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9!#$%&'*+\-.^_`|~]+$")
_HEADER_BAD_VAL_RE = re.compile(r"[\r\n\x00]")
_CAMEL_1_RE = re.compile(r"([a-z0-9])([A-Z])")
_CAMEL_2_RE = re.compile(r"([A-Z]+)([A-Z][a-z])")
_KEY_SEP_RE = re.compile(r"[^a-zA-Z0-9]+")

_SAFE_AUDIT_META_KEYS: frozenset[str] = frozenset({
    "cookie_flags", "cookies_flags", "session_id_rotated", "session_rotated",
    "csrf_token_present", "xsrf_token_present", "token_count", "max_tokens",
    "prompt_tokens", "completion_tokens", "total_tokens", "input_tokens",
    "output_tokens", "session_timeout", "session_ttl", "session_lifetime",
    "password_policy", "password_min_length", "key_size", "key_bits",
    "public_key", "public_key_alg", "api_key_required", "token_type",
    "auth_type", "cookie_count",
})
_SAFE_META_SUFFIXES: tuple[str, ...] = (
    "_present", "_rotated", "_enabled", "_required", "_valid", "_verified",
    "_configured", "_enforced", "_count", "_length", "_policy", "_flags",
    "_ttl", "_timeout", "_lifetime", "_alg", "_algorithm", "_type",
    "_size", "_bits", "_header_name",
)
_SAFE_BOOL_PREFIXES: tuple[str, ...] = (
    "has_", "is_", "require_", "requires_", "use_", "uses_", "allow_", "supports_",
)
_SENSITIVE_EXACT_KEYS: frozenset[str] = frozenset({
    "token", "tokens", "cookie", "cookies", "session", "sessions",
    "authorization", "proxy_authorization", "set_cookie", "dsn",
    "connection_string", "credential", "credentials", "secret", "secrets",
    "password", "passwd", "passphrase", "pwd", "apikey", "api_key",
    "access_key", "private_key", "client_secret", "app_key", "session_id",
    "auth_header", "bearer",
})
_SENSITIVE_LAST_TOKENS: frozenset[str] = frozenset({
    "password", "passwd", "passphrase", "pwd", "secret", "secrets",
    "token", "tokens", "credential", "credentials", "cookie", "cookies",
    "dsn", "authorization", "apikey", "passcode", "pin",
})
_SENSITIVE_LAST_PAIRS: frozenset[str] = frozenset({
    "api_key", "access_key", "private_key", "app_key", "signing_key",
    "encryption_key", "master_key", "secret_key", "auth_key", "session_id",
    "connection_string", "set_cookie", "proxy_authorization",
})


def _normalize_key_snake(key: str) -> str:
    s = _CAMEL_1_RE.sub(r"\1_\2", key.strip())
    s = _CAMEL_2_RE.sub(r"\1_\2", s)
    return _KEY_SEP_RE.sub("_", s).strip("_").lower()


def is_sensitive_key(key: str) -> bool:
    """Detect camelCase/snake_case/kebab-case sensitive credential keys while preserving safe audit metadata."""
    norm = _normalize_key_snake(key)
    if not norm:
        return False
    if norm in _SAFE_AUDIT_META_KEYS or any(norm.endswith(sfx) for sfx in _SAFE_META_SUFFIXES):
        return False
    if norm in _SENSITIVE_EXACT_KEYS:
        return True
    parts = [p for p in norm.split("_") if p]
    if not parts:
        return False
    if parts[-1] in _SENSITIVE_LAST_TOKENS:
        return True
    if len(parts) >= 2 and f"{parts[-2]}_{parts[-1]}" in _SENSITIVE_LAST_PAIRS:
        return True
    return False


def _should_redact_sensitive_entry(key: str, value: Any) -> bool:
    if value is None or not is_sensitive_key(key):
        return False
    if isinstance(value, bool):
        norm = _normalize_key_snake(key)
        return not any(norm.startswith(pfx) for pfx in _SAFE_BOOL_PREFIXES)
    return True


def validate_request_headers(headers: Mapping[str, str] | None) -> dict[str, str] | None:
    """Validate custom HTTP headers fail-closed against RFC 7230 and CRLF/NUL injection (RK-N04)."""
    clean: dict[str, str] = {}
    for hk, hv in (headers or {}).items():
        if not isinstance(hk, str) or not isinstance(hv, str):
            return None
        if not _HEADER_NAME_RE.fullmatch(hk) or _HEADER_BAD_VAL_RE.search(hv):
            return None
        if hk.lower() != "host":
            clean[hk] = hv
    return clean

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
        def _segment_match(prefix: str) -> bool:
            base = prefix.rstrip("/")
            return bool(prefix) and (base == "" or decoded == base or decoded.startswith(base + "/"))

        if not any(_segment_match(p) for p in allowed_prefixes):
            return None

    return decoded


# Mirrors standards/non-global-ip-ranges.json (checked for parity by tests). ``ipaddress.is_global`` alone
# misses multicast, 192.88.99.0/24, 5f00::/16 and fec0::/10, so the explicit registry is applied as well.
_NON_GLOBAL_NETWORKS: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = tuple(
    ipaddress.ip_network(cidr)
    for cidr in (
        "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
        "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15",
        "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4", "255.255.255.255/32",
        "::/128", "::1/128", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64", "2001::/23", "2001:db8::/32", "2002::/16",
        "3fff::/20", "5f00::/16", "fc00::/7", "fe80::/10", "fec0::/10", "ff00::/8",
    )
)


def is_non_global_ip(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return True
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped
    if not ip_obj.is_global:
        return True
    return any(ip_obj.version == net.version and ip_obj in net for net in _NON_GLOBAL_NETWORKS)


_is_non_global_ip_str = is_non_global_ip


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
    resolver: Callable[[str, int], Sequence[str]] | None = None,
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
        raw_ips: list[str] = []
        if resolver is not None:
            try:
                raw_ips = [str(ip).split("%")[0] for ip in resolver(host, effective_port)]
            except Exception:
                return None
        else:
            try:
                infos = socket.getaddrinfo(host, effective_port, type=socket.SOCK_STREAM)
            except OSError:
                return None
            raw_ips = [str(info[4][0]).split("%")[0] for info in infos]
        for ip_addr in raw_ips:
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
            if isinstance(k, str) and _should_redact_sensitive_entry(k, v):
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
        compact = json.dumps(sanitized, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
        compact_bytes = compact.encode("utf-8")
        if len(compact_bytes) <= max_payload_bytes:
            serialized = compact
        else:
            budget = max(16, max_payload_bytes - 140)
            while True:
                preview = compact_bytes[:budget].decode("utf-8", errors="ignore")
                candidate = json.dumps(
                    {
                        "_truncated": True,
                        "original_bytes": len(encoded),
                        "max_payload_bytes": max_payload_bytes,
                        "preview": preview,
                    },
                    ensure_ascii=False,
                    separators=(",", ":"),
                )
                cand_len = len(candidate.encode("utf-8"))
                if cand_len <= max_payload_bytes or budget <= 0:
                    serialized = candidate
                    break
                overshoot = cand_len - max_payload_bytes
                budget = max(0, budget - max(16, overshoot))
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


def derive_posture_flags(findings: Sequence[Mapping[str, Any]] | None) -> dict[str, bool]:
    """Derive Hard-Cap flags deterministically from verified findings (never from LLM booleans).

    Each finding: {"severity": "critical|high|medium|low|info", "confidence": "high|medium|low",
    "verified": bool, "kev": bool, "tags": [str]}. Only ``verified is True`` findings count.
    """
    flags = {
        "unpatched_kev_high_confidence": False,
        "verified_critical_high_confidence": False,
        "public_oob_mgmt_or_db": False,
        "verified_high_high_confidence": False,
        "client_secret_or_writable_upload": False,
    }
    verified_medium = 0
    for f in findings or []:
        if f.get("verified") is not True:
            continue
        severity = str(f.get("severity", "")).lower()
        high_conf = str(f.get("confidence", "")).lower() == "high"
        tags = {str(t) for t in (f.get("tags") or [])}
        if high_conf and (f.get("kev") is True or "unpatched_kev" in tags):
            flags["unpatched_kev_high_confidence"] = True
        if high_conf and (severity == "critical" or "exposed_sensitive_artifact" in tags):
            flags["verified_critical_high_confidence"] = True
        if tags & {"public_oob_mgmt", "public_database"}:
            flags["public_oob_mgmt_or_db"] = True
        if high_conf and severity == "high":
            flags["verified_high_high_confidence"] = True
        if tags & {"client_bundle_secret", "writable_upload"}:
            flags["client_secret_or_writable_upload"] = True
        if severity == "medium":
            verified_medium += 1
    if verified_medium >= 2:
        flags["client_secret_or_writable_upload"] = True
    return flags


def calculate_posture_score(
    domain_checks: Mapping[str, Sequence[str] | None],
    root_reachable: bool = True,
    flags: Mapping[str, bool] | None = None,
    findings: Sequence[Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    """Evidence-based posture score. Domains without pass/fail evidence are *unassessed*, never full credit.

    ``not_applicable`` leaves the denominator; ``not_tested`` stays in it with zero credit.
    ``None`` for ``capacity_resilience`` means out of scope (explicitly excluded).
    """
    active_flags = dict(derive_posture_flags(findings))
    for key, value in (flags or {}).items():
        active_flags[key] = bool(active_flags.get(key)) or bool(value)

    domains_out: dict[str, float | None] = {}
    unassessed: list[str] = []
    out_of_scope: list[str] = []
    earned_points = 0.0
    active_max = 0
    assessed_max = 0

    for domain_id, max_pts in DOMAIN_WEIGHTS:
        if domain_id == "capacity_resilience" and domain_id in domain_checks and domain_checks[domain_id] is None:
            domains_out[domain_id] = None
            out_of_scope.append(domain_id)
            continue

        active_max += max_pts

        if domain_id == "http_headers_cookies" and not root_reachable:
            domains_out[domain_id] = 0.0
            assessed_max += max_pts
            continue

        checks = list(domain_checks.get(domain_id) or [])
        in_scope = [st for st in checks if st != "not_applicable"]
        has_evidence = any(st in ("pass", "fail") for st in in_scope)

        if not has_evidence:
            if not root_reachable:
                domains_out[domain_id] = 0.0
                assessed_max += max_pts
            else:
                domains_out[domain_id] = None
                unassessed.append(domain_id)
            continue

        passed = sum(1 for st in in_scope if st == "pass")
        score = round((passed / len(in_scope)) * max_pts, 1)
        domains_out[domain_id] = score
        earned_points += score
        assessed_max += max_pts

    coverage = (assessed_max / active_max) if active_max > 0 else 0.0
    overall: float | None = round((earned_points / assessed_max) * 100.0, 1) if assessed_max > 0 else None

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
    evidence_cap_triggered = bool(hard_caps)
    if overall is not None and coverage < 0.9:
        hard_caps.append(
            {
                "cap_id": "HC-INSUFFICIENT-COVERAGE",
                "max_score": 94,
                "reason": "Less than 90% of in-scope domain weight has pass/fail evidence; A+ is unavailable.",
            }
        )

    if overall is not None:
        for cap in hard_caps:
            if overall > float(cap["max_score"]):
                overall = float(cap["max_score"])

    if overall is None or (coverage < 0.5 and not evidence_cap_triggered):
        grade = "UNASSESSED"
    else:
        grade = _score_to_grade(overall)

    return {
        "policy_version": POLICY_VERSION,
        "overall_score": overall,
        "grade": grade,
        "coverage": round(coverage, 3),
        "domains": domains_out,
        "unassessed_domains": unassessed,
        "out_of_scope_domains": out_of_scope,
        "triggered_hard_caps": hard_caps,
    }


_RFC3339_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$")


def _parse_rfc3339(value: Any) -> datetime | None:
    if not isinstance(value, str) or not _RFC3339_RE.fullmatch(value):
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def validate_scope(scope: Mapping[str, Any], now: str | datetime | None = None) -> list[str]:
    """Return a list of violations; an empty list means the scope manifest is currently usable.

    This complements ``schemas/scope.schema.json`` (structure) with the runtime checks a schema cannot make:
    timezone-aware timestamps, ``valid_until > valid_from`` and the current time inside the window.
    """
    errors: list[str] = []
    required = (
        "scope_id", "roe_reference", "authorized_by", "valid_from", "valid_until", "environment",
        "probing_mode", "authorized_hosts", "allowed_ports", "follow_redirects",
    )
    for key in required:
        if key not in scope:
            errors.append(f"missing:{key}")
    if errors:
        return errors

    start = _parse_rfc3339(scope["valid_from"])
    end = _parse_rfc3339(scope["valid_until"])
    if start is None:
        errors.append("invalid:valid_from")
    if end is None:
        errors.append("invalid:valid_until")
    if start is not None and end is not None:
        if end <= start:
            errors.append("window:valid_until_not_after_valid_from")
        current = now if isinstance(now, datetime) else (_parse_rfc3339(now) if now else datetime.now(timezone.utc))
        if current is None or current.tzinfo is None:
            errors.append("invalid:now")
        elif current < start:
            errors.append("window:not_yet_valid")
        elif current > end:
            errors.append("window:expired")

    if scope["environment"] not in {"Production", "Staging", "UAT", "Development"}:
        errors.append("invalid:environment")
    if scope["probing_mode"] not in {"passive_only", "active_readonly"}:
        errors.append("invalid:probing_mode")
    if scope["follow_redirects"] is not False:
        errors.append("invalid:follow_redirects_must_be_false")
    hosts = scope["authorized_hosts"]
    if not isinstance(hosts, list) or not hosts or not all(isinstance(h, str) and h.strip() for h in hosts):
        errors.append("invalid:authorized_hosts")
    ports = scope["allowed_ports"]
    if not isinstance(ports, list) or not ports or not all(
        isinstance(p, int) and not isinstance(p, bool) and 1 <= p <= 65535 for p in ports
    ):
        errors.append("invalid:allowed_ports")

    if scope.get("stress_testing_enabled") is True:
        kill = scope.get("stress_kill_switch")
        if not isinstance(kill, Mapping) or kill.get("abort_on_breach") is not True:
            errors.append("stress:kill_switch_required")
        elif scope["environment"] == "Production" and kill.get("maintenance_window_approved") is not True:
            errors.append("stress:production_maintenance_window_not_approved")
    return errors


def scope_allows_request(
    scope: Mapping[str, Any],
    method: str,
    url: str,
    now: str | datetime | None = None,
    resolve_dns: bool = False,
    resolver: Callable[[str, int], Sequence[str]] | None = None,
) -> dict[str, Any] | None:
    """Fail-closed gate: returns the validated request descriptor only if scope AND request policy both allow it."""
    if validate_scope(scope, now) or scope.get("probing_mode") != "active_readonly":
        return None
    try:
        parts = urlsplit(url.strip())
    except ValueError:
        return None
    prefixes = list(scope.get("allowed_path_prefixes") or [])
    if prefixes and sanitize_readonly_path(parts.path or "/", prefixes) is None:
        return None
    return validate_readonly_request(
        method,
        url,
        list(scope["authorized_hosts"]),
        allow_private_targets=bool(scope.get("allow_private_targets", False)),
        allowed_ports=list(scope["allowed_ports"]),
        resolve_dns=resolve_dns,
        resolver=resolver,
    )


def scope_allows_and_resolve_request(
    scope: Mapping[str, Any],
    method: str,
    url: str,
    now: str | datetime | None = None,
    resolver: Callable[[str, int], Sequence[str]] | None = None,
) -> dict[str, Any] | None:
    """Fail-closed scope gate with mandatory DNS A/AAAA resolution and non-global IP pinning."""
    return scope_allows_request(scope, method, url, now=now, resolve_dns=True, resolver=resolver)


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """HTTPConnection that dials an exact pre-validated pinned IP with shared wall-clock deadline (zero DNS re-resolution, zero proxy)."""

    def __init__(self, pinned_ip: str, port: int, timeout: float = 5.0, deadline: float | None = None) -> None:
        super().__init__(pinned_ip, port=port, timeout=timeout)
        self._pinned_ip = pinned_ip
        self._deadline = deadline

    def _remaining_timeout(self) -> float:
        if self._deadline is None:
            return float(self.timeout or 5.0)
        rem = self._deadline - time.monotonic()
        if rem <= 0:
            raise TimeoutError("Total wall-clock deadline exceeded")
        return rem

    def connect(self) -> None:
        rem = self._remaining_timeout()
        self.sock = socket.create_connection((self._pinned_ip, self.port), rem)
        self.sock.settimeout(self._remaining_timeout())


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection dialing an exact pinned IP with shared wall-clock deadline across TCP connect and TLS handshake."""

    def __init__(
        self,
        pinned_ip: str,
        logical_host: str,
        port: int,
        timeout: float = 5.0,
        context: ssl.SSLContext | None = None,
        deadline: float | None = None,
    ) -> None:
        ctx = context or ssl.create_default_context()
        super().__init__(logical_host, port=port, timeout=timeout, context=ctx)
        self._pinned_ip = pinned_ip
        self._logical_host = logical_host
        self._deadline = deadline

    def _remaining_timeout(self) -> float:
        if self._deadline is None:
            return float(self.timeout or 5.0)
        rem = self._deadline - time.monotonic()
        if rem <= 0:
            raise TimeoutError("Total wall-clock deadline exceeded")
        return rem

    def connect(self) -> None:
        rem = self._remaining_timeout()
        raw_sock = socket.create_connection((self._pinned_ip, self.port), rem)
        try:
            raw_sock.settimeout(self._remaining_timeout())
            self.sock = self._context.wrap_socket(raw_sock, server_hostname=self._logical_host)
            self.sock.settimeout(self._remaining_timeout())
        except Exception:
            raw_sock.close()
            raise


def execute_scoped_readonly_request(
    scope: Mapping[str, Any],
    method: str,
    url: str,
    timeout: float = 5.0,
    max_bytes: int = 65536,
    now: str | datetime | None = None,
    headers: Mapping[str, str] | None = None,
    resolver: Callable[[str, int], Sequence[str]] | None = None,
    cafile: str | None = None,
    include_raw_body: bool = False,
) -> dict[str, Any] | None:
    """Atomic fail-closed secure HTTP transport adapter (RK-N01).

    Binds scope gate, DNS pre-resolution, validated multi-IP pinned dialing, TLS SNI/certificate
    verification, proxy-env bypass immunity, CRLF/NUL header validation, true total wall-clock
    deadline across TCP connect + TLS handshake + read, redirect-disabled enforcement, opt-in raw
    body (safe redacted default), bounded reads, and dual-hash chain-of-custody into one call.
    """
    validated_headers = validate_request_headers(headers)
    if validated_headers is None:
        return None

    desc = scope_allows_and_resolve_request(scope, method, url, now=now, resolver=resolver)
    if desc is None or not desc.get("pinned_ips"):
        return None

    pinned_ips = [str(ip) for ip in desc["pinned_ips"]]
    logical_host = str(desc["host"])
    port = int(desc["port"])
    path = str(desc["path"])
    scheme = urlsplit(str(desc["url"])).scheme.lower()
    default_port = 443 if scheme == "https" else 80
    host_hdr = logical_host if port == default_port else f"{logical_host}:{port}"

    req_headers: dict[str, str] = {"Host": host_hdr, "User-Agent": f"RikkaGuard/{POLICY_VERSION}", "Connection": "close"}
    req_headers.update(validated_headers)

    total_timeout = max(0.1, float(timeout))
    deadline = time.monotonic() + total_timeout
    ssl_ctx = ssl.create_default_context(cafile=cafile) if (scheme == "https" and cafile) else None

    for pinned_ip in pinned_ips:
        rem = deadline - time.monotonic()
        if rem <= 0:
            return None

        conn: http.client.HTTPConnection = (
            _PinnedHTTPSConnection(pinned_ip, logical_host, port, timeout=rem, context=ssl_ctx, deadline=deadline)
            if scheme == "https"
            else _PinnedHTTPConnection(pinned_ip, port, timeout=rem, deadline=deadline)
        )
        try:
            conn.request(str(desc["method"]), path, headers=req_headers)
            rem = deadline - time.monotonic()
            if rem <= 0:
                return None
            if conn.sock is not None:
                conn.sock.settimeout(rem)
            resp = conn.getresponse()

            cap = max(1, int(max_bytes))
            chunks: list[bytes] = []
            read_total = 0
            while read_total < cap:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    return None
                if conn.sock is not None:
                    conn.sock.settimeout(rem)
                chunk = resp.read(min(4096, cap - read_total))
                if not chunk:
                    break
                chunks.append(chunk)
                read_total += len(chunk)

            raw_bytes = b"".join(chunks)
            resp_headers = {k.lower(): v for k, v in resp.getheaders()}
            raw_text = raw_bytes.decode("utf-8", errors="replace")
            redacted_text = redact_secrets(raw_text)
            return {
                "url": desc["url"],
                "method": desc["method"],
                "host": logical_host,
                "port": port,
                "pinned_ip": pinned_ip,
                "followed_redirect": False,
                "status_code": int(resp.status),
                "headers": resp_headers,
                "body": raw_text if include_raw_body else redacted_text,
                "redacted_body": redacted_text,
                "raw_body_included": bool(include_raw_body),
                "raw_sha256": hashlib.sha256(raw_bytes).hexdigest(),
                "redacted_sha256": hashlib.sha256(redacted_text.encode("utf-8")).hexdigest(),
            }
        except ssl.SSLError:
            # Never retry on TLS certificate verification failure
            return None
        except TimeoutError:
            if deadline - time.monotonic() <= 0:
                return None
            continue
        except (OSError, http.client.HTTPException):
            continue
        finally:
            conn.close()

    return None


_CANARY_HEX_RE = re.compile(r"\b[0-9a-f]{24,64}\b", re.IGNORECASE)
_CANARY_UUID_RE = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.IGNORECASE)
_CANARY_TS_RE = re.compile(r"\b\d{10,13}\b")
_HTML_SHELL_RE = re.compile(r"^\s*(?:<!DOCTYPE\s+html|<html[\s>])", re.IGNORECASE)
_HTML_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)


def normalize_body_for_canary(body: str) -> str:
    """Strip dynamic hex/UUID/timestamp tokens and collapse whitespace for Soft-200 comparison."""
    s = _CANARY_HEX_RE.sub("<HEX>", body)
    s = _CANARY_UUID_RE.sub("<UUID>", s)
    s = _CANARY_TS_RE.sub("<TS>", s)
    return re.sub(r"\s+", " ", s).strip()


def build_soft404_baseline(canaries: Sequence[Mapping[str, Any]], root_html: str = "") -> dict[str, Any]:
    """Build Dual-Canary Soft-200 fingerprint baseline from pre-collected nonexistent canary HTTP responses."""
    raw_hashes: set[str] = set()
    norm_hashes: set[str] = set()
    lengths: list[int] = []
    titles: set[str] = set()
    canaries_http_200 = 0

    def _register(sample_body: str, is_canary: bool) -> None:
        if not sample_body:
            return
        raw_hashes.add(hashlib.sha256(sample_body.encode("utf-8", errors="ignore")).hexdigest())
        norm_hashes.add(hashlib.sha256(normalize_body_for_canary(sample_body).encode("utf-8", errors="ignore")).hexdigest())
        if is_canary:
            lengths.append(len(sample_body))
            m = _HTML_TITLE_RE.search(sample_body)
            if m:
                t = re.sub(r"\s+", " ", m.group(1)).strip().lower()
                if t:
                    titles.add(t)

    if root_html:
        _register(root_html, False)

    for c in canaries:
        if int(c.get("status_code") or 0) == 200:
            canaries_http_200 += 1
            _register(str(c.get("body") or ""), True)

    return {
        "raw_hashes": sorted(raw_hashes),
        "norm_hashes": sorted(norm_hashes),
        "lengths": lengths,
        "titles": sorted(titles),
        "canaries_http_200": canaries_http_200,
    }


def is_soft200_false_positive(
    response: Mapping[str, Any],
    baseline: Mapping[str, Any],
    expect_non_html: bool = True,
) -> bool:
    """Return True if an HTTP response should be rejected as a non-200 or Soft-200 catch-all page."""
    if int(response.get("status_code") or 0) != 200:
        return True
    body = str(response.get("body") or "")
    if not body:
        return True

    raw_hashes = set(baseline.get("raw_hashes") or [])
    norm_hashes = set(baseline.get("norm_hashes") or [])
    if hashlib.sha256(body.encode("utf-8", errors="ignore")).hexdigest() in raw_hashes:
        return True
    if hashlib.sha256(normalize_body_for_canary(body).encode("utf-8", errors="ignore")).hexdigest() in norm_hashes:
        return True

    headers = {str(k).lower(): str(v).lower() for k, v in (response.get("headers") or {}).items()}
    content_type = headers.get("content-type", "")
    starts_html = bool(_HTML_SHELL_RE.match(body))
    if expect_non_html and starts_html:
        return True

    if int(baseline.get("canaries_http_200") or 0) > 0 and (starts_html or "text/html" in content_type):
        for c_len in baseline.get("lengths") or []:
            c_int = int(c_len)
            if c_int > 0 and abs(len(body) - c_int) <= max(64, int(round(c_int * 0.05))):
                return True
        m = _HTML_TITLE_RE.search(body)
        if m:
            t = re.sub(r"\s+", " ", m.group(1)).strip().lower()
            if t and t in set(baseline.get("titles") or []):
                return True

    return False


_SARIF_LEVEL_MAP: dict[str, str] = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "informational": "note",
}


def export_sarif(
    findings: Sequence[Mapping[str, Any]],
    tool_name: str = "Rikka",
    tool_version: str = POLICY_VERSION,
    target_uri: str = "https://target.example",
) -> dict[str, Any]:
    """Export canonical Rikka findings (HTTP or White-Box witness) into an OASIS SARIF v2.1.0 report."""
    rules_map: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for idx, f in enumerate(findings, start=1):
        sev = str(f.get("severity") or "Informational")
        rule_id = str(f.get("control_id") or f.get("cwe_id") or f.get("finding_id") or f"RIKKA-FINDING-{idx}")
        title = str(f.get("title") or rule_id)
        remediation = str(f.get("remediation") or "Apply vendor/OWASP hardening guidance.")
        cvss = f.get("cvss_v31_score")
        tags = ["security", "non-destructive"]
        if f.get("cwe_id"):
            tags.append(str(f["cwe_id"]))
        if f.get("control_id"):
            tags.append(str(f["control_id"]))

        if rule_id not in rules_map:
            rule_props: dict[str, Any] = {"tags": tags}
            if isinstance(cvss, (int, float)) and not isinstance(cvss, bool):
                rule_props["security-severity"] = f"{float(cvss):.1f}"
            rules_map[rule_id] = {
                "id": rule_id,
                "name": re.sub(r"[^A-Za-z0-9_]", "", rule_id) or f"Rule{idx}",
                "shortDescription": {"text": title[:240]},
                "help": {"text": remediation[:2000]},
                "properties": rule_props,
            }

        wb = f.get("whitebox_witness")
        if isinstance(wb, Mapping) and wb.get("file_path"):
            region: dict[str, Any] = {"startLine": max(1, int(wb.get("line_start") or 1))}
            if wb.get("line_end"):
                region["endLine"] = max(region["startLine"], int(wb["line_end"]))
            locations = [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": str(wb["file_path"])},
                        "region": region,
                    }
                }
            ]
        else:
            locations = [{"physicalLocation": {"artifactLocation": {"uri": target_uri}}}]

        res_props: dict[str, Any] = {
            "finding_id": str(f.get("finding_id") or f"F-{idx:03d}"),
            "severity": sev,
            "evidence_state": str(f.get("evidence_state") or "observed"),
            "confidence": str(f.get("confidence") or "Medium"),
        }
        if isinstance(cvss, (int, float)) and not isinstance(cvss, bool):
            res_props["cvss_v31_score"] = round(float(cvss), 1)
        if isinstance(wb, Mapping):
            res_props["guard_status"] = str(wb.get("guard_status") or "absent")
            res_props["commit_sha"] = str(wb.get("commit_sha") or "")

        results.append(
            {
                "ruleId": rule_id,
                "level": _SARIF_LEVEL_MAP.get(sev.lower(), "note"),
                "message": {"text": f"{title} — {remediation}"[:1000]},
                "locations": locations,
                "properties": res_props,
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": tool_name,
                        "version": tool_version,
                        "informationUri": "https://github.com/ubenwisnu/rikka",
                        "rules": list(rules_map.values()),
                    }
                },
                "results": results,
            }
        ],
    }


_MATURITY_ASSET_LABELS: dict[str, str] = {
    "C0": "Static / Primitive Surface",
    "C1": "Simple / Single-Role Utility (ASVS L1)",
    "C2": "Standard Business Application (ASVS L2)",
    "C3": "Enterprise / Mission-Critical Core (ASVS L3)",
}

_MATURITY_POSITIVE_KEYS: tuple[str, ...] = (
    "modern_supported_framework",
    "orm_or_prepared_statements",
    "structured_validation_layer",
    "zero_hardcoded_secrets_or_debug",
    "output_escaping_and_safe_sinks",
    "auth_enforced_on_protected_routes",
    "session_rotation_and_cookie_flags",
    "multi_role_rbac_policy_verified",
    "sso_oauth_pkce_or_mfa_passkey",
    "active_rate_limiting_verified",
    "csrf_protection_verified",
    "waf_ips_or_strict_proxy_trust",
    "upload_boundary_validated",
    "audit_log_and_tx_integrity",
    "supported_runtime_and_framework",
    "supported_database_and_cache",
    "managed_lockfile_sbom",
    "zero_unpatched_kev_or_critical_cve",
)

_L3_BLOCKING_ANTIPATTERNS: frozenset[str] = frozenset({
    "eol_runtime_or_framework",
    "rbac_or_bfla_bypass",
    "webroot_tunnel_or_webshell",
    "systemic_sqli_or_dangerous_sinks",
})


def _clamp_int(val: int, lo: int, hi: int) -> int:
    return max(lo, min(hi, val))


def evaluate_maturity_profile(signals: Mapping[str, Any]) -> dict[str, Any]:
    """Deterministically evaluate RIKKA-ARCH-01 4-Dimensional Fair Security Profile (C0-C3, L0-L3, Automated-Threat Resilience & Verdict)."""
    def _b(key: str) -> bool:
        return bool(signals.get(key, False))

    def _i(key: str) -> int:
        v = signals.get(key, 0)
        if isinstance(v, bool):
            return int(v)
        try:
            return max(0, int(v))
        except (TypeError, ValueError):
            return 0

    target_type = str(signals.get("target_type") or "web_app").strip().lower()
    files_scanned = _i("files_scanned")
    endpoints_count = _i("endpoints_count")
    has_database = _b("has_database")
    has_auth = _b("has_auth")
    has_multi_role = _b("has_multi_role")
    has_external = _b("has_external_integrations")
    modern_fw = _b("modern_supported_framework")

    raw_ap = signals.get("anti_patterns") or []
    ap_set: set[str] = set()
    if isinstance(raw_ap, (list, tuple, set, frozenset)):
        for item in raw_ap:
            tok = str(item).strip()
            if len(tok) >= 2:
                ap_set.add(tok[:120])
    ap_sorted = sorted(ap_set)

    # Dimension 1: Asset Complexity Class (C0-C3)
    if target_type in ("static", "domain_dns") or (
        not has_auth and not has_database and not modern_fw and files_scanned <= 15
    ):
        asset_class = "C0"
    elif (files_scanned >= 400 or endpoints_count >= 20) and has_multi_role and has_external:
        asset_class = "C3"
    elif files_scanned > 150 or endpoints_count >= 12 or has_multi_role or has_external:
        asset_class = "C2"
    else:
        asset_class = "C1"

    comparable = asset_class != "C0"

    # Dimension 2: Security Engineering Maturity (4 pillars x max 25)
    arch = (
        (6 if modern_fw else 0)
        + (6 if _b("orm_or_prepared_statements") else 0)
        + (5 if _b("structured_validation_layer") else 0)
        + (4 if _b("zero_hardcoded_secrets_or_debug") else 0)
        + (4 if _b("output_escaping_and_safe_sinks") else 0)
        - (4 if "framework_misuse_antipattern" in ap_set else 0)
        - (8 if "systemic_sqli_or_dangerous_sinks" in ap_set else 0)
        - (10 if "webroot_tunnel_or_webshell" in ap_set else 0)
        - (6 if "hardcoded_secrets" in ap_set else 0)
    )
    arch = _clamp_int(arch, 0, 25)

    iam = (
        (6 if _b("auth_enforced_on_protected_routes") else 0)
        + (5 if _b("session_rotation_and_cookie_flags") else 0)
        + (7 if _b("multi_role_rbac_policy_verified") else 0)
        + (7 if _b("sso_oauth_pkce_or_mfa_passkey") else 0)
        - (12 if "rbac_or_bfla_bypass" in ap_set else 0)
        - (6 if "weak_password_hashing" in ap_set else 0)
        - (5 if "session_fixation" in ap_set else 0)
    )
    iam = _clamp_int(iam, 0, 25)

    defense = (
        (7 if _b("active_rate_limiting_verified") else 0)
        + (5 if _b("csrf_protection_verified") else 0)
        + (5 if _b("waf_ips_or_strict_proxy_trust") else 0)
        + (4 if _b("upload_boundary_validated") else 0)
        + (4 if _b("audit_log_and_tx_integrity") else 0)
        - (5 if "error_or_stack_trace_leak" in ap_set else 0)
        - (4 if "host_header_poisoning" in ap_set else 0)
        - (7 if "writable_upload_or_unrestricted_upload" in ap_set else 0)
    )
    defense = _clamp_int(defense, 0, 25)

    supply_chain = (
        (8 if _b("supported_runtime_and_framework") else 0)
        + (5 if _b("supported_database_and_cache") else 0)
        + (6 if _b("managed_lockfile_sbom") else 0)
        + (6 if _b("zero_unpatched_kev_or_critical_cve") else 0)
        - (10 if "eol_runtime_or_framework" in ap_set else 0)
        - (5 if "eol_database" in ap_set else 0)
        - (10 if "unpatched_kev_or_critical_cve" in ap_set else 0)
        - (4 if "vendored_legacy_libs_without_pm" in ap_set else 0)
    )
    supply_chain = _clamp_int(supply_chain, 0, 25)

    maturity_score = arch + iam + defense + supply_chain
    if maturity_score >= 80 and ap_set.isdisjoint(_L3_BLOCKING_ANTIPATTERNS):
        maturity_level = "L3"
    elif maturity_score >= 60:
        maturity_level = "L2"
    elif maturity_score >= 35:
        maturity_level = "L1"
    else:
        maturity_level = "L0"

    # Dimension 3: Automated-Threat Resilience (4 pillars x max 25)
    one_shot_vectors = _i("one_shot_compromise_vectors")
    zero_one_shot = (
        25
        if (
            one_shot_vectors == 0
            and "webroot_tunnel_or_webshell" not in ap_set
            and "unpatched_kev_or_critical_cve" not in ap_set
        )
        else 0
    )

    anti_auto = _clamp_int(
        (10 if _b("active_rate_limiting_verified") else 0)
        + (8 if _b("waf_ips_or_strict_proxy_trust") else 0)
        + (7 if "error_or_stack_trace_leak" not in ap_set else 0),
        0,
        25,
    )

    if asset_class == "C0":
        blast_radius = _clamp_int(
            (8 if _b("stress_stable_under_load") else 0)
            + (5 if _b("cache_control_no_store_verified") else 0),
            0,
            25,
        )
    else:
        blast_radius = _clamp_int(
            (8 if (_b("auth_enforced_on_protected_routes") and "rbac_or_bfla_bypass" not in ap_set) else 0)
            + (6 if (_b("session_rotation_and_cookie_flags") and "session_fixation" not in ap_set) else 0)
            + (5 if _b("cache_control_no_store_verified") else 0)
            + (6 if _b("stress_stable_under_load") else 0),
            0,
            25,
        )

    crypto_sc = _clamp_int(
        (8 if _b("tls_and_dns_hardened") else 0)
        + (7 if (_b("supported_runtime_and_framework") and "eol_runtime_or_framework" not in ap_set) else 0)
        + (5 if (_b("supported_database_and_cache") and "eol_database" not in ap_set) else 0)
        + (5 if (_b("zero_unpatched_kev_or_critical_cve") and "unpatched_kev_or_critical_cve" not in ap_set) else 0),
        0,
        25,
    )

    auto_score = zero_one_shot + anti_auto + blast_radius + crypto_sc
    if zero_one_shot == 0 or auto_score < 35:
        auto_rating = "critical_exposure"
    elif auto_score >= 80:
        auto_rating = "resilient"
    elif auto_score >= 60:
        auto_rating = "defended"
    else:
        auto_rating = "vulnerable"

    # Dimension 4: Objective Production Fitness & Remediation Strategy
    crit = _i("critical_findings")
    high = _i("high_findings")
    med = _i("medium_findings")
    sqli_files = _i("systemic_sqli_files")

    has_bankruptcy = (
        "eol_runtime_or_framework" in ap_set
        and (sqli_files >= 10 or crit >= 3 or "webroot_tunnel_or_webshell" in ap_set)
    ) or (sqli_files >= 25 and not modern_fw)

    if has_bankruptcy:
        strategy = "rebuild_or_decommission"
        rationale = (
            f"Systemic architectural bankruptcy detected ({sqli_files} vulnerable SQLi files, "
            f"{crit} critical findings, EOL/unsupported core stack). Incremental patching is uneconomical; "
            f"plan controlled decommission or ground-up rebuild on a supported stack."
        )
    elif (
        crit > 0
        or one_shot_vectors > 0
        or "rbac_or_bfla_bypass" in ap_set
        or sqli_files >= 3
        or (asset_class in ("C2", "C3") and maturity_level in ("L0", "L1"))
    ):
        strategy = "refactor_and_harden"
        rationale = (
            f"Structural security gaps detected in {asset_class} asset (Maturity {maturity_level} "
            f"{maturity_score}/100, {crit} critical findings, {one_shot_vectors} one-shot vectors). "
            f"Refactor authentication, query binding, and framework guards before production exposure."
        )
    elif high > 0 or med > 0 or len(ap_sorted) > 0:
        strategy = "patch_and_harden"
        rationale = (
            f"Core architecture is viable for {asset_class} ({maturity_level} {maturity_score}/100), "
            f"but {high} high, {med} medium findings, and {len(ap_sorted)} anti-patterns require "
            f"targeted configuration hardening and dependency remediation."
        )
    else:
        strategy = "maintain_and_monitor"
        rationale = (
            f"Zero unresolved critical/high/medium findings or anti-patterns in {asset_class} asset "
            f"(Maturity {maturity_level} {maturity_score}/100, Automated-Threat {auto_score}/100). "
            f"Maintain continuous monitoring, dependency updates, and periodic re-verification."
        )

    if asset_class == "C0" and crit == 0 and high == 0 and len(ap_sorted) == 0:
        fitness = "static_non_transactional"
    elif maturity_level == "L0" or crit > 0 or one_shot_vectors > 0 or has_bankruptcy:
        fitness = "non_production_prototype"
    elif maturity_level == "L3" and high == 0 and auto_rating in ("resilient", "defended"):
        fitness = "enterprise_critical_ready"
    elif maturity_level in ("L2", "L3") and high == 0:
        fitness = "corporate_production"
    else:
        fitness = "basic_operational"

    if asset_class == "C0":
        disclaimer: str | None = (
            "Asset Class C0 (Static / Primitive Surface): contains no verified authentication, "
            "session state, or transactional database layer. Do NOT compare its Vulnerability Hygiene "
            "grade directly against dynamic transactional applications (C1-C3)."
        )
    elif asset_class == "C1":
        disclaimer = (
            "Asset Class C1 (Simple / Single-Role Utility): smaller attack surface and lower "
            "architectural complexity than C2/C3 enterprise applications. Compare scores alongside "
            "Engineering Maturity and Asset Complexity Class."
        )
    else:
        disclaimer = None

    positive_controls = sorted(k for k in _MATURITY_POSITIVE_KEYS if _b(k))

    return {
        "policy_version": POLICY_VERSION,
        "control_id": "RIKKA-ARCH-01",
        "asset_class": asset_class,
        "asset_class_label": _MATURITY_ASSET_LABELS[asset_class],
        "comparable_with_transactional": comparable,
        "engineering_maturity_score": maturity_score,
        "engineering_maturity_level": maturity_level,
        "engineering_maturity_pillars": {
            "architecture_code_hygiene": arch,
            "identity_access_engineering": iam,
            "active_defense_integrity": defense,
            "supply_chain_lifecycle": supply_chain,
        },
        "automated_threat_resilience_score": auto_score,
        "automated_threat_resilience_rating": auto_rating,
        "automated_threat_pillars": {
            "zero_one_shot_exposure": zero_one_shot,
            "anti_automation_controls": anti_auto,
            "blast_radius_containment": blast_radius,
            "crypto_supply_chain_readiness": crypto_sc,
        },
        "production_fitness": fitness,
        "remediation_strategy": strategy,
        "remediation_rationale": rationale,
        "anti_patterns_detected": ap_sorted,
        "positive_controls_verified": positive_controls,
        "comparability_disclaimer": disclaimer,
    }
