"""Reference Deterministic Host Guard & 6-Layer Brain Loader for Rikka (v1.1.0)."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import unquote

ALLOWED_AGENTS: tuple[str, ...] = ("stress", "va", "pentest", "analyst")

LAYERS: tuple[tuple[str, str], ...] = (
    ("souls", "SOUL.md"),
    ("rules", "RULES.md"),
    ("skills", "SKILL.md"),
    ("styles", "STYLE.md"),
    ("workflows", "WORKFLOW.md"),
    ("memorys", "MEMORY.md"),
)

MUTATING_TOKENS: frozenset[str] = frozenset(
    {
        "delete",
        "destroy",
        "logout",
        "signout",
        "reset",
        "wipe",
        "exec",
        "execute",
        "drop",
        "remove",
        "truncate",
        "purge",
        "revoke",
        "kill",
        "flush",
        "install",
        "seed",
        "migrate",
        "artisan",
    }
)

_FRONTMATTER_RE = re.compile(r"\A---\r?\n.*?\r?\n---\r?\n*", re.DOTALL)
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
_CLEAN_PATH_RE = re.compile(r"^/[a-zA-Z0-9._\-/]+$")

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
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{12,}\b"), "[REDACTED_SLACK_TOKEN]"),
    (
        re.compile(
            r"\b((?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|app[_-]?key|db[_-]?password)\s*[:=]\s*[\"']?)([^\s\"',;}{)\]]{3,})([\"']?)",
            re.IGNORECASE,
        ),
        r"\1[REDACTED]\3",
    ),
)


def strip_frontmatter(markdown: str) -> str:
    return _FRONTMATTER_RE.sub("", markdown).strip()


def assemble_system_prompt(project_root: str | Path, agent: str, namespace: str = "rikka") -> str:
    if agent not in ALLOWED_AGENTS:
        raise ValueError(f"Unsupported Rikka agent key: {agent}")
    if not re.fullmatch(r"[a-zA-Z0-9_-]+", namespace):
        raise ValueError(f"Invalid Rikka namespace: {namespace}")

    root = Path(project_root)
    sections: list[str] = []

    for folder, filename in LAYERS:
        synced = root / ".agents" / folder / namespace / agent / filename
        repo_local = root / folder / agent / filename
        resolved = synced if synced.is_file() else (repo_local if repo_local.is_file() else None)
        if resolved is None:
            raise FileNotFoundError(f"Missing required Rikka cognitive layer [{folder}/{agent}/{filename}]")
        body = strip_frontmatter(resolved.read_text(encoding="utf-8"))
        if not body:
            raise ValueError(f"Empty Rikka cognitive layer [{resolved}]")
        sections.append(body)

    synced_tax = root / ".agents" / "memorys" / namespace / "attack-taxonomy" / "MEMORY.md"
    repo_tax = root / "memorys" / "attack-taxonomy" / "MEMORY.md"
    tax_path = synced_tax if synced_tax.is_file() else (repo_tax if repo_tax.is_file() else None)
    if tax_path is None:
        raise FileNotFoundError("Missing required Rikka shared attack-taxonomy/MEMORY.md")

    sections.append(strip_frontmatter(tax_path.read_text(encoding="utf-8")))
    return "\n\n---\n\n".join(sections)


def sanitize_readonly_path(raw_path: str) -> str | None:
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

    for segment in decoded.strip("/").split("/"):
        if segment in {".", ".."}:
            return None
        tokens = re.split(r"[._-]+", segment.lower())
        if any(tok in MUTATING_TOKENS for tok in tokens):
            return None

    return decoded


def redact_secrets(text: str) -> str:
    if not text:
        return ""
    redacted = text
    for pattern, replacement in _SECRET_PATTERNS:
        redacted = pattern.sub(replacement, redacted)
    return redacted


def wrap_untrusted_telemetry(telemetry: dict[str, Any]) -> str:
    serialized = json.dumps(telemetry, ensure_ascii=False, indent=2)
    clean = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", serialized)
    clean = re.sub(
        r"<\s*/?\s*untrusted_target_telemetry\s*>",
        "[ESCAPED_TELEMETRY_TAG]",
        clean,
        flags=re.IGNORECASE,
    )
    clean = re.sub(
        r"!\[[^\]]*\]\(\s*https?://[^)]+\)",
        "[STRIPPED_EXTERNAL_IMAGE]",
        clean,
        flags=re.IGNORECASE,
    )
    clean = redact_secrets(clean)
    return f"<untrusted_target_telemetry>\n{clean}\n</untrusted_target_telemetry>"
