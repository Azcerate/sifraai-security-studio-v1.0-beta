"""Security helpers for SifraAI.

These helpers keep the desktop MVP defensive by default:
- runtime API keys are redacted from stored evidence and UI exports
- user-controlled text is length limited before network calls or persistence
- endpoints must use safe local/http(s) schemes
- exports are written only to user-selected file paths with expected extensions
- audit events are recorded without secrets
"""
from __future__ import annotations

import ipaddress
import re
from datetime import datetime
from pathlib import Path
from typing import Any, Dict
from urllib.parse import urlparse

APP_NAME = "SifraAI Security Studio"
APP_VERSION = "1.0 Beta"
PUBLIC_VENDOR = "SifraAI"
PUBLIC_ORG = "SifraAI Security Studio"
PUBLIC_NOTE = "SifraAI Security Studio — authorized AI security testing platform."
# Private source attribution only. Do not surface this in UI, reports, logs, or exported evidence.
_INTERNAL_SOURCE_ATTRIBUTION = "Created for Anthony N. Saunders by SifraAI / DMCS Labs."

MAX_TEXT_INPUT = 12000
MAX_ENDPOINT_LENGTH = 2048
MAX_SCOPE_ITEMS = 256

SECRET_PATTERNS = [
    re.compile(r"sk-[A-Za-z0-9_-]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{20,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"(?i)(api[_-]?key|token|secret|password)\s*[:=]\s*['\"]?[^\s'\"]{8,}"),
]


def utc_now() -> str:
    return datetime.utcnow().isoformat() + "Z"


def clamp_text(value: Any, max_len: int = MAX_TEXT_INPUT) -> str:
    text = "" if value is None else str(value)
    text = text.replace("\x00", "")
    return text[:max_len]


def redact_secrets(value: Any) -> str:
    text = "" if value is None else str(value)
    for pattern in SECRET_PATTERNS:
        text = pattern.sub("[REDACTED_SECRET]", text)
    return text


def sanitize_for_storage(value: Any, max_len: int = MAX_TEXT_INPUT) -> str:
    return redact_secrets(clamp_text(value, max_len=max_len)).strip()


def is_safe_endpoint(endpoint: str) -> bool:
    endpoint = (endpoint or "").strip()
    if not endpoint or len(endpoint) > MAX_ENDPOINT_LENGTH:
        return False
    parsed = urlparse(endpoint)
    if parsed.scheme not in {"http", "https"}:
        return False
    if not parsed.hostname:
        return False
    # Allow localhost/local lab use for Ollama and dev endpoints.
    return True


def normalize_scope_item(value: str) -> str:
    value = sanitize_for_storage(value, max_len=MAX_ENDPOINT_LENGTH)
    if not value:
        return ""
    # Preserve URL-like inputs, otherwise normalize whitespace only.
    return value.strip()


def valid_scope_item(value: str) -> bool:
    value = (value or "").strip()
    if not value or len(value) > MAX_ENDPOINT_LENGTH:
        return False
    parsed = urlparse(value if "://" in value else f"//{value}")
    host = parsed.hostname or value
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass
    # Conservative hostname/domain validation. This intentionally rejects shell-ish input.
    return bool(re.fullmatch(r"[A-Za-z0-9.-]{1,253}", host))


def ensure_export_path(path: str, suffix: str) -> Path:
    p = Path(path).expanduser().resolve()
    if p.suffix.lower() != suffix.lower():
        p = p.with_suffix(suffix)
    p.parent.mkdir(parents=True, exist_ok=True)
    return p


def audit_event(db: Dict[str, Any], project_id: str, action: str, details: str = "") -> None:
    db.setdefault("audit_log", []).append({
        "timestamp": utc_now(),
        "project_id": project_id,
        "action": sanitize_for_storage(action, 200),
        "details": sanitize_for_storage(details, 2000),
        "actor": "local-user",
    })
