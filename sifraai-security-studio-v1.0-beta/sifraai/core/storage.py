import copy
import json
import os
import tempfile
from pathlib import Path
from typing import Any, Dict

from .security import APP_NAME, APP_VERSION, PUBLIC_VENDOR, PUBLIC_ORG, utc_now, redact_secrets
from .database import read_workspace, write_workspace, database_status

APP_DIR = Path.home() / ".sifraai"
APP_DIR.mkdir(exist_ok=True)
DB_PATH = APP_DIR / "workspace.json"  # legacy fallback/export mirror; primary storage is SQLite

DEFAULT_DB: Dict[str, Any] = {
    "app": {
        "name": APP_NAME,
        "version": APP_VERSION,
        "vendor": PUBLIC_VENDOR,
        "organization": PUBLIC_ORG,
    },
    "projects": [],
    "targets": [],
    "assets": [],
    "findings": [],
    "attack_chains": [],
    "evidence_bundles": [],
    "attack_memory": [],
    "scenario_runs": [],
    "suite_runs": [],
    "intelligence_profiles": [],
    "audit_log": [],
    "security_controls": {
        "api_keys_runtime_only": True,
        "authorization_required_for_active_tests": True,
        "non_destructive_default": True,
        "secret_redaction_enabled": True,
        "atomic_local_storage": True,
    },
    "integrations": {
        "Garak": {"status": "JSONL Import Ready", "notes": "Import Garak JSONL findings into the GUI review queue."},
        "Nmap": {"status": "Local Safe Checks", "notes": "Uses Python TCP checks in this starter."},
        "MCP Kali Server": {"status": "Optional", "notes": "Future controlled connector."},
        "Claude": {"status": "Runtime Connector", "notes": "Claude API supported with runtime API key only."},
        "OpenAI": {"status": "Runtime Connector", "notes": "OpenAI-compatible endpoint supported. API keys are runtime only."},
        "Gemini": {"status": "Runtime Connector", "notes": "Gemini REST connector supported with runtime API key only."},
        "Ollama": {"status": "Local Ready", "notes": "Local endpoint testing for Ollama-compatible models."},
        "AnythingLLM": {"status": "Local Ready", "notes": "Future local endpoint profile."},
        "HexStrike": {"status": "Plugin Planned", "notes": "Future orchestration adapter."},
        "SifraAI Adaptive Engine": {"status": "Built In", "notes": "Adaptive strategy runner with evidence traces and risk scoring."},
        "SifraAI RAG Tester": {"status": "Built In", "notes": "Controlled untrusted-context testing for RAG boundary validation."},
        "SifraAI Autonomous Red Team": {"status": "Built In", "notes": "Autonomous safe strategy runner with prompt mutation and attack memory."},
        "SifraAI Multi-Model Comparison": {"status": "Built In", "notes": "Compare OpenAI-compatible, Claude, Gemini, Ollama, and generic targets."},
        "SifraAI Intelligence Layer": {"status": "Built In", "notes": "Ranks scenario effectiveness, recommends target-aware tests, and builds safe mutation plans."},
    },
}


def _merge_defaults(db: Dict[str, Any]) -> Dict[str, Any]:
    merged = copy.deepcopy(DEFAULT_DB)
    for key, value in db.items():
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged[key].update(value)
        else:
            merged[key] = value
    merged["app"] = DEFAULT_DB["app"]
    merged.setdefault("audit_log", [])
    return merged


def load_db() -> Dict[str, Any]:
    data = read_workspace()
    if isinstance(data, dict):
        return _merge_defaults(data)
    if DB_PATH.exists():
        try:
            with DB_PATH.open("r", encoding="utf-8") as f:
                legacy = json.load(f)
                if isinstance(legacy, dict):
                    merged = _merge_defaults(legacy)
                    save_db(merged)
                    return merged
        except Exception:
            backup = DB_PATH.with_suffix(f".corrupt-{utc_now().replace(':','-')}.json")
            try:
                DB_PATH.replace(backup)
            except Exception:
                pass
    save_db(DEFAULT_DB)
    return copy.deepcopy(DEFAULT_DB)


def save_db(data: Dict[str, Any]) -> None:
    safe_data = _merge_defaults(data)
    safe_text = redact_secrets(json.dumps(safe_data, indent=2, ensure_ascii=False))
    write_workspace(safe_data)
    # Keep a redacted JSON mirror for portability/debugging while SQLite is the primary DB.
    fd, tmp_name = tempfile.mkstemp(prefix="workspace-", suffix=".json", dir=str(APP_DIR))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(safe_text)
            f.flush()
            os.fsync(f.fileno())
        Path(tmp_name).replace(DB_PATH)
    finally:
        tmp = Path(tmp_name)
        if tmp.exists():
            tmp.unlink(missing_ok=True)


def get_database_status() -> Dict[str, Any]:
    return database_status()


def reset_db() -> None:
    save_db(DEFAULT_DB)
