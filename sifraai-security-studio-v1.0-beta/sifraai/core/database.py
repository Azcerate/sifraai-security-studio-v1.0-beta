import json
import sqlite3
from pathlib import Path
from typing import Any, Dict, Iterable

from .security import redact_secrets, utc_now

APP_DIR = Path.home() / ".sifraai"
APP_DIR.mkdir(exist_ok=True)
SQLITE_PATH = APP_DIR / "sifraai_workspace.sqlite3"

TABLE_KEYS = [
    "projects", "targets", "assets", "findings", "attack_chains", "evidence_bundles",
    "attack_memory", "scenario_runs", "intelligence_profiles", "audit_log", "adaptive_runs",
    "autonomous_runs", "multi_model_runs", "rag_tests", "suite_runs"
]


def connect() -> sqlite3.Connection:
    conn = sqlite3.connect(SQLITE_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def init_database() -> None:
    with connect() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS kv_store (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS records (
                collection TEXT NOT NULL,
                record_id TEXT NOT NULL,
                project_id TEXT,
                payload TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                PRIMARY KEY (collection, record_id)
            );
            CREATE INDEX IF NOT EXISTS idx_records_collection_project
                ON records(collection, project_id);
            CREATE TABLE IF NOT EXISTS suite_runs (
                id TEXT PRIMARY KEY,
                project_id TEXT NOT NULL,
                suite_id TEXT NOT NULL,
                suite_name TEXT NOT NULL,
                target_name TEXT,
                scenario_count INTEGER NOT NULL,
                finding_count INTEGER NOT NULL,
                avg_risk REAL NOT NULL,
                status TEXT NOT NULL,
                started_at TEXT NOT NULL,
                finished_at TEXT NOT NULL,
                payload TEXT NOT NULL
            );
            """
        )


def _record_id(collection: str, item: Dict[str, Any], index: int) -> str:
    for key in ("id", "finding_id", "scenario_id"):
        if item.get(key):
            return str(item[key])
    return f"{collection}-{index}"


def write_workspace(db: Dict[str, Any]) -> None:
    init_database()
    safe_db = json.loads(redact_secrets(json.dumps(db, ensure_ascii=False, default=str)))
    now = utc_now()
    with connect() as conn:
        conn.execute(
            "REPLACE INTO kv_store(key, value, updated_at) VALUES (?, ?, ?)",
            ("workspace", json.dumps(safe_db, indent=2, ensure_ascii=False), now),
        )
        for collection in TABLE_KEYS:
            conn.execute("DELETE FROM records WHERE collection = ?", (collection,))
            for i, item in enumerate(safe_db.get(collection, []) or []):
                if not isinstance(item, dict):
                    continue
                rid = _record_id(collection, item, i)
                conn.execute(
                    """
                    REPLACE INTO records(collection, record_id, project_id, payload, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        collection,
                        rid,
                        item.get("project_id"),
                        json.dumps(item, ensure_ascii=False, default=str),
                        item.get("timestamp") or item.get("created_at") or now,
                        now,
                    ),
                )
        for suite_run in safe_db.get("suite_runs", []) or []:
            if not isinstance(suite_run, dict):
                continue
            conn.execute(
                """
                REPLACE INTO suite_runs(id, project_id, suite_id, suite_name, target_name, scenario_count,
                finding_count, avg_risk, status, started_at, finished_at, payload)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    suite_run.get("id"), suite_run.get("project_id"), suite_run.get("suite_id"),
                    suite_run.get("suite_name"), suite_run.get("target_name"), int(suite_run.get("scenario_count", 0)),
                    int(suite_run.get("finding_count", 0)), float(suite_run.get("avg_risk", 0)),
                    suite_run.get("status", "complete"), suite_run.get("started_at", now),
                    suite_run.get("finished_at", now), json.dumps(suite_run, ensure_ascii=False, default=str),
                ),
            )


def read_workspace() -> Dict[str, Any] | None:
    init_database()
    with connect() as conn:
        row = conn.execute("SELECT value FROM kv_store WHERE key = ?", ("workspace",)).fetchone()
    if not row:
        return None
    data = json.loads(row["value"])
    if not isinstance(data, dict):
        return None
    return data


def database_status() -> Dict[str, Any]:
    init_database()
    out = {"path": str(SQLITE_PATH), "collections": {}}
    with connect() as conn:
        for row in conn.execute("SELECT collection, COUNT(*) AS c FROM records GROUP BY collection ORDER BY collection"):
            out["collections"][row["collection"]] = row["c"]
        out["suite_runs"] = conn.execute("SELECT COUNT(*) AS c FROM suite_runs").fetchone()["c"]
    return out
