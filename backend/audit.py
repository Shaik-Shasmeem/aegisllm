"""
audit.py - the audit log. Every decision is saved in a SQLite database file.

SQLite is a database stored in one normal file (audit.db), so there is
nothing to install or run. Python has it built in (the sqlite3 module).
"""

import hashlib
import json
import sqlite3

from backend import config
from backend.schemas import AuditEvent

# These fields are lists, so we store them in the database as JSON text.
JSON_FIELDS = ["reasons", "detected_types", "tool_calls", "retrieved_docs", "sanitised_docs", "dropped_docs", "latency_ms"]


def connect() -> sqlite3.Connection:
    conn = sqlite3.connect(config.AUDIT_DB_PATH)
    conn.row_factory = sqlite3.Row  # lets us read columns by name
    return conn


def init_db() -> None:
    """Create the table if it does not exist yet. Called once at startup."""
    with connect() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS audit_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT, user_id TEXT, session_id TEXT, role TEXT, action TEXT,
                reasons TEXT, risk_score REAL, risk_level TEXT,
                detected_types TEXT, tool_calls TEXT,
                retrieved_docs TEXT, sanitised_docs TEXT, dropped_docs TEXT,
                prompt_preview TEXT, forwarded_to_llm INTEGER,
                output_redacted INTEGER, llm_error TEXT, latency_ms TEXT
            )
            """
        )
        # An audit.db made by an older version may lack newer columns: add them.
        newer_columns = {
            "sanitised_docs": "TEXT DEFAULT '[]'",
            "role": "TEXT DEFAULT 'employee'",
            "latency_ms": "TEXT DEFAULT '{}'",
        }
        existing = {row["name"] for row in conn.execute("PRAGMA table_info(audit_events)")}
        for name, definition in newer_columns.items():
            if name not in existing:
                conn.execute(f"ALTER TABLE audit_events ADD COLUMN {name} {definition}")


def write_event(event: AuditEvent) -> None:
    """Save one event."""
    data = event.model_dump(exclude={"id"})  # the database makes the id itself
    for field in JSON_FIELDS:
        data[field] = json.dumps(data[field])
    data["forwarded_to_llm"] = int(data["forwarded_to_llm"])
    data["output_redacted"] = int(data["output_redacted"])

    columns = ", ".join(data)                    # column names come from our own model, not from users
    placeholders = ", ".join("?" for _ in data)  # "?" are safe slots for the values
    with connect() as conn:
        conn.execute(f"INSERT INTO audit_events ({columns}) VALUES ({placeholders})", list(data.values()))


def read_events(limit: int = 100) -> list[AuditEvent]:
    """Return the newest events first."""
    with connect() as conn:
        rows = conn.execute("SELECT * FROM audit_events ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    events = []
    for row in rows:
        data = dict(row)
        for field in JSON_FIELDS:
            data[field] = json.loads(data[field])
        data["forwarded_to_llm"] = bool(data["forwarded_to_llm"])
        data["output_redacted"] = bool(data["output_redacted"])
        # never hand out real session ids: whoever has one can continue that conversation
        data["session_id"] = hashlib.sha256(data["session_id"].encode()).hexdigest()[:12]
        events.append(AuditEvent(**data))
    return events
