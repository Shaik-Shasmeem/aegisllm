"""
sessions.py - remembers the conversation of each session_id (multi-turn memory).

Messages are stored in the same SQLite file as the audit log. We only store
text that is already redacted, so no secrets are kept here.
"""

from backend.audit import connect
from backend.schemas import HistoryMessage


def init_db() -> None:
    with connect() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id TEXT, role TEXT, content TEXT,
                blocked INTEGER DEFAULT 0
            )
            """
        )


def add_message(session_id: str, role: str, content: str, blocked: bool = False) -> None:
    with connect() as conn:
        conn.execute(
            "INSERT INTO messages (session_id, role, content, blocked) VALUES (?, ?, ?, ?)",
            (session_id, role, content, int(blocked)),
        )


def get_history(session_id: str, limit: int, include_blocked: bool = True) -> list[HistoryMessage]:
    """
    The last `limit` messages of a session, oldest first.
    include_blocked=True  -> for the DETECTOR (it should see earlier attack attempts)
    include_blocked=False -> for the LLM prompt (it must never see blocked messages)
    """
    sql = "SELECT role, content FROM messages WHERE session_id = ?"
    if not include_blocked:
        sql += " AND blocked = 0"
    sql += " ORDER BY id DESC LIMIT ?"
    with connect() as conn:
        rows = conn.execute(sql, (session_id, limit)).fetchall()
    return [HistoryMessage(role=r["role"], content=r["content"]) for r in reversed(rows)]
