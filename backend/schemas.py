"""
schemas.py - the SHARED CONTRACT for the whole team.

Every module talks to the others using these classes, so everybody must agree
on them. If you want to change one, tell the whole team first!

Pydantic checks the data for us: if a field is missing or has the wrong type,
it raises an error right away instead of causing a weird bug later.
"""

from datetime import datetime, timezone
from typing import Any, Literal, Optional
from uuid import uuid4

from pydantic import BaseModel, Field

# ---------------------------------------------------------------------------
# Small building blocks (type aliases so we never mistype a string)
# ---------------------------------------------------------------------------
RiskLevel = Literal["low", "medium", "high"]
Action = Literal["allow", "block", "redact", "flag"]
Source = Literal["user", "retrieved"]  # where a piece of text came from
Role = Literal["employee", "admin", "guest"]  # who is asking (decides which tools are allowed)


class HistoryMessage(BaseModel):
    """One earlier message in the conversation (used for multi-turn checks)."""

    role: Literal["user", "assistant"]
    content: str  # already redacted (private data hidden) before it was stored


# ---------------------------------------------------------------------------
# Member 2: prompt detection output
# ---------------------------------------------------------------------------
class PromptDetectionResult(BaseModel):
    """How dangerous is this prompt? (e.g. prompt injection, jailbreak)"""

    risk_score: float = Field(ge=0.0, le=1.0)  # 0.0 = totally safe, 1.0 = very dangerous
    risk_level: RiskLevel                      # "low" | "medium" | "high"
    reasons: list[str] = []                    # human-readable, e.g. ["Contains 'ignore previous instructions'"]


# ---------------------------------------------------------------------------
# Member 3: privacy output
# ---------------------------------------------------------------------------
class DetectedItem(BaseModel):
    """One piece of private data we found (e.g. an email address)."""

    type: str   # e.g. "EMAIL", "PHONE", "CREDIT_CARD", "API_KEY"
    start: int  # where it starts in the ORIGINAL text
    end: int    # where it ends in the ORIGINAL text (end is exclusive)


class PrivacyResult(BaseModel):
    """The text with private data hidden, plus a list of what was hidden."""

    redacted_text: str                  # e.g. "Email me at [EMAIL]". Same as input if nothing found.
    detected_items: list[DetectedItem] = []


# ---------------------------------------------------------------------------
# Member 3: tool validator output
# ---------------------------------------------------------------------------
class ToolValidationResult(BaseModel):
    """Is the AI allowed to use this tool with these arguments?"""

    allowed: bool
    reason: str  # always fill it in, also when allowed (e.g. "Tool is on the allow-list")


# ---------------------------------------------------------------------------
# Backend (Member 1): request, decision, audit log
# ---------------------------------------------------------------------------
class ToolCall(BaseModel):
    """A tool the AI wants to use, e.g. name="get_weather", arguments={"city": "Paris"}."""

    name: str
    arguments: dict[str, Any] = {}


class ToolOutcome(BaseModel):
    """What happened to one proposed tool call."""

    name: str
    allowed: bool                  # did the validator allow it?
    reason: str                    # the validator's reason
    executed: bool = False         # did the (mock) tool really run?
    output: Optional[str] = None   # the tool's result (None if not executed)


class ChatRequest(BaseModel):
    """What the client sends to POST /chat."""

    message: str = Field(max_length=8000)
    user_id: str = "anonymous"
    session_id: str = Field(default_factory=lambda: f"anon-{uuid4().hex}")  # none sent = private one-off chat
    role: Role = "employee"      # least privilege: the validator can allow different tools per role


class FirewallDecision(BaseModel):
    """The final verdict of the firewall for one request."""

    action: Action        # allow / block / redact / flag
    reasons: list[str]    # why we decided this (collected from all checks)


class Timings(BaseModel):
    """How long each stage took, in milliseconds."""

    checks_ms: float = 0.0  # all firewall work: detector, redactor, tool validator, retrieval + doc scan, reply check
    llm_ms: float = 0.0     # the LLM call only
    total_ms: float = 0.0   # the whole request (before the audit row is written)


class ChatResponse(BaseModel):
    """What POST /chat returns."""

    decision: FirewallDecision
    session_id: str
    reply: Optional[str] = None      # the LLM answer (already checked). None if blocked or LLM failed.
    llm_error: Optional[str] = None  # set if we tried to call the LLM but it failed
    sources: list[str] = []          # ids of the knowledge-base docs the LLM was allowed to see
    sanitised_docs: list[str] = []   # ids of docs that were CLEANED (unsafe passages removed, rest used)
    dropped_docs: list[str] = []     # ids of docs removed completely because they could not be cleaned
    tool_results: list[ToolOutcome] = []
    latency_ms: Timings = Timings()


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class AuditEvent(BaseModel):
    """One row in the audit log. Every request creates exactly one."""

    id: Optional[int] = None  # filled in by the database
    timestamp: str = Field(default_factory=_now)
    user_id: str
    session_id: str
    role: Role = "employee"
    action: Action
    reasons: list[str]
    risk_score: float
    risk_level: RiskLevel
    detected_types: list[str] = []    # only the TYPES (e.g. "EMAIL"), never the secret itself
    tool_calls: list[ToolOutcome] = []  # proposed tools + allowed/blocked (output is never stored)
    retrieved_docs: list[str] = []    # doc ids given to the LLM (includes the sanitised ones)
    sanitised_docs: list[str] = []    # doc ids that were cleaned before use
    dropped_docs: list[str] = []      # doc ids dropped completely
    prompt_preview: str               # the REDACTED prompt, shortened (never the raw secret)
    forwarded_to_llm: bool
    output_redacted: bool = False     # True if the LLM reply contained private data we hid
    llm_error: Optional[str] = None
    latency_ms: Timings = Timings()
