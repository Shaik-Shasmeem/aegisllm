"""
openai_compat.py - a DROP-IN PROXY: POST /v1/chat/completions

Any app that already talks to OpenAI can talk to AegisLLM instead by changing
only the base URL (e.g. base_url="http://localhost:8000/v1"). The request goes
through the SAME firewall pipeline as /chat, then to the LLM configured in .env.

Optional headers (OpenAI clients can send extra headers):
  X-Aegis-Session: <id>   -> remember the conversation on the server (multi-turn)
  X-Aegis-Role: guest     -> employee (default) | admin | guest

We do NOT trust the "history" a client sends in `messages`: it could hide an
attack. Only the LAST user message is used; memory comes from X-Aegis-Session.
Streaming (stream=true) is not supported yet.
"""

import time
import uuid
from typing import Any, Optional

from fastapi import APIRouter, Header
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict

from backend.pipeline import handle_chat
from backend.schemas import ChatRequest

router = APIRouter()

VALID_ROLES = {"employee", "admin", "guest"}


class OpenAIMessage(BaseModel):
    model_config = ConfigDict(extra="allow")
    role: str
    content: Any = None  # a string, or a list of parts like [{"type": "text", "text": "..."}]


class OpenAIChatRequest(BaseModel):
    model_config = ConfigDict(extra="allow")  # accept (and ignore) temperature, max_tokens, ...
    model: str = "aegis"
    messages: list[OpenAIMessage]
    stream: bool = False
    user: Optional[str] = None


def _text_of(content: Any) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "".join(str(part.get("text") or "") for part in content if isinstance(part, dict))
    return ""


def _error(status: int, message: str, kind: str) -> JSONResponse:
    """Errors in the same shape OpenAI uses, so client libraries understand them."""
    return JSONResponse(status_code=status, content={"error": {"message": message, "type": kind}})


@router.post("/v1/chat/completions")
def chat_completions(
    body: OpenAIChatRequest,
    x_aegis_session: Optional[str] = Header(default=None),
    x_aegis_role: Optional[str] = Header(default=None),
):
    if body.stream:
        return _error(400, "stream=true is not supported by AegisLLM yet", "invalid_request_error")
    user_messages = [_text_of(m.content) for m in body.messages if m.role == "user"]
    if not user_messages or not user_messages[-1].strip():
        return _error(400, "messages must contain a user message", "invalid_request_error")
    role = (x_aegis_role or "employee").lower()
    if role not in VALID_ROLES:
        return _error(400, f"X-Aegis-Role must be one of {sorted(VALID_ROLES)}", "invalid_request_error")

    result = handle_chat(
        ChatRequest(
            message=user_messages[-1],
            user_id=body.user or "openai-proxy",
            session_id=x_aegis_session or f"openai-{uuid.uuid4().hex[:12]}",  # no header = one-off conversation
            role=role,
        )
    )

    if result.decision.action == "block":
        content, finish = "Blocked by AegisLLM firewall: " + "; ".join(result.decision.reasons), "content_filter"
    elif result.reply is None:
        return _error(502, result.llm_error or "The LLM returned no answer", "upstream_error")
    else:
        content, finish = result.reply, "stop"

    return {
        "id": f"chatcmpl-{uuid.uuid4().hex[:24]}",
        "object": "chat.completion",
        "created": int(time.time()),
        "model": body.model,
        "choices": [{"index": 0, "message": {"role": "assistant", "content": content}, "finish_reason": finish}],
        # Extra field (OpenAI clients ignore it): what the firewall did.
        "aegis": {
            "action": result.decision.action,
            "reasons": result.decision.reasons,
            "sources": result.sources,
            "sanitised_docs": result.sanitised_docs,
            "dropped_docs": result.dropped_docs,
            "latency_ms": result.latency_ms.model_dump(),
        },
    }
