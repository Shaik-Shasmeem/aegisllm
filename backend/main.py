"""
main.py - the FastAPI web app. Run it with:  uvicorn backend.main:app --reload

Endpoints:
  POST /chat   - send a message through the firewall to the LLM
  GET  /audit  - list recent decisions (for the dashboard)

The real work is in pipeline.py; this file only connects it to the web.
"""

from contextlib import asynccontextmanager

from fastapi import FastAPI

from backend import audit, sessions
from backend.pipeline import handle_chat
from backend.schemas import AuditEvent, ChatRequest, ChatResponse


@asynccontextmanager
async def lifespan(app: FastAPI):
    audit.init_db()     # runs once when the server starts
    sessions.init_db()
    yield


app = FastAPI(title="AegisLLM", lifespan=lifespan)


@app.post("/chat", response_model=ChatResponse)
def chat(request: ChatRequest) -> ChatResponse:
    return handle_chat(request)


@app.get("/audit", response_model=list[AuditEvent])
def get_audit(limit: int = 100) -> list[AuditEvent]:
    """Newest decisions first. The dashboard calls this."""
    return audit.read_events(limit)
