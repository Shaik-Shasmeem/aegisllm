"""
main.py - the FastAPI web app. Run it with:  uvicorn backend.main:app --reload

Endpoints:
  POST /chat                 - our own API (used by the dashboard)
  POST /v1/chat/completions  - OpenAI-compatible drop-in proxy (see openai_compat.py)
  GET  /audit                - list recent decisions (for the dashboard)
  GET  /dashboard/           - the dashboard web page (files from the dashboard/ folder)

The real work is in pipeline.py; this file only connects it to the web.
"""

from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles

from backend import audit, sessions
from backend.openai_compat import router as openai_router
from backend.pipeline import handle_chat
from backend.schemas import AuditEvent, ChatRequest, ChatResponse

DASHBOARD_DIR = Path(__file__).resolve().parent.parent / "dashboard"


@asynccontextmanager
async def lifespan(app: FastAPI):
    audit.init_db()     # runs once when the server starts
    sessions.init_db()
    yield


app = FastAPI(title="AegisLLM", lifespan=lifespan)

# CORS: lets a dashboard served from ANOTHER local port (e.g. a React dev server on
# localhost:5173) call this API. Only localhost / 127.0.0.1 is allowed - not the whole internet.
app.add_middleware(
    CORSMiddleware,
    allow_origin_regex=r"https?://(localhost|127\.0\.0\.1)(:\d+)?",
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(openai_router)


@app.post("/chat", response_model=ChatResponse)
def chat(request: ChatRequest) -> ChatResponse:
    return handle_chat(request)


@app.get("/audit", response_model=list[AuditEvent])
def get_audit(limit: int = 100) -> list[AuditEvent]:
    """Newest decisions first. The dashboard calls this."""
    return audit.read_events(limit)


# Serve dashboard/index.html at http://localhost:8000/dashboard/  (must come after the API routes)
app.mount("/dashboard", StaticFiles(directory=DASHBOARD_DIR, html=True), name="dashboard")
