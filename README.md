# AegisLLM

A context-aware LLM firewall. Every message goes through prompt attack detection, privacy redaction and tool validation before it may reach the LLM. Retrieved documents (RAG) are checked too, the conversation is remembered per `session_id`, the LLM's reply is checked before the user sees it, and every decision is written to an audit log.

## Folder structure

| Folder | Owner | What is inside |
|---|---|---|
| `backend/` | Member 1 | FastAPI app, `pipeline.py` (request flow), `firewall.py` (rules), LLM client, audit log, sessions, demo knowledge base (`knowledge_base/`), mock tools and agent, shared `schemas.py` |
| `prompt_security/` | Member 2 | `detector.py` - prompt injection / jailbreak detection |
| `privacy_tools/` | Member 3 | `redactor.py` and `tool_validator.py` |
| `dashboard/` | Member 4 | UI that reads `GET /audit` |
| `tests/` | everyone | pytest tests |
| `docs/` | everyone | `INTEGRATION.md` - what each function must accept and return |

## Setup (Windows)

```
py -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
copy .env.example .env        # then put your API key in .env
```

`.env` is ignored by git. Never commit your key. No key yet? Set `LLM_PROVIDER=mock` in `.env`.

Switch to Groq: set `LLM_PROVIDER=groq` and `GROQ_API_KEY=...`. Nothing else changes.

## Run

```
uvicorn backend.main:app --reload
```

Open http://localhost:8000/docs to try `POST /chat` and `GET /audit`.

## Test

```
python -m pytest -v
```

## Teammates

Read `docs/INTEGRATION.md` first.
