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

Switch LLM by editing `.env` only:

| `LLM_PROVIDER` | Needs | Default model |
|---|---|---|
| `gemini` | `GEMINI_API_KEY` | `gemini-3.5-flash-lite` |
| `groq` | `GROQ_API_KEY` | `llama-3.3-70b-versatile` |
| `ollama` (open-source, runs on your machine) | Ollama installed, `ollama pull qwen3:4b`, `OLLAMA_BASE_URL` | `qwen3:4b` |
| `mock` | nothing | fake LLM for tests |

## Run

```
uvicorn backend.main:app --reload
```

- http://localhost:8000/docs - try the API in the browser
- http://localhost:8000/dashboard/ - the dashboard (files in `dashboard/`)
- `POST /chat` - our API; `GET /audit` - decision log; `POST /v1/chat/completions` - OpenAI-compatible drop-in proxy (point any OpenAI client at `http://localhost:8000/v1`)

## Evaluate

```
python -m tests.redteam.run_eval
```
Writes `docs/evaluation.md` (attack success rate with vs without the firewall, benign refusal rate, latency).

## Test

```
python -m pytest -v
```

## Teammates

Read `docs/INTEGRATION.md` first.
