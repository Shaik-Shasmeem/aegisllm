# Dashboard

A single-page security dashboard for AegisLLM (plain HTML, CSS and JavaScript, no build step). The backend serves it at http://localhost:8000/dashboard/ when you run `uvicorn backend.main:app --reload`.

- **Overview** - counters for total, blocked, flagged and redacted requests, from `GET /audit`.
- **AI Chat** - sends messages through the firewall with `POST /chat`. **New chat** starts a fresh `session_id`.
- **Demo scenarios** - four one-click prompts (prompt injection, poisoned document, PII, forbidden tool). Each one starts a new session, so an earlier blocked attack cannot affect the next scenario.
- **Audit Logs** - table of recent decisions (time, role, action, risk, reasons, documents), refreshed every 8 seconds.

All text from the log and the LLM is inserted with `textContent`, never `innerHTML`. The JSON formats are in `docs/INTEGRATION.md`.
