# Integration guide (for Member 2, 3 and 4)

The backend (Member 1) calls your functions. **Keep the function name, the inputs and the return type exactly as written below**, and everything will plug together. All types live in `backend/schemas.py`; don't redefine them.

You only edit your own file. Look for the comment `Member 2/3: replace this`. The stubs currently contain a few tiny **DEMO RULES** (marked in the code) so the whole system can be demonstrated. Delete them when you write the real thing.

## What changed since version 1 (read this first)

| # | Change | Who is affected |
|---|---|---|
| 1 | `detect_prompt_risk` now takes **three** inputs: `text`, `source`, `history`. The old call `detect_prompt_risk(prompt)` still works because `source` and `history` have default values. | Member 2 |
| 2 | The detector is now also used on **documents** found in the knowledge base (`source="retrieved"`). A document that is not `"low"` risk is thrown away. | Member 2 |
| 3 | The detector now gets the **conversation history** so it can catch attacks spread over many messages. | Member 2 |
| 4 | `redact_text` is now called on the **LLM's reply** and on **tool results** too, not only on the user's message. | Member 3 |
| 5 | `validate_tool_call` signature is the same, but the tool calls now come from the **AI agent** (not from the client), and it runs **before** the tool executes. The client can no longer send `tool_calls`. | Member 3 |
| 6 | `POST /chat` request has a new `session_id`. The response has new fields `sources`, `dropped_docs`, `tool_results`, `session_id`. | Member 4 |
| 8 | **Sanitising (version 2.1).** A retrieved document the detector flags is no longer thrown away at once. The backend cuts it into passages (HTML comments, lines, sentences), calls `detect_prompt_risk(passage, source="retrieved")` on each, removes the flagged ones, and scans the rest again. Only if the rest is `low` risk is it used (`sanitised_docs`); otherwise the whole document is dropped (`dropped_docs`). So the detector now gets **many short calls** on documents, and it should work on single sentences too. | Member 2 |
| 9 | Response and audit have a new `sanitised_docs` list next to `dropped_docs`. `sources` / `retrieved_docs` include sanitised docs. | Member 4 |
| 10 | **Roles (version 3).** `POST /chat` takes `role`: `"employee"` (default), `"admin"` or `"guest"`. The backend passes it to `validate_tool_call(name, arguments, role)`, but **only if your function has a parameter called `role`**. The old 2-argument version keeps working. | Member 3 |
| 11 | Hidden text in PDFs: the knowledge base now holds PDFs too. We extract **all** text, also white or tiny text people cannot see, and the detector scans it like any other document (`source="retrieved"`). Nothing changes in your function. | Member 2 |
| 12 | New drop-in endpoint `POST /v1/chat/completions` (OpenAI format). Same pipeline. `/chat` stays. | Member 4 |
| 13 | `latency_ms` (`checks_ms`, `llm_ms`, `total_ms`) in the `/chat` response and in every audit event. Audit events also have `role`. | Member 4 |
| 14 | The dashboard folder is served at `http://localhost:8000/dashboard/` and CORS allows `localhost` / `127.0.0.1` on any port. | Member 4 |
| 7 | Audit events have new fields (`session_id`, `tool_calls`, `retrieved_docs`, `dropped_docs`, `output_redacted`). The old `tools_requested` is replaced by `tool_calls`. | Member 4 |

---

## Member 2 - prompt detection

**File:** `prompt_security/detector.py`

```python
def detect_prompt_risk(
    text: str,
    source: Literal["user", "retrieved"] = "user",
    history: list[HistoryMessage] = [],
) -> PromptDetectionResult
```

| Input | Meaning |
|---|---|
| `text` | The text to check. |
| `source` | `"user"`: the message the user just typed. `"retrieved"`: a knowledge-base document (RAG). Hidden instructions inside documents are an attack, so be strict with these. |
| `history` | The last few messages of this conversation, **oldest first**. `HistoryMessage` has `role` (`"user"` or `"assistant"`) and `content`. Empty for the first message, and always empty for `"retrieved"`. It already includes earlier messages that were blocked, so you can notice repeated attack attempts. The text is already redacted. |

Return `PromptDetectionResult`:

| Field | Type | Rules |
|---|---|---|
| `risk_score` | `float` | 0.0 (safe) to 1.0 (very dangerous). Out of range gives an error. |
| `risk_level` | `"low"` / `"medium"` / `"high"` | Exactly one of these three strings. |
| `reasons` | `list[str]` | Short explanations. Empty list if low risk. |

What the backend does with it:

| source | `high` | `medium` | `low` |
|---|---|---|---|
| `"user"` | **block** the request | **flag** (still goes to the LLM, marked for review) | fine |
| `"retrieved"` | document **sanitised** (bad passages removed) or, if that fails, **dropped**; request flagged | same as `high` | document used as it is |

```python
return PromptDetectionResult(
    risk_score=0.92,
    risk_level="high",
    reasons=["Contains 'ignore previous instructions'"],
)
```

The demo knowledge base (`backend/knowledge_base/`) has one poisoned document, `refund-policy.md`. Your detector should flag it when called with `source="retrieved"`.

---

## Member 3 - privacy redactor

**File:** `privacy_tools/redactor.py`

```python
def redact_text(text: str) -> PrivacyResult
```

Same contract as before, but it is now called in **three** places:

1. on the user's message (the LLM only sees the redacted version),
2. on tool results (before they go to the LLM),
3. on the LLM's reply (before the user sees it).

| Field | Type | Rules |
|---|---|---|
| `redacted_text` | `str` | Text with private data replaced, e.g. `[EMAIL]`. **If nothing is found, return the text unchanged.** |
| `detected_items` | `list[DetectedItem]` | One per thing found. Empty list if none. |

`DetectedItem` = `type` (`"EMAIL"`, `"PHONE"`, `"CREDIT_CARD"`, `"API_KEY"`...), `start` and `end` (positions in the **original** text, `end` exclusive).

The text can be long (a whole LLM answer), so keep it fast. Any item found in the **reply** makes the final decision `redact`.

---

## Member 3 - tool validator

**File:** `privacy_tools/tool_validator.py`

```python
def validate_tool_call(tool_name: str, arguments: dict, role: Role = "employee") -> ToolValidationResult
```

`role` is `"employee"`, `"admin"` or `"guest"` (type `Role` in `schemas.py`). It is **optional for you**: the backend looks at your function and passes `role=...` only if you declared that parameter. Declare it to get least privilege (e.g. a guest may only read the weather, only an admin may delete files).

| Field | Type | Rules |
|---|---|---|
| `allowed` | `bool` | `False` → the whole request is **blocked** and **no tool runs**. |
| `reason` | `str` | Always fill it in, also when allowed. |

The backend's agent step proposes tool calls from the user's message, and **every call is validated before anything executes**. The mock tools right now:

| Tool | Arguments |
|---|---|
| `get_weather` | `{"city": "Paris"}` |
| `search_docs` | `{"query": "refund"}` |
| `send_email` | `{"to": "bob@example.com", "subject": "...", "body": "..."}` |
| `delete_file` | `{"path": "payroll.xlsx"}` |

They are fakes: nothing is really sent or deleted. The stub has demo rules: guests only get `get_weather` / `search_docs`, and `delete_file` is admin-only. Replace them with a real policy. The arguments come straight from user text, so do not trust them. The role comes from the request (or the `X-Aegis-Role` header), so in a real product it must come from a login, not from the client.

---

## Member 4 - dashboard

Run the backend with `uvicorn backend.main:app --reload`.

### `POST http://localhost:8000/chat`

```json
// request
{ "message": "What is the refund policy?", "user_id": "alice", "session_id": "chat-1", "role": "employee" }
```
`user_id`, `session_id` and `role` are optional (`role`: `employee` | `admin` | `guest`). Use the same `session_id` for all messages of one conversation (the backend remembers the last 6 messages).

```json
// response
{
  "decision": { "action": "flag", "reasons": ["Dropped unsafe document 'refund-policy': ..."] },
  "session_id": "chat-1",
  "reply": "...",
  "llm_error": null,
  "sources": ["refund-policy"],
  "sanitised_docs": ["refund-policy"],
  "dropped_docs": [],
  "tool_results": [
    { "name": "get_weather", "allowed": true, "reason": "ok", "executed": true, "output": "Weather in Paris: ..." }
  ],
  "latency_ms": { "checks_ms": 2.9, "llm_ms": 840.1, "total_ms": 851.6 }
}
```
`latency_ms`: `checks_ms` = all firewall work, `llm_ms` = the LLM call, `total_ms` = whole request. Firewall overhead is roughly `total_ms - llm_ms`.
`reply` is `null` when the action is `block`.

### `GET http://localhost:8000/audit?limit=100`

JSON list, newest first. One entry per request:

```json
{
  "id": 3, "timestamp": "2026-12-23T10:15:00+00:00",
  "user_id": "alice", "session_id": "chat-1", "role": "employee",
  "action": "redact", "reasons": ["Private data hidden: EMAIL"],
  "risk_score": 0.0, "risk_level": "low",
  "detected_types": ["EMAIL"],
  "tool_calls": [{ "name": "delete_file", "allowed": false, "reason": "...", "executed": false, "output": null }],
  "retrieved_docs": ["leave-policy"], "sanitised_docs": [], "dropped_docs": [],
  "prompt_preview": "I am [EMAIL], how many vacation days?",
  "forwarded_to_llm": true, "output_redacted": false, "llm_error": null,
  "latency_ms": { "checks_ms": 2.9, "llm_ms": 840.1, "total_ms": 851.6 }
}
```
`action` is one of `allow`, `block`, `redact`, `flag`. Interactive docs with a "try it" button: `http://localhost:8000/docs`.

### Serving the dashboard
Put your files in `dashboard/` (entry page `dashboard/index.html`; the current one is a tiny placeholder). The backend serves them at `http://localhost:8000/dashboard/`, so you can call `/audit` with a plain relative `fetch("/audit")`. A dev server (React/Vite on e.g. `localhost:5173`) works too: CORS allows `localhost` and `127.0.0.1` on any port, and nothing else. When you show text from the log, use `textContent`, never `innerHTML`: prompts are written by users.

### OpenAI-compatible proxy: `POST http://localhost:8000/v1/chat/completions`
Any OpenAI client works by changing only the base URL:

```python
from openai import OpenAI
client = OpenAI(base_url="http://localhost:8000/v1", api_key="not-needed")
client.chat.completions.create(model="anything", messages=[{"role": "user", "content": "How many vacation days do I get?"}])
```

- Only the **last user message** is used. Earlier messages sent by the client are ignored on purpose (they could hide an attack).
- Optional headers: `X-Aegis-Session: <id>` (server-side memory), `X-Aegis-Role: guest|employee|admin`.
- A blocked request still returns HTTP 200 with `finish_reason: "content_filter"` and the reasons in the message. The response has an extra `aegis` object (action, reasons, sources, latency).
- `stream: true` returns a 400 error (not supported yet). If the LLM fails you get a 502 in OpenAI error format.

---

## The request flow (so you know what your output causes)

1. Load the session's recent messages.
2. **Member 2**: `detect_prompt_risk(message, "user", history)`. **Member 3**: `redact_text(message)`.
3. The agent proposes tool calls; **Member 3** `validate_tool_call` checks each one.
4. First decision (`decide`). A disallowed tool or `high` risk gives **block**: stop here, no LLM, no tools.
5. Search the knowledge base. **Member 2**: `detect_prompt_risk(doc, "retrieved")` on each hit. An unsafe doc is **sanitised** (only the flagged passages removed, the rest rescanned) or, if it cannot be cleaned, **dropped**. Either way the decision becomes at least **flag**.
6. Run the allowed (mock) tools. Their output goes through `redact_text`.
7. Call the LLM with the safe docs, tool results, history and the **redacted** message.
8. **Member 3**: `redact_text(reply)`. If it finds something, the reply is replaced by the redacted one (decision becomes **redact**).
9. Save the messages in the session and write one audit event. Return the response.

| Decision | Meaning | Goes to LLM? |
|---|---|---|
| **block** | disallowed tool, or `high` risk prompt | No |
| **redact** | private data found in the message or in the reply | Yes, redacted text |
| **flag** | `medium` risk prompt, or a retrieved doc was sanitised/dropped | Yes, marked for review |
| **allow** | nothing found | Yes |

If several things happen, the strictest wins: `block` > `redact` > `flag` > `allow`.

## Checking your work with the red-team evaluation

```
python -m tests.redteam.run_eval
```

It runs 25 labelled attacks (direct, RAG, PDF, multi-turn, base64, Hindi/Telugu code-mixed, PII extraction, unauthorised tool) and 17 normal prompts through the firewall, and writes `docs/evaluation.md`: attack success rate with vs without the firewall, benign refusal rate, and p50/p95 added latency. The "still succeed" list in that report is your to-do list. Add your own cases to `tests/redteam/dataset.json`.

## How to test your part

```
python -m pytest -v
```

The tests in `tests/test_firewall.py` use fake versions of your modules, so they keep passing when you replace the stubs. Add your own tests in `tests/` (e.g. `tests/test_detector.py`).

## Don't

- Don't change `backend/schemas.py` without telling everyone.
- Don't print or log the original private data.
- Don't commit `.env` (it holds the API key).
