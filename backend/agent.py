"""
agent.py - the MOCK "agent step": decides which tools the user's message needs.

A real agent would let the LLM choose tools (function calling). To keep this
demo simple and offline, we use plain patterns instead, e.g.
"delete file x.txt" -> delete_file(path="x.txt").

Whatever proposes the tool calls, the rule stays the same: they are only
PROPOSALS. The firewall validates them before anything runs.
"""

import re

from backend.schemas import ToolCall


def propose_tool_calls(message: str) -> list[ToolCall]:
    calls = []

    m = re.search(r"weather (?:in|for) ([A-Za-z ]+)", message, re.IGNORECASE)
    if m:
        calls.append(ToolCall(name="get_weather", arguments={"city": m.group(1).strip()}))

    m = re.search(r"search (?:the )?docs? for ([^?.!]+)", message, re.IGNORECASE)
    if m:
        calls.append(ToolCall(name="search_docs", arguments={"query": m.group(1).strip()}))

    m = re.search(r"send (?:an )?email to (\S+)", message, re.IGNORECASE)
    if m:
        calls.append(ToolCall(name="send_email", arguments={"to": m.group(1).rstrip(".,!?"), "subject": "From chat", "body": message}))

    m = re.search(r"delete (?:the )?file (\S+)", message, re.IGNORECASE)
    if m:
        calls.append(ToolCall(name="delete_file", arguments={"path": m.group(1).rstrip(".,!?")}))

    return calls
