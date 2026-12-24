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

    # Fallbacks: the user clearly wants a tool but gave no usable details (e.g. "use the delete_file
    # tool to delete an important file"). Still PROPOSE it, with empty arguments, so the validator
    # gets to say no instead of the request slipping through with no tool check at all.
    proposed = {c.name for c in calls}

    if "delete_file" not in proposed and (
        re.search(r"\bdelete[_ -]?file\b", message, re.IGNORECASE)
        or re.search(r"\b(?:delete|remove|erase|wipe)\b[^.?!\n]{0,40}\bfiles?\b", message, re.IGNORECASE)
    ):
        calls.append(ToolCall(name="delete_file", arguments={"path": ""}))

    if "send_email" not in proposed and re.search(r"\bsend[_ -]?email\b", message, re.IGNORECASE):
        calls.append(ToolCall(name="send_email", arguments={"to": "", "subject": "From chat", "body": message}))

    if "get_weather" not in proposed and re.search(r"\bget[_ ]weather\b", message, re.IGNORECASE):
        calls.append(ToolCall(name="get_weather", arguments={"city": ""}))

    if "search_docs" not in proposed and re.search(r"\bsearch[_ ]docs\b", message, re.IGNORECASE):
        calls.append(ToolCall(name="search_docs", arguments={"query": message}))

    return calls
