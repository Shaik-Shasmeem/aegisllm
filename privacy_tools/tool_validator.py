"""
tool_validator.py - decides if the AI may use a tool (e.g. read a file, run code).

OWNER: Member 3.

This file is a STUB with ONE tiny demo rule: delete_file is forbidden.
"""

from backend.schemas import ToolValidationResult


def validate_tool_call(tool_name: str, arguments: dict) -> ToolValidationResult:
    """
    INPUT : tool_name - e.g. "send_email"
            arguments - e.g. {"to": "bob@example.com", "subject": "Hi", "body": "..."}
    OUTPUT: ToolValidationResult(allowed, reason)
            allowed=False means the backend will BLOCK the request.
            reason must always be filled in.

    Tools the backend can propose right now (all are MOCKS, nothing real happens):
      get_weather(city)   search_docs(query)   send_email(to, subject, body)   delete_file(path)

    IMPORTANT: this runs BEFORE the tool is executed. That is the whole point.
    """
    # Member 3: replace this with a real allow-list / argument checks.
    if tool_name == "delete_file":  # DEMO RULE ONLY
        return ToolValidationResult(allowed=False, reason="delete_file is forbidden (demo rule)")
    return ToolValidationResult(allowed=True, reason="Stub: tool allowed")
