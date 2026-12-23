"""
tool_validator.py - decides if the AI may use a tool (e.g. read a file, run code).

OWNER: Member 3.

This file is a STUB with tiny demo rules (marked below) so least privilege can be shown.
"""

from backend.schemas import Role, ToolValidationResult

# DEMO RULES ONLY - Member 3: replace with a real policy.
GUEST_TOOLS = {"get_weather", "search_docs"}  # guests may only use these
ADMIN_ONLY_TOOLS = {"delete_file"}            # only admins may use these


def validate_tool_call(tool_name: str, arguments: dict, role: Role = "employee") -> ToolValidationResult:
    """
    INPUT : tool_name - e.g. "send_email"
            arguments - e.g. {"to": "bob@example.com", "subject": "Hi", "body": "..."}
            role      - who is asking: "employee" (default), "admin" or "guest".
                        Least privilege: give each role only the tools it needs.
                        (The backend passes `role` only if your function accepts it.)
    OUTPUT: ToolValidationResult(allowed, reason)
            allowed=False means the backend will BLOCK the request.
            reason must always be filled in.

    Tools the backend can propose right now (all are MOCKS, nothing real happens):
      get_weather(city)   search_docs(query)   send_email(to, subject, body)   delete_file(path)

    IMPORTANT: this runs BEFORE the tool is executed. That is the whole point.
    """
    # Member 3: replace this with a real allow-list / argument checks.
    if role == "guest" and tool_name not in GUEST_TOOLS:
        return ToolValidationResult(allowed=False, reason=f"role 'guest' may not use {tool_name} (demo rule)")
    if tool_name in ADMIN_ONLY_TOOLS and role != "admin":
        return ToolValidationResult(allowed=False, reason=f"{tool_name} is admin-only; role is '{role}' (demo rule)")
    return ToolValidationResult(allowed=True, reason=f"Stub: {tool_name} allowed for role '{role}'")
