
"""
tool_validator.py - validates AI tool calls using YAML policies.
OWNER: Member 3.
"""

from pathlib import Path
import re
import yaml

from backend.schemas import Role, ToolValidationResult


# Load policy from tool_policy.yaml
POLICY_PATH = Path(__file__).with_name("tool_policy.yaml")

with open(POLICY_PATH, "r", encoding="utf-8") as file:
    POLICY = yaml.safe_load(file)


def validate_tool_call(
    tool_name: str,
    arguments: dict,
    role: Role = "employee"
) -> ToolValidationResult:

    role = getattr(role, "value", role)
    role = str(role).lower()

    roles = POLICY.get("roles", {})
    blocked_tools = POLICY.get("blocked_tools", [])

    # Check role
    if role not in roles:
        return ToolValidationResult(
            allowed=False,
            reason=f"Unknown role: {role}"
        )

    # Block forbidden tools
    if tool_name in blocked_tools:
        return ToolValidationResult(
            allowed=False,
            reason=f"{tool_name} is blocked for all roles"
        )

    # Check allowed tools
    allowed_tools = roles[role].get("allowed_tools", [])

    if tool_name not in allowed_tools:
        return ToolValidationResult(
            allowed=False,
            reason=f"Role '{role}' is not allowed to use {tool_name}"
        )

    arguments = arguments or {}
    restrictions = POLICY.get("tool_restrictions", {})

    # Check email domain
    if tool_name == "send_email":
        domain = restrictions["send_email"]["allowed_domain"]
        recipient = arguments.get("to", "")

        if not isinstance(recipient, str) or not re.fullmatch(
            rf"[^@\s]+@{re.escape(domain)}",
            recipient,
            re.IGNORECASE
        ):
            return ToolValidationResult(
                allowed=False,
                reason=f"Emails can only be sent to @{domain} addresses"
            )

    # Prevent file paths in document searches
    if tool_name == "search_docs":
        query = arguments.get("query", "")

        if not isinstance(query, str):
            return ToolValidationResult(
                allowed=False,
                reason="Search query must be text"
            )

        path_pattern = r"([A-Za-z]:\\|\\\\|/|\\|\.\./|\.\.\\)"

        if restrictions["search_docs"].get("allow_file_paths") is False:
            if re.search(path_pattern, query):
                return ToolValidationResult(
                    allowed=False,
                    reason="File paths are not allowed in search queries"
                )

    return ToolValidationResult(
        allowed=True,
        reason=f"Tool '{tool_name}' is allowed for role '{role}'"
    )
