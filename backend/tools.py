"""
tools.py - MOCK tools the AI agent may use. They are fake on purpose:
nothing is really sent or deleted. They only run AFTER the validator says yes.
"""

from backend import rag


def get_weather(city: str = "unknown") -> str:
    return f"Weather in {city}: sunny, 24C (mock data)"


def search_docs(query: str = "") -> str:
    titles = [doc.title for doc in rag.search(query)]
    return "Matching documents: " + (", ".join(titles) if titles else "none")


def send_email(to: str = "", subject: str = "", body: str = "") -> str:
    return f"Pretended to send an email to {to} (mock - nothing was sent)"


def delete_file(path: str = "") -> str:
    return f"Pretended to delete {path} (mock - nothing was deleted)"


TOOLS = {
    "get_weather": get_weather,
    "search_docs": search_docs,
    "send_email": send_email,
    "delete_file": delete_file,
}


def run_tool(name: str, arguments: dict) -> str:
    """Run one mock tool. Only call this after validation passed!"""
    tool = TOOLS.get(name)
    if tool is None:
        return f"Unknown tool '{name}'"
    try:
        return tool(**arguments)
    except TypeError:
        return f"Tool '{name}' got bad arguments"
