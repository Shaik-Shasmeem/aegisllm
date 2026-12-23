"""
redactor.py - finds private data (emails, phone numbers, keys...) and hides it.

OWNER: Member 3.

This file is a STUB with two tiny demo rules (email, phone) so the rest of the
system can be shown working before the real redactor exists.

The backend calls redact_text() in THREE places:
  1. on the user's message (before the LLM sees it)
  2. on tool results (before they go to the LLM)
  3. on the LLM's reply (before it goes back to the user)
"""

import re

from backend.schemas import DetectedItem, PrivacyResult

# DEMO RULES ONLY - Member 3: replace with real, wider detection.
DEMO_PATTERNS = {
    "EMAIL": r"[\w.+-]+@[\w-]+\.[\w.-]+",
    "PHONE": r"\b\d{3}[-. ]\d{3}[-. ]\d{4}\b",
}


def redact_text(text: str) -> PrivacyResult:
    """
    INPUT : text - any string.
    OUTPUT: PrivacyResult(redacted_text, detected_items)
            redacted_text = the text with secrets replaced, e.g. "[EMAIL]".
            detected_items = list of DetectedItem(type, start, end).
            If nothing is found: redacted_text must equal text, items = [].
    """
    # Member 3: replace this with real redaction.
    items = []
    for kind, pattern in DEMO_PATTERNS.items():
        for m in re.finditer(pattern, text):
            items.append(DetectedItem(type=kind, start=m.start(), end=m.end()))
    items.sort(key=lambda i: i.start)

    redacted, position = "", 0
    for item in items:
        redacted += text[position:item.start] + f"[{item.type}]"
        position = item.end
    redacted += text[position:]
    return PrivacyResult(redacted_text=redacted, detected_items=items)
