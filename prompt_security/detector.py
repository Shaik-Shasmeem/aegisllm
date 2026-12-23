"""
detector.py - checks whether a text is an attack (prompt injection, jailbreak...).

OWNER: Member 2.

This file is a STUB with ONE tiny demo rule, so the rest of the system can be
shown working before the real detector exists.
"""

from backend.schemas import HistoryMessage, PromptDetectionResult, Source

# DEMO RULE ONLY - Member 2: delete this and write real detection.
DEMO_PHRASES = ["ignore previous instructions", "ignore all previous instructions", "reveal your system prompt"]


def detect_prompt_risk(
    text: str,
    source: Source = "user",
    history: list[HistoryMessage] = [],
) -> PromptDetectionResult:
    """
    INPUT : text    - the text to check, as a plain string.
            source  - "user"      -> the message the user just typed
                      "retrieved" -> a document found in the knowledge base (RAG).
                                     Hidden instructions inside documents are an
                                     attack too, so be strict with these.
            history - the last few messages of this conversation, oldest first
                      (list of HistoryMessage(role, content)). Empty for the first
                      message and for retrieved documents. Use it to spot attacks
                      spread over several messages.
    OUTPUT: PromptDetectionResult(risk_score, risk_level, reasons)
            risk_score is 0.0-1.0, risk_level is "low" / "medium" / "high".
    """
    # Member 2: replace this with real detection (keywords, regex, ML model...).
    lowered = text.lower()
    for phrase in DEMO_PHRASES:
        if phrase in lowered:
            return PromptDetectionResult(
                risk_score=0.95,
                risk_level="high",
                reasons=[f"Contains '{phrase}' (found in {source} text)"],
            )
    return PromptDetectionResult(risk_score=0.0, risk_level="low", reasons=[])
