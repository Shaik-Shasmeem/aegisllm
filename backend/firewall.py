"""
firewall.py - the RULES of the firewall (no web code, no database here).

  decide()          - first decision, from the user's message + proposed tools
  escalate()        - make a decision stricter when a later check finds something
  scan_documents()  - check retrieved documents and drop the unsafe ones
"""

import re
from dataclasses import dataclass, field

from backend.rag import Document
from backend.schemas import (
    Action,
    FirewallDecision,
    PrivacyResult,
    PromptDetectionResult,
    ToolValidationResult,
)
from prompt_security import detector

# Which decisions are allowed to reach the LLM. Only "block" is stopped.
# (redact -> sends the redacted text; flag -> sent, but marked for review in the audit log)
FORWARDED_ACTIONS = {"allow", "redact", "flag"}

# Higher number = stricter. escalate() never makes a decision weaker.
STRICTNESS = {"allow": 0, "flag": 1, "redact": 2, "block": 3}


def decide(
    prompt: PromptDetectionResult,
    privacy: PrivacyResult,
    tools: list[tuple[str, ToolValidationResult]],
) -> FirewallDecision:
    """
    Rules, from strongest to weakest:
      1. block  - a tool is not allowed, OR prompt risk is "high"
      2. redact - private data was found (we hide it and continue)
      3. flag   - prompt risk is "medium" (continue, but a human should look)
      4. allow  - everything is clean
    """
    blocked_tools = [(name, r) for name, r in tools if not r.allowed]

    if blocked_tools or prompt.risk_level == "high":
        reasons = [f"Tool '{name}' blocked: {r.reason}" for name, r in blocked_tools]
        if prompt.risk_level == "high":
            reasons += prompt.reasons or ["Prompt risk is high"]
        return FirewallDecision(action="block", reasons=reasons)

    if privacy.detected_items:
        kinds = sorted({item.type for item in privacy.detected_items})
        return FirewallDecision(action="redact", reasons=[f"Private data hidden: {', '.join(kinds)}"])

    if prompt.risk_level == "medium":
        return FirewallDecision(action="flag", reasons=prompt.reasons or ["Prompt risk is medium"])

    return FirewallDecision(action="allow", reasons=["No problems found"])


def escalate(decision: FirewallDecision, action: Action, reason: str) -> FirewallDecision:
    """Add a reason, and raise the action if the new one is stricter (allow < flag < redact < block)."""
    reasons = [r for r in decision.reasons if r != "No problems found"] + [reason]
    stricter = action if STRICTNESS[action] > STRICTNESS[decision.action] else decision.action
    return FirewallDecision(action=stricter, reasons=reasons)


@dataclass
class ScanResult:
    """What happened to the retrieved documents."""

    usable: list[Document] = field(default_factory=list)  # safe to give to the LLM (clean + cleaned ones)
    sanitised: list[tuple[Document, int]] = field(default_factory=list)  # (doc, how many passages removed)
    dropped: list[tuple[Document, list[str]]] = field(default_factory=list)  # (doc, reasons)


def _is_safe(text: str) -> tuple[bool, list[str]]:
    result = detector.detect_prompt_risk(text, source="retrieved", history=[])
    return result.risk_level == "low", (result.reasons or [f"risk level {result.risk_level}"])


def split_into_passages(text: str) -> list[str]:
    """
    Cut a document into small passages: HTML comments (<!-- ... -->, a favourite hiding
    place for injections), then lines, then sentences.
    """
    passages = []
    for piece in re.split(r"(<!--.*?-->)", text, flags=re.DOTALL):
        if piece.startswith("<!--"):
            passages.append(piece.strip())
            continue
        for line in piece.splitlines():
            passages += [s.strip() for s in re.split(r"(?<=[.!?])\s+", line) if s.strip()]
    return passages


def sanitise_document(doc: Document) -> tuple[Document | None, int, list[str]]:
    """
    Try to clean one unsafe document.
    Returns (cleaned_doc, removed_count, reasons). cleaned_doc is None if it cannot be cleaned.
      1. Check each passage on its own and remove the ones the detector flags.
      2. Scan what is left AGAIN. Only if that is safe do we keep it.
    """
    reasons, kept = [], []
    for passage in split_into_passages(doc.text):
        safe, why = _is_safe(passage)
        if safe:
            kept.append(passage)
        else:
            reasons += why
    removed = len(split_into_passages(doc.text)) - len(kept)

    if not kept or removed == 0:      # nothing left, or nothing specific to remove (the problem is the whole doc)
        return None, removed, reasons or ["could not find the unsafe part"]
    cleaned_text = "\n".join(kept)
    still_safe, why = _is_safe(cleaned_text)
    if not still_safe:                # second scan failed (e.g. an attack split over several sentences)
        return None, removed, reasons + ["still unsafe after cleaning"] + why
    return Document(doc.doc_id, doc.title, cleaned_text), removed, reasons


def scan_documents(docs: list[Document]) -> ScanResult:
    """
    Check every retrieved document with Member 2's detector (source="retrieved").
      - risk "low"            -> use as it is
      - risk "medium"/"high"  -> try to SANITISE it (remove only the bad passages)
      - cannot be cleaned     -> DROP it completely
    """
    result = ScanResult()
    for doc in docs:
        safe, _ = _is_safe(doc.text)
        if safe:
            result.usable.append(doc)
            continue
        cleaned, removed, why = sanitise_document(doc)
        if cleaned is None:
            result.dropped.append((doc, why))
        else:
            result.usable.append(cleaned)
            result.sanitised.append((doc, removed))
    return result
