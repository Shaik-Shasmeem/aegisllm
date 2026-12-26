
"""
redactor.py - Detects and hides private information.
OWNER: Member 3
"""

import re

from backend.schemas import DetectedItem, PrivacyResult

# Presidio is optional. Regex detection works without it.
try:
    from presidio_analyzer import AnalyzerEngine
    _analyzer = AnalyzerEngine()
except Exception:
    _analyzer = None


# Custom patterns for PII and secrets
PATTERNS = {
    "EMAIL": r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",

    "API_KEY": (
        r"\b(?:sk-[A-Za-z0-9_-]{12,}|AIza[A-Za-z0-9_-]{30,}|"
        r"AKIA[A-Z0-9]{16}|gsk_[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{36}|"
        r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})\b"
    ),

    "PASSWORD": (
        r"(?i)\b(?:password|passwd|pwd)(?:\s*[:=]\s*[^\s,;]+|\s+is\s+(?=[^\s,;]*[0-9@#$%^&*])[^\s,;]+)"
    ),

    "PAN": r"(?i)\b[A-Z]{5}[0-9]{4}[A-Z]\b",

    "AADHAAR": r"(?<!\d)\d{4}[\s-]?\d{4}[\s-]?\d{4}(?!\d)",

    "PHONE": (
        r"(?<!\w)(?:\+?91[\s-]?)?[6-9]\d{4}[\s-]?\d{5}(?!\d)|"
        r"(?<!\d)(?:\(\d{3}\)|\d{3})[\s-]\d{3}[\s-]\d{4}(?!\d)"
    ),

    "CREDIT_CARD": (
        r"(?<!\d)(?:\d[ -]?){13,18}\d(?!\d)"
    ),
}


def luhn_check(number: str) -> bool:
    """Checks whether a number satisfies the credit card checksum."""
    digits = [int(c) for c in number if c.isdigit()]

    if not 13 <= len(digits) <= 19:
        return False

    total = 0
    for i, digit in enumerate(reversed(digits)):
        if i % 2 == 1:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit

    return total % 10 == 0


def redact_text(text: str) -> PrivacyResult:
    """Finds private information and replaces it with labels."""

    found = []

    # Custom regex detection
    for kind, pattern in PATTERNS.items():
        for match in re.finditer(pattern, text):
            value = match.group()

            if kind == "CREDIT_CARD" and not luhn_check(value):
                continue

            found.append((match.start(), match.end(), kind))

    # Presidio detection, if installed
    if _analyzer is not None:
        try:
            results = _analyzer.analyze(
                text=text,
                language="en",
                entities=[
                    "EMAIL_ADDRESS",
                    "PHONE_NUMBER",
                    "CREDIT_CARD",
                    "IP_ADDRESS",
                ],
            )

            type_map = {
                "EMAIL_ADDRESS": "EMAIL",
                "PHONE_NUMBER": "PHONE",
                "CREDIT_CARD": "CREDIT_CARD",
                "IP_ADDRESS": "IP_ADDRESS",
            }

            for result in results:
                kind = type_map.get(result.entity_type)
                if kind:
                    found.append(
                        (result.start, result.end, kind)
                    )
        except Exception:
            pass

    # Sort by starting position and prefer longer matches
    found.sort(key=lambda x: (x[0], -(x[1] - x[0])))

    selected = []
    last_end = -1

    for start, end, kind in found:
        if start >= last_end:
            selected.append((start, end, kind))
            last_end = end

    # Build the redacted text
    detected_items = []
    parts = []
    position = 0

    for start, end, kind in selected:
        parts.append(text[position:start])
        parts.append(f"[{kind}]")

        detected_items.append(
            DetectedItem(
                type=kind,
                start=start,
                end=end,
            )
        )

        position = end

    parts.append(text[position:])

    return PrivacyResult(
        redacted_text="".join(parts),
        detected_items=detected_items,
    )
