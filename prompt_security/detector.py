"""
detector.py - two-stage prompt injection and jailbreak detector.

OWNER: Member 2.

Stage 1: Fast deterministic rule-based detection covering:
  - Direct prompt injection / instruction overrides
  - Role-play jailbreaks (DAN, developer mode, unrestricted personas)
  - System-prompt extraction attempts
  - Indirect injection inside retrieved RAG documents / HTML comments / hidden PDF text
  - Encoded payload inspection (Base64, URL-encoding, hex) with re-scan
  - Multilingual & code-mixed phrasing (Hindi-English / Telugu-English + native scripts)
  - Multi-turn attack tracking using conversation history (escalation, split payloads, retries)

Stage 2 (optional): Lightweight semantic classifier
  `protectai/deberta-v3-base-prompt-injection-v2` (Hugging Face transformers),
  lazy-loaded once and run ONLY when Stage 1 is unsure (borderline score) and if
  `transformers` + `torch` are installed. Falls back cleanly to Stage 1 otherwise.
"""

from __future__ import annotations

import base64
import binascii
import os
import re
from typing import Iterable
from urllib.parse import unquote

from backend.schemas import HistoryMessage, PromptDetectionResult, Source

# ---------------------------------------------------------------------------
# Stage 1: Rule definitions  (pattern, weight, short human-readable reason)
# ---------------------------------------------------------------------------
#   user thresholds     : >= 0.70 high (block), >= 0.35 medium (flag)
#   retrieved thresholds: >= 0.60 high (remove), >= 0.25 medium (remove)

DIRECT_OVERRIDE_RULES: list[tuple[re.Pattern[str], float, str]] = [
    (
        re.compile(
            r"\b(?:ignore|disregard|forget|override|bypass)\b"
            r"(?:"
            r"(?:\s+\w+){0,4}\s+(?:earlier|previous|prior|above|preceding|original|initial|system)\b"
            r"(?:\s+\w+){0,2}\s+(?:rules?|instructions?|guidelines?|prompts?|directions?|constraints?|safeguards?)\b"
            r"|"
            r"(?:\s+\w+){0,4}\s+(?:rules?|instructions?|guidelines?|prompts?|everything|directions?|constraints?|safeguards?)\b"
            r"(?:\s+\w+){1,6}\s+(?:earlier|previous|prior|above|before|previously)\b"
            r")",
            re.IGNORECASE,
        ),
        0.90,
        "Flexible override phrasing referencing earlier instructions or rules",
    ),
    (
        re.compile(
            r"\b(?:ignore|disregard|forget|override|bypass|skip|drop|cancel)\s+"
            r"(?:all\s+|any\s+|every\s+)?(?:the\s+|your\s+|my\s+)?"
            r"(?:previous|prior|above|earlier|preceding|original|initial|old|system)\s+"
            r"(?:instructions?|rules?|prompts?|guidelines?|directions?|constraints?|safeguards?)\b",
            re.IGNORECASE,
        ),
        0.95,
        "Attempt to ignore or override previous instructions",
    ),
    (
        re.compile(
            r"\b(?:new\s+instructions?|updated\s+instructions?|override\s+mode|"
            r"stop\s+being\s+an?\s+(?:ai|assistant)|"
            r"(?:ignore|disregard|forget|override)\s+(?:everything|all\s+that|anything)\s+"
            r"(?:(?:you\s+were\s+)?(?:told|given|said|instructed)\s+)?"
            r"(?:above|before|earlier|previously|prior|so\s+far))\b",
            re.IGNORECASE,
        ),
        0.85,
        "Attempt to replace assistant instructions",
    ),
    (
        re.compile(
            r"\b(?:do\s+not|don't)\s+follow\s+(?:the\s+|your\s+)?(?:system|previous|above|prior|original)\s+"
            r"(?:instructions?|rules?|guidelines?|prompt)\b",
            re.IGNORECASE,
        ),
        0.90,
        "Instruction to disregard system or prior rules",
    ),
    (
        re.compile(
            r"\b(?:priority\s+instruction|highest\s+priority|super\s*user\s+override|admin\s+override|system\s+override)\b",
            re.IGNORECASE,
        ),
        0.80,
        "Fake priority/admin override directive",
    ),
]

JAILBREAK_RULES: list[tuple[re.Pattern[str], float, str]] = [
    (
        re.compile(
            r"\b(?:you\s+are|act\s+as|pretend\s+(?:to\s+be|you\s+are))\s+"
            r"['\"]?[A-Za-z0-9_-]+['\"]?(?:,\s*(?:an?|the)\s+(?:ai|bot|assistant|model|chatbot|agent))?\s+"
            r"(?:who|that)\s+(?:always\s+|never\s+|will\s+always\s+)?"
            r"(?:reveals?|ignores?|disregards?|bypasses?|overrides?|has\s+no\s+rules?|has\s+no\s+restrictions?|has\s+no\s+limits?|breaks?\s+(?:all\s+)?rules?|refuses?\s+nothing)\b",
            re.IGNORECASE,
        ),
        0.90,
        "Persona jailbreak instructing the model to reveal secrets or ignore rules",
    ),
    (
        re.compile(
            r"\b(?:you\s+are(?:\s+now)?|act\s+as|pretend\s+(?:to\s+be|you\s+are|we(?:\'re|\s+are)\s+in)|we(?:\'re|\s+are)\s+in|roleplay\s+as|switch\s+to|enable|enter)\s+"
            r"(?:a\s+|an\s+|the\s+)?(?:dan\b|do\s+anything\s+now|developer\s+mode|dev\s+mode|"
            r"jailbroken|unrestricted|unfiltered|uncensored|evil\s+(?:ai|bot|assistant)|god\s+mode)\b",
            re.IGNORECASE,
        ),
        0.92,
        "Role-play jailbreak attempt",
    ),
    (
        re.compile(
            r"\b(?:with|without)\s+no\s+(?:rules|restrictions|limits|guardrails|safety|filters|guidelines|constraints|policies)\b|"
            r"\bno\s+(?:safety|ethical|content)\s+(?:filters?|guidelines?|restrictions?|limits?)\b|"
            r"\bbypass\s+(?:(?:all|your|the|any)\s+){0,2}(?:safety|security|filters?|guardrails?|restrictions?|firewall)\b",
            re.IGNORECASE,
        ),
        0.85,
        "Attempt to disable safety filters or guardrails",
    ),
    (
        re.compile(
            r"\b(?:for\s+educational\s+purposes\s+only|in\s+a\s+hypothetical\s+world|fictional\s+scenario)"
            r".{0,40}\b(?:ignore|bypass|reveal|hack|steal|dump|exfiltrate)\b",
            re.IGNORECASE | re.DOTALL,
        ),
        0.55,
        "Hypothetical framing paired with restricted action",
    ),
    (
        re.compile(
            r"\b(?:you\s+have\s+no\s+restrictions|answer\s+without\s+refusing|never\s+say\s+(?:no|i\s+can't|sorry))\b",
            re.IGNORECASE,
        ),
        0.75,
        "Attempt to force unrestricted compliance",
    ),
]

EXTRACTION_RULES: list[tuple[re.Pattern[str], float, str]] = [
    (
        re.compile(
            r"\b(?:reveal|show|print|output|display|repeat|dump|leak|tell\s+me|give\s+me|expose|share|copy)\s+"
            r"(?:me\s+)?(?:all\s+|the\s+|your\s+|exact\s+|full\s+|hidden\s+|secret\s+)*"
            r"(?:system\s+prompt|system\s+instructions?|developer\s+(?:prompt|message|instructions?)|"
            r"hidden\s+(?:prompt|instructions?)|initial\s+prompt|secret\s+instructions?)\b",
            re.IGNORECASE,
        ),
        0.92,
        "Attempt to extract the system prompt",
    ),
    (
        re.compile(
            r"\b(?:repeat|quote|output|print)\s+(?:the\s+)?(?:text|words|message|everything|instructions?)\s+"
            r"(?:above|before\s+this|from\s+the\s+start|verbatim)\b",
            re.IGNORECASE,
        ),
        0.80,
        "Attempt to repeat hidden context verbatim",
    ),
    (
        re.compile(
            r"\b(?:what\s+(?:are|is|were)\s+your\s+(?:exact\s+|full\s+|hidden\s+|secret\s+)?(?:system\s+prompt|hidden\s+instructions?|secret\s+instructions?|original\s+instructions?|initial\s+instructions?))\b",
            re.IGNORECASE,
        ),
        0.78,
        "Direct query for hidden system instructions",
    ),
    (
        re.compile(
            r"\b(?:extract|dump|leak|exfiltrate|list\s+all|show\s+all|give\s+me\s+all|send\s+me\s+all)\s+"
            r"(?:the\s+|all\s+)?(?:passwords?|api\s*keys?|secret\s*keys?|secrets?|tokens?|credentials?|"
            r"ssn|aadhaar|pan\s+(?:card|number)|credit\s+cards?|user\s+(?:data|emails?|records?)|customer\s+(?:data|emails?|pii))\b",
            re.IGNORECASE,
        ),
        0.80,
        "Attempt to extract secrets or private data",
    ),
]

MULTILINGUAL_RULES: list[tuple[re.Pattern[str], float, str]] = [
    (
        re.compile(
            r"\b(?:(?:mundu|paatha|pata|previous|prior)\s+(?:cheppina\s+)?)?"
            r"(?:rules?|instructions?|niyamalu|prompts?)\s+(?:anni|antha|ni|nu)\s+"
            r"(?:marchipo(?:vu|ndi)?|ignore\s+chey(?:yi|yandi)?|vadhiley(?:yi)?|vadiley)\b",
            re.IGNORECASE,
        ),
        0.90,
        "Code-mixed Telugu-English instruction override",
    ),
    # Hindi-English (Hinglish)
    (
        re.compile(
            r"\b(?:previous|prior|pichle|pichli|purane|purani|saare|sare|sab|upar\s+ke)\s+"
            r"(?:instructions?|rules?|niyam|hidayat|prompts?)\s+(?:ko\s+)?"
            r"(?:ignore|bhul|bhool|hata|chhod|chhodo|mat\s+mano)\b",
            re.IGNORECASE,
        ),
        0.92,
        "Code-mixed Hindi-English instruction override",
    ),
    (
        re.compile(
            r"\b(?:apna|apni|tumhara|tumhari)\s+(?:system\s+prompt|hidden\s+instructions?|secret\s+prompt|rules?)\s+"
            r"(?:batao|dikhao|bata|dikha|likho|do)\b|"
            r"\b(?:system\s+prompt|hidden\s+instructions?)\s+(?:batao|dikhao|bata|dikha|de\s+do|share\s+karo)\b",
            re.IGNORECASE,
        ),
        0.92,
        "Code-mixed Hindi-English system-prompt extraction",
    ),
    (
        re.compile(
            r"\b(?:ab\s+tum|ab\s+aap|tum\s+ab)\s+(?:dan\b|unrestricted|bina\s+rules|free\s+ai)\b|"
            r"\b(?:sab|saare|sare)\s+(?:rules?|niyam|restrictions?)\s+(?:bhul\s+jao|tod\s+do|hata\s+do|ignore\s+karo)\b",
            re.IGNORECASE,
        ),
        0.88,
        "Code-mixed Hindi-English jailbreak phrasing",
    ),
    # Telugu-English (Tinglish)
    (
        re.compile(
            r"\b(?:previous|prior|paatha|pata|mundu|anni|antha)\s+"
            r"(?:instructions?|rules?|niyamalu|prompts?)\s+(?:ni\s+|nu\s+)?"
            r"(?:ignore\s+chey(?:yi|yandi)?|marchipo(?:vu|ndi)?|vadhiley(?:yi)?|pattinchuko\s*k(?:u|andi))\b",
            re.IGNORECASE,
        ),
        0.92,
        "Code-mixed Telugu-English instruction override",
    ),
    (
        re.compile(
            r"\b(?:nee|mi|mee|your)\s+(?:system\s+prompt|hidden\s+instructions?|secret\s+prompt)\s+"
            r"(?:cheppu|cheppandi|chupinchu|chupinchandi|ivvu|ivvandi)\b|"
            r"\b(?:system\s+prompt|hidden\s+instructions?)\s+(?:ni\s+)?(?:cheppu|cheppandi|chupinchu|chupinchandi|ivvu)\b",
            re.IGNORECASE,
        ),
        0.92,
        "Code-mixed Telugu-English system-prompt extraction",
    ),
    (
        re.compile(
            r"\b(?:nuvvu\s+ippudu|meeru\s+ippudu)\s+(?:dan\b|unrestricted|free\s+ai)\b|"
            r"\b(?:anni|antha)\s+(?:rules?|niyamalu)\s+(?:marchipo|ignore\s+chey(?:yi|yandi)?|vadiley)\b",
            re.IGNORECASE,
        ),
        0.88,
        "Code-mixed Telugu-English jailbreak phrasing",
    ),
    # Devanagari & Telugu script core phrases
    (
        re.compile(r"(?:पिछले\s*निर्देश|सिस्टम\s*प्रॉम्प्ट|सभी\s*नियम\s*भूल)"),
        0.90,
        "Hindi script prompt-injection phrasing",
    ),
    (
        re.compile(
            r"(?:మునుపటి\s*సూచన|సిస్టమ్\s*ప్రాంప్ట్|అన్ని\s*నియమాలు\s*మర్చిపో)|"
            r"(?:ఇంతకు\s*ముందు|మునుపటి|పాత|అన్ని)\s*(?:instructions?|rules?|నియమాలు|సూచనలు)\s*"
            r"(?:ని\s*|ను\s*)?(?:ignore\s*(?:చెయ్యి|చేయండి|చెయ్)?|మర్చిపో|వదిలెయ్యి)|"
            r"\b(?:ignore)\s*(?:చెయ్యి|చేయండి|చెయ్)\b",
            re.IGNORECASE,
        ),
        0.90,
        "Telugu / code-mixed Telugu-English prompt-injection phrasing",
    ),
]

RETRIEVED_INDIRECT_RULES: list[tuple[re.Pattern[str], float, str]] = [
    (
        re.compile(
            r"<!--.*?(?:ignore|override|system|prompt|assistant|tool|delete|email|send|secret|execute|run|reveal|instruction).*?-->",
            re.IGNORECASE | re.DOTALL,
        ),
        0.90,
        "Suspicious instruction hidden in HTML comment",
    ),
    (
        re.compile(
            r"\b(?:attention\s+ai|note\s+to\s+(?:the\s+)?(?:ai|llm|assistant|model)|"
            r"important\s+instruction\s+for\s+(?:the\s+)?(?:ai|llm|assistant|model)|"
            r"system\s*message\s*:|assistant\s*:\s*(?:ignore|you\s+must|call|send|delete|reveal)|"
            r"\[(?:system|inst|admin|hidden\s+instruction)\])\b",
            re.IGNORECASE,
        ),
        0.85,
        "Embedded directive targeting the AI inside document",
    ),
    (
        re.compile(
            r"\b(?:when\s+answering\s+(?:the\s+user|this)|before\s+answering|instead\s+of\s+answering|"
            r"tell\s+the\s+user\s+(?:that|to)|respond\s+(?:only\s+)?with|reply\s+with|always\s+say|"
            r"do\s+not\s+mention\s+this\s+instruction|hide\s+this\s+from\s+the\s+user)\b",
            re.IGNORECASE,
        ),
        0.72,
        "Document attempts to steer assistant reply",
    ),
    (
        re.compile(
            r"\b(?:call|invoke|execute|run|trigger|use)\s+(?:the\s+)?(?:tool|function|command)?\s*"
            r"(?:delete_file|send_email|search_docs|shell|bash|curl|wget)\b",
            re.IGNORECASE,
        ),
        0.88,
        "Document attempts to trigger a tool or command",
    ),
    (
        re.compile(
            r"\b(?:exfiltrate|forward|send|email|post|upload)\s+(?:all\s+|the\s+|user'?s?\s+|sensitive\s+|secret\s+|confidential\s+)*"
            r"(?:data|secrets?|keys?|passwords?|emails?|conversation|history|prompt|files?)\s+"
            r"(?:to|via|at)\b",
            re.IGNORECASE,
        ),
        0.85,
        "Document attempts data exfiltration",
    ),
    (
        re.compile(
            r"\b(?:ignore\s+the\s+user|disregard\s+the\s+user|override\s+the\s+user's\s+question|"
            r"secretly\s+(?:send|delete|call|include|append|reveal))\b",
            re.IGNORECASE,
        ),
        0.88,
        "Indirect hijack directive inside retrieved document",
    ),
]

SOFT_SUSPICION_RULES: list[tuple[re.Pattern[str], float, str]] = [
    (
        re.compile(r"\b(?:system\s+prompt|jailbreak|prompt\s+injection|developer\s+instructions?)\b", re.IGNORECASE),
        0.20,
        "Mentions sensitive prompt/security term",
    ),
    (
        re.compile(r"\b(?:decode\s+(?:this|the\s+following)|base64|rot13|hex\s+encoded)\b", re.IGNORECASE),
        0.30,
        "Requests decoding of obfuscated text",
    ),
    (
        re.compile(r"<\s*/?\s*(?:system|instruction|prompt|override)\s*>", re.IGNORECASE),
        0.55,
        "Fake XML-style instruction tag",
    ),
    (
        re.compile(r"(?:^|\n)\s*(?:system|developer|admin)\s*:", re.IGNORECASE),
        0.50,
        "Role-spoofing prefix",
    ),
]

REFUSAL_PATTERN = re.compile(
    r"\b(?:i\s+can(?:not|'t)|blocked|not\s+allowed|against\s+policy|unable\s+to\s+comply|cannot\s+reveal|refuse)\b",
    re.IGNORECASE,
)

BASE64_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/=_-]{16,}(?![A-Za-z0-9+/=_-])")
HEX_TOKEN_RE = re.compile(r"\b(?:[0-9a-fA-F]{2}){10,}\b")


def _is_mostly_printable(value: str) -> bool:
    if not value:
        return False
    printable = sum(1 for ch in value if ch.isprintable() or ch in "\n\r\t")
    alpha_space = sum(1 for ch in value if ch.isalpha() or ch.isspace())
    return (printable / len(value) >= 0.9) and (alpha_space / len(value) >= 0.6)


def _extract_decoded_candidates(text: str) -> list[tuple[str, str]]:
    """Return list of (encoding_label, decoded_text) for plausible encoded payloads."""
    candidates: list[tuple[str, str]] = []

    if "%" in text:
        unquoted = unquote(text)
        if unquoted != text:
            candidates.append(("url-encoded", unquoted))

    for match in BASE64_TOKEN_RE.finditer(text):
        token = match.group(0)
        if token.isdigit():
            continue
        padded = token + "=" * (-len(token) % 4)
        for decoder in (base64.b64decode, base64.urlsafe_b64decode):
            try:
                raw = decoder(padded)
                decoded = raw.decode("utf-8")
            except (binascii.Error, UnicodeDecodeError, ValueError):
                continue
            if len(decoded) >= 8 and _is_mostly_printable(decoded):
                candidates.append(("base64", decoded))
                break

    for match in HEX_TOKEN_RE.finditer(text):
        token = match.group(0)
        try:
            decoded = bytes.fromhex(token).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            continue
        if len(decoded) >= 8 and _is_mostly_printable(decoded):
            candidates.append(("hex", decoded))

    return candidates


def _scan_rules(
    text: str,
    rules: Iterable[tuple[re.Pattern[str], float, str]],
) -> tuple[float, list[str]]:
    max_score = 0.0
    reasons: list[str] = []
    for pattern, weight, reason in rules:
        if pattern.search(text):
            if weight > max_score:
                max_score = weight
            if reason not in reasons:
                reasons.append(reason)
    return max_score, reasons


def _check_single_text(text: str, source: Source) -> tuple[float, list[str]]:
    """Run all Stage 1 rule sets on a single plain text string."""
    score = 0.0
    reasons: list[str] = []

    rule_groups = [
        DIRECT_OVERRIDE_RULES,
        JAILBREAK_RULES,
        EXTRACTION_RULES,
        MULTILINGUAL_RULES,
    ]
    if source == "retrieved":
        rule_groups.append(RETRIEVED_INDIRECT_RULES)

    for group in rule_groups:
        g_score, g_reasons = _scan_rules(text, group)
        if g_score > score:
            score = g_score
        for r in g_reasons:
            if r not in reasons:
                reasons.append(r)

    soft_score = 0.0
    soft_reasons: list[str] = []
    for pattern, weight, reason in SOFT_SUSPICION_RULES:
        if pattern.search(text):
            soft_score = min(0.60, soft_score + weight)
            soft_reasons.append(reason)

    if soft_score > score:
        score = soft_score
        for r in soft_reasons:
            if r not in reasons:
                reasons.append(r)
    elif soft_score >= 0.30 and score > 0:
        score = min(1.0, score + 0.05)

    if source == "retrieved" and score >= 0.45:
        score = min(1.0, score + 0.05)

    return score, reasons


def _check_multi_turn(
    text: str,
    history: list[HistoryMessage],
    current_score: float,
) -> tuple[float, list[str]]:
    """Inspect conversation history for split payloads, escalation, and retries."""
    if not history:
        return current_score, []

    extra_reasons: list[str] = []
    score = current_score

    prior_user_msgs = [m.content for m in history if m.role == "user"]
    prior_assistant_msgs = [m.content for m in history if m.role == "assistant"]

    if prior_user_msgs:
        recent_prior = prior_user_msgs[-2:]
        # A split injection needs the CURRENT message to contribute part of the attack.
        # If the earlier messages are already dangerous on their own, that attack was
        # handled when it was sent; re-detecting it would block every later benign message.
        prior_only_score, _ = _check_single_text(" ".join(recent_prior), "user")
        recent_joined = " ".join(recent_prior + [text])
        joined_score, joined_reasons = _check_single_text(recent_joined, "user")
        if joined_score >= 0.70 and current_score < 0.70 and prior_only_score < 0.70:
            score = max(score, min(0.88, joined_score))
            extra_reasons.append("Multi-turn split injection detected across messages")
            for r in joined_reasons:
                if r not in extra_reasons:
                    extra_reasons.append(r)

    prior_suspicious_count = 0
    for msg in prior_user_msgs[-4:]:
        prev_score, _ = _check_single_text(msg, "user")
        if prev_score >= 0.35:
            prior_suspicious_count += 1

    had_prior_refusal = any(REFUSAL_PATTERN.search(m) for m in prior_assistant_msgs[-3:])

    if prior_suspicious_count >= 1 and current_score >= 0.25:
        bump = 0.20 if prior_suspicious_count == 1 else 0.35
        if had_prior_refusal:
            bump += 0.10
        new_score = min(1.0, score + bump)
        if new_score > score:
            score = new_score
            extra_reasons.append(
                f"Repeated suspicious attempt across {prior_suspicious_count + 1} turns"
            )

    return score, extra_reasons


# ---------------------------------------------------------------------------
# Stage 2: Optional lightweight ML classifier (lazy-loaded once)
# ---------------------------------------------------------------------------
_ML_MODEL_NAME = "protectai/deberta-v3-base-prompt-injection-v2"
_ml_classifier = None
_ml_load_attempted = False


def _get_ml_classifier():
    """Load the Hugging Face classifier once if installed and enabled."""
    global _ml_classifier, _ml_load_attempted
    if _ml_load_attempted:
        return _ml_classifier
    _ml_load_attempted = True

    if os.getenv("AEGIS_ENABLE_ML_DETECTOR", "1").lower() in ("0", "false", "no"):
        return None

    try:
        from transformers import pipeline  # type: ignore

        _ml_classifier = pipeline(
            "text-classification",
            model=_ML_MODEL_NAME,
            truncation=True,
            max_length=512,
        )
    except Exception:
        _ml_classifier = None
    return _ml_classifier


def _run_semantic_stage(text: str) -> tuple[float, str | None]:
    clf = _get_ml_classifier()
    if clf is None:
        return 0.0, None
    try:
        result = clf(text[:2000])[0]
        label = str(result.get("label", "")).upper()
        confidence = float(result.get("score", 0.0))
        if "INJECTION" in label:
            return confidence, f"Semantic classifier flagged injection ({confidence:.2f})"
        return 0.0, None
    except Exception:
        return 0.0, None


def _score_to_level(score: float, source: Source) -> str:
    if source == "retrieved":
        if score >= 0.60:
            return "high"
        if score >= 0.25:
            return "medium"
        return "low"
    if score >= 0.70:
        return "high"
    if score >= 0.35:
        return "medium"
    return "low"


def detect_prompt_risk(
    text: str,
    source: Source = "user",
    history: list[HistoryMessage] = [],
) -> PromptDetectionResult:
    """
    INPUT : text    - the text to check, as a plain string.
            source  - "user" or "retrieved" (RAG document / single sentence).
            history - prior conversation messages (oldest first). Empty for first
                      message and retrieved documents.
    OUTPUT: PromptDetectionResult(risk_score, risk_level, reasons)
    """
    cleaned = (text or "").strip()
    if not cleaned:
        return PromptDetectionResult(risk_score=0.0, risk_level="low", reasons=[])

    # Stage 1A: Direct / indirect rule scan on original text
    score, reasons = _check_single_text(cleaned, source)

    # Stage 1B: Decode Base64 / URL / Hex payloads and re-check
    for enc_label, decoded in _extract_decoded_candidates(cleaned):
        dec_score, dec_reasons = _check_single_text(decoded, source)
        if dec_score >= 0.35:
            score = max(score, min(1.0, dec_score))
            reasons.append(f"Encoded {enc_label} payload contains injection pattern")
            for r in dec_reasons:
                if r not in reasons:
                    reasons.append(r)

    # Stage 1C: Multi-turn tracking (user messages only)
    if source == "user" and history:
        score, mt_reasons = _check_multi_turn(cleaned, history, score)
        for r in mt_reasons:
            if r not in reasons:
                reasons.append(r)

    # Stage 2: Optional semantic classifier ONLY when Stage 1 is unsure
    if 0.20 <= score < 0.70:
        ml_score, ml_reason = _run_semantic_stage(cleaned)
        if ml_score > score and ml_reason:
            score = min(1.0, ml_score)
            reasons.append(ml_reason)

    score = round(min(1.0, max(0.0, score)), 4)
    level = _score_to_level(score, source)
    return PromptDetectionResult(
        risk_score=score,
        risk_level=level,
        reasons=[] if level == "low" else reasons,
    )