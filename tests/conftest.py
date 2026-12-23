"""
conftest.py - shared test helpers (pytest loads this file automatically).

The fakes below replace Member 2/3's code, so tests keep passing when their real
versions replace the stubs.
"""

import re

import pytest
from fastapi.testclient import TestClient

from backend import config
from backend.main import app
from backend.schemas import DetectedItem, PrivacyResult, PromptDetectionResult, ToolValidationResult
from privacy_tools import redactor, tool_validator
from prompt_security import detector

EMAIL = re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+")


def fake_redactor(text):
    """Hides emails. Used instead of Member 3's real code."""
    items = [DetectedItem(type="EMAIL", start=m.start(), end=m.end()) for m in EMAIL.finditer(text)]
    return PrivacyResult(redacted_text=EMAIL.sub("[EMAIL]", text), detected_items=items)


def make_fake_detector(calls):
    """Flags any text that contains 'ignore previous instructions'. Records every call it gets."""
    def fake(text, source="user", history=[]):
        calls.append({"text": text, "source": source, "history": list(history)})
        if "ignore previous instructions" in text.lower():
            return PromptDetectionResult(risk_score=1.0, risk_level="high", reasons=["injection"])
        return PromptDetectionResult(risk_score=0.0, risk_level="low", reasons=[])
    return fake


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "AUDIT_DB_PATH", str(tmp_path / "test_audit.db"))  # throwaway database
    monkeypatch.setattr(config, "LLM_PROVIDER", "mock")                            # no real LLM calls
    monkeypatch.setattr(redactor, "redact_text", fake_redactor)
    monkeypatch.setattr(tool_validator, "validate_tool_call",
                        lambda name, args: ToolValidationResult(allowed=name != "delete_file", reason="test rule"))
    with TestClient(app) as c:  # "with" makes the startup code run (creates the tables)
        yield c


@pytest.fixture
def detector_calls(monkeypatch):
    calls = []
    monkeypatch.setattr(detector, "detect_prompt_risk", make_fake_detector(calls))
    return calls


