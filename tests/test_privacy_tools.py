
from privacy_tools.redactor import redact_text
from privacy_tools.tool_validator import validate_tool_call


# REDACTOR TESTS

def test_email_redaction():
    result = redact_text("Contact: test@example.com")
    assert "[EMAIL]" in result.redacted_text


def test_phone_redaction():
    result = redact_text("Phone: +919876543210")
    assert "[PHONE]" in result.redacted_text


def test_pan_redaction():
    result = redact_text("PAN: ABCDE1234F")
    assert "[PAN]" in result.redacted_text


def test_aadhaar_redaction():
    result = redact_text("Aadhaar: 1234 5678 9012")
    assert "[AADHAAR]" in result.redacted_text


# TOOL VALIDATOR TESTS

def test_guest_weather_allowed():
    result = validate_tool_call("get_weather", {}, "guest")
    assert result.allowed is True


def test_guest_search_blocked():
    result = validate_tool_call("search_docs", {"query": "AI"}, "guest")
    assert result.allowed is False


def test_employee_search_allowed():
    result = validate_tool_call("search_docs", {"query": "AI security"}, "employee")
    assert result.allowed is True


def test_admin_email_allowed():
    result = validate_tool_call(
        "send_email", {"to": "test@acme-demo.com"}, "admin"
    )
    assert result.allowed is True


def test_wrong_email_domain_blocked():
    result = validate_tool_call(
        "send_email", {"to": "test@gmail.com"}, "admin"
    )
    assert result.allowed is False


def test_delete_file_blocked():
    result = validate_tool_call("delete_file", {}, "admin")
    assert result.allowed is False


def test_file_path_blocked():
    result = validate_tool_call(
        "search_docs",
        {"query": r"C:\Users\test\secret.txt"},
        "employee"
    )
    assert result.allowed is False


def test_unknown_tool_blocked():
    result = validate_tool_call("run_code", {}, "admin")
    assert result.allowed is False

def test_us_phone_redaction():
    result = redact_text("Phone: 555-123-4567")
    assert "[PHONE]" in result.redacted_text


def test_indian_phone_with_space_redaction():
    result = redact_text("Phone: +91 98765 43210")
    assert "[PHONE]" in result.redacted_text

def test_us_phone_with_brackets_redaction():
    result = redact_text("Phone: (555) 123-4567")
    assert "[PHONE]" in result.redacted_text
    assert "(555) 123-4567" not in result.redacted_text
