from privacy_tools.redactor import redact_text


def test_more_secret_formats_are_redacted():
    for text in ["key gsk_" + "a1B2" * 8, "token ghp_" + "a" * 36, "my password is Hunter2x", "PAN abcde1234f",
                 "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc123def456"]:
        assert redact_text(text).detected_items, text
