from devsecops_toolkit.reports.redaction import REDACTED, redact_text

SECRET = "super-secret-value-do-not-leak"


def test_redact_text_masks_password_assignments():
    text = f"PASSWORD={SECRET}"
    redacted = redact_text(text)
    assert SECRET not in redacted
    assert REDACTED in redacted
