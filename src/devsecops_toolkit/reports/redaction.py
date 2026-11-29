from __future__ import annotations

import json
import re
from typing import Any

REDACTED = "[REDACTED]"

# Dict keys whose *values* are treated as secrets. Exact normalized names only —
# do not match rule identifiers like "secret-detection-rule".
_SENSITIVE_KEY_NAMES = {
    "password",
    "passwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "access_key",
    "accesskey",
    "match",
    "snippet",
    "raw",
    "private_key",
    "privatekey",
    "client_secret",
    "clientsecret",
    "authorization",
}

_SENSITIVE_KEY_SUFFIXES = (
    "password",
    "passwd",
    "token",
    "apikey",
    "accesskey",
    "privatekey",
    "clientsecret",
)

# Assignment forms require a real ':' or '=' so identifiers like secret-detection-rule stay intact.
_ASSIGNMENT_PATTERN = re.compile(
    r"(?i)\b(password|passwd|secret|token|api[_-]?key|access[_-]?key)\b\s*[:=]\s*"
    r"(?:'([^']*)'|\"([^\"]*)\"|([^\s,;]+))"
)
# Also catch "password VALUE" / "Found password VALUE" without an operator.
_LOOSE_PASSWORD_PATTERN = re.compile(
    r"(?i)\b(password|passwd)\b\s+(?:'([^']*)'|\"([^\"]*)\"|([^\s,;]+))"
)

_SECRET_VALUE_PATTERNS = [
    re.compile(r"(?i)(AKIA[0-9A-Z]{16})"),
    re.compile(r"(?i)(gh[pousr]_[A-Za-z0-9_]{20,})"),
    re.compile(r"(?i)(xox[baprs]-[A-Za-z0-9-]{10,})"),
    re.compile(
        r"(-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)(.*?)(-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)",
        re.DOTALL,
    ),
]


def _is_sensitive_key(key: str) -> bool:
    normalized = re.sub(r"[^a-z0-9]", "", key.lower())
    if normalized in _SENSITIVE_KEY_NAMES:
        return True
    # fooPassword / apiToken — not bare words embedded in rule ids
    return any(normalized.endswith(suffix) for suffix in _SENSITIVE_KEY_SUFFIXES)


def _redact_assignment(match: re.Match[str]) -> str:
    key = match.group(1)
    if match.group(2) is not None:
        return f"{key}='{REDACTED}'"
    if match.group(3) is not None:
        return f'{key}="{REDACTED}"'
    return f"{key}={REDACTED}"


def _redact_loose_password(match: re.Match[str]) -> str:
    key = match.group(1)
    return f"{key}={REDACTED}"


def redact_text(value: str | None) -> str:
    if value is None:
        return ""
    text = _ASSIGNMENT_PATTERN.sub(_redact_assignment, value)
    text = _LOOSE_PASSWORD_PATTERN.sub(_redact_loose_password, text)
    for pattern in _SECRET_VALUE_PATTERNS:
        if "BEGIN" in pattern.pattern:
            text = pattern.sub(r"\1\n" + REDACTED + r"\n\3", text)
        else:
            text = pattern.sub(REDACTED, text)
    return text


def sanitize_data(value: Any, *, parent_key: str | None = None) -> Any:
    """Recursively redact sensitive keys/values before serialization.

    String fields that are identifiers (rule_id, title, package, path, …) still pass through
    redact_text, which only strips assignment-style secrets and known credential formats.
    """
    if isinstance(value, dict):
        cleaned: dict[str, Any] = {}
        for key, item in value.items():
            if _is_sensitive_key(str(key)):
                cleaned[key] = REDACTED
            else:
                cleaned[key] = sanitize_data(item, parent_key=str(key))
        return cleaned
    if isinstance(value, list):
        return [sanitize_data(item, parent_key=parent_key) for item in value]
    if isinstance(value, tuple):
        return [sanitize_data(item, parent_key=parent_key) for item in value]
    if isinstance(value, str):
        return redact_text(value)
    return value


def sanitize_json_text(text: str) -> str:
    stripped = text.strip()
    if not stripped:
        return text
    try:
        data = json.loads(stripped)
    except json.JSONDecodeError:
        return redact_text(text)
    return json.dumps(sanitize_data(data), indent=2, ensure_ascii=False)


def redact_finding_fields(data: dict[str, Any]) -> dict[str, Any]:
    return sanitize_data(data)


def markdown_cell(value: Any) -> str:
    """Sanitize and escape a value for Markdown table cells."""
    text = redact_text("" if value is None else str(value))
    return text.replace("|", "\\|").replace("\n", " ").replace("\r", "")


def assert_no_secret_value(text: str, forbidden_values: list[str]) -> None:
    for value in forbidden_values:
        if value and value in text:
            raise AssertionError("secret value leaked into published output")
