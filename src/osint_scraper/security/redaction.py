# SPDX-License-Identifier: AGPL-3.0-only
"""Redaction of secrets in logs and other free text."""

from __future__ import annotations

import logging
import re
from collections.abc import Iterable

REDACTED = "[REDACTED]"

# Patterns catch common credential formats even when the literal value has not
# been registered with the redactor.
_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}"),
    re.compile(r"\b(?:sk|tvly|gho|ghp|ghs|ghr|or)-[A-Za-z0-9_-]{8,}\b"),
    re.compile(
        r"(?i)\b(?:api[_-]?key|token|secret|password)\b\s*[:=]\s*['\"]?[^\s'\",;]{6,}"
    ),
)


class SecretRedactor:
    """Replace known secret values and credential-like patterns with a marker."""

    def __init__(self, secrets: Iterable[str] = ()) -> None:
        self._values: set[str] = set()
        for value in secrets:
            self.add(value)

    def add(self, value: str | None) -> None:
        if value and len(value.strip()) >= 4:
            self._values.add(value.strip())

    def redact(self, text: str) -> str:
        if not text:
            return text
        result = text
        for value in sorted(self._values, key=len, reverse=True):
            result = result.replace(value, REDACTED)
        for pattern in _SECRET_PATTERNS:
            result = pattern.sub(REDACTED, result)
        return result


class RedactingFilter(logging.Filter):
    """Logging filter that redacts secrets from messages and args."""

    def __init__(self, redactor: SecretRedactor) -> None:
        super().__init__()
        self._redactor = redactor

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            message = record.getMessage()
        except Exception:  # pragma: no cover - malformed record guard
            message = str(record.msg)
        record.msg = self._redactor.redact(message)
        record.args = ()
        if record.exc_text:
            record.exc_text = self._redactor.redact(record.exc_text)
        return True
