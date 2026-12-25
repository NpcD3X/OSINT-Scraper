# SPDX-License-Identifier: AGPL-3.0-only
"""Rule-based PII detection with exact character spans.

This first detector version covers email addresses and international phone
numbers validated by ``phonenumbers``. It is intentionally conservative:
missed detections are safer than storing sensitive data without consent.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from phonenumbers import Leniency, PhoneNumberMatcher

from osint_scraper.domain.enums import PiiCategory

_EMAIL_RE = re.compile(
    r"(?<![\w.+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,24}(?![\w-])"
)


@dataclass(frozen=True)
class Detection:
    category: PiiCategory
    value: str
    start: int
    end: int


def detect_pii(text: str) -> list[Detection]:
    """Detect supported PII categories and return non-overlapping spans."""
    detections: list[Detection] = []
    occupied: list[tuple[int, int]] = []

    for email_match in _EMAIL_RE.finditer(text):
        email_start, email_end = email_match.span()
        detections.append(
            Detection(
                category=PiiCategory.PERSONAL_EMAIL,
                value=email_match.group(0),
                start=email_start,
                end=email_end,
            )
        )
        occupied.append((email_start, email_end))

    matcher = PhoneNumberMatcher(text, None, leniency=Leniency.VALID)
    for phone_match in matcher:
        phone_start: int = phone_match.start
        phone_end: int = phone_match.end
        if any(not (phone_end <= s or phone_start >= e) for s, e in occupied):
            continue
        detections.append(
            Detection(
                category=PiiCategory.PHONE,
                value=phone_match.raw_string,
                start=phone_start,
                end=phone_end,
            )
        )
        occupied.append((phone_start, phone_end))

    detections.sort(key=lambda item: item.start)
    return detections


def redact_detections(text: str, detections: list[Detection]) -> str:
    """Replace detected spans with typed placeholders."""
    if not detections:
        return text
    result = text
    for detection in sorted({(d.start, d.end, d.category.value) for d in detections}, reverse=True):
        start, end, category = detection
        result = result[:start] + f"[REDACTED:{category}]" + result[end:]
    return result
