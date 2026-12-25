# SPDX-License-Identifier: AGPL-3.0-only
from __future__ import annotations

from osint_scraper.content.detectors.pii import detect_pii, redact_detections
from osint_scraper.domain.enums import PiiCategory

TEXT = "Contact Jane at jane.doe@example.com or +44 20 7946 0958, or jane@work.example.org."


def test_detects_emails_and_international_phone_with_spans() -> None:
    detections = detect_pii(TEXT)
    categories = [d.category for d in detections]
    assert categories.count(PiiCategory.PERSONAL_EMAIL) == 2
    assert categories.count(PiiCategory.PHONE) >= 1
    for detection in detections:
        assert TEXT[detection.start : detection.end] == detection.value
    assert [d.start for d in detections] == sorted(d.start for d in detections)


def test_redaction_replaces_all_spans() -> None:
    detections = detect_pii(TEXT)
    redacted = redact_detections(TEXT, detections)
    assert "jane.doe@example.com" not in redacted
    assert "jane@work.example.org" not in redacted
    assert "[REDACTED:personal_email]" in redacted
    assert "[REDACTED:phone]" in redacted
    assert redact_detections("no pii here", []) == "no pii here"


def test_no_false_positive_on_plain_text() -> None:
    assert detect_pii("The quick brown fox jumps over the lazy dog in 2025.") == []
