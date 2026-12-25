# SPDX-License-Identifier: AGPL-3.0-only
from __future__ import annotations

from osint_scraper.content.detectors.pii import (
    detect_credentials,
    detect_pii,
    overlapping_credential_spans,
    redact_detections,
    redact_text,
)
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


PROFILE_TEXT = (
    "Jane Doe\n"
    "Date of birth: 12 March 1990\n"
    "DOB: 1985-07-04\n"
    "Address: 123 Main Street, Springfield, IL 62704\n"
    "SSN: 123-45-6789\n"
    "Passport Number: A1234567\n"
    "Tax identification number: 98-7654321\n"
    "She was born in London and published on 3 May 2021.\n"
    "Address: not a real street\n"
    "DOB: 31 February 1990\n"
)


def test_detects_labeled_dob_address_and_identifiers() -> None:
    detections = detect_pii(PROFILE_TEXT)
    by_category: dict[PiiCategory, list] = {}
    for detection in detections:
        by_category.setdefault(detection.category, []).append(detection)
        assert PROFILE_TEXT[detection.start : detection.end] == detection.value
    assert [d.value for d in by_category[PiiCategory.DATE_OF_BIRTH]] == [
        "12 March 1990",
        "1985-07-04",
    ]
    assert [d.value for d in by_category[PiiCategory.POSTAL_ADDRESS]] == [
        "123 Main Street, Springfield, IL 62704"
    ]
    assert [d.value for d in by_category[PiiCategory.NATIONAL_ID]] == [
        "123-45-6789",
        "A1234567",
        "98-7654321",
    ]
    # "born in London", "published on 3 May 2021", an invalid date and a digit-free
    # "address" are not treated as PII.
    assert [d.start for d in detections] == sorted(d.start for d in detections)


def test_unlabeled_dates_and_numbers_are_not_pii() -> None:
    text = (
        "The meeting is on 2025-12-25 at 10:00. Order 123456789 was shipped to "
        "the registered office. He was born in 1980. Identity is discussed."
    )
    detections = detect_pii(text)
    assert [d.category for d in detections] == []


def test_detects_credential_spans_without_exposing_values() -> None:
    secrets = [
        "SuperSecret!42",
        "AKIAABCDEFGHIJKLMNOP",
        "ghp_1234567890abcdefghijklmnop",
        "sk-1234567890abcdefghijklmnop",
        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
        "abcd1234efgh",
        "-----BEGIN PRIVATE KEY-----\nabcdef123456\n-----END PRIVATE KEY-----",
    ]
    text = (
        f"password: {secrets[0]}\n"
        f"aws id {secrets[1]}\n"
        f"token {secrets[2]}\n"
        f"key {secrets[3]}\n"
        f"jwt {secrets[4]}\n"
        f'api_key = "{secrets[5]}"\n'
        f"{secrets[6]}\n"
    )
    spans = detect_credentials(text)
    assert len(spans) == len(secrets)
    assert all(span.kind and span.start < span.end for span in spans)
    redacted = redact_text(text, [], spans)
    for secret in secrets:
        assert secret not in redacted
        assert secret not in repr(spans)
    assert "[REDACTED:credential]" in redacted
    # Benign "password: required" style prose is not a credential.
    assert detect_credentials("password: required by policy") == []


def test_credential_spans_take_precedence_over_pii_detections() -> None:
    text = "password: alice@example.com"
    spans = detect_credentials(text)
    assert len(spans) == 1
    detections = overlapping_credential_spans(detect_pii(text), spans)
    assert detections == []
    redacted = redact_text(text, detections, spans)
    assert redacted == "password: [REDACTED:credential]"
    assert "alice@example.com" not in redacted
