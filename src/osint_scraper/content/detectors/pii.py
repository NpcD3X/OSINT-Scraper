# SPDX-License-Identifier: AGPL-3.0-only
"""Rule-based PII and credential detection with exact character spans.

Supported PII categories:

* personal email addresses (regex, conservative boundaries);
* international phone numbers validated by ``phonenumbers``;
* dates of birth explicitly introduced by a label (``date of birth``, ``DOB``,
  ``born on`` …), validated as calendar dates;
* postal addresses on a single line introduced by an explicit label
  (``Address:``, ``Postal address:`` …) containing a street number;
* national identifiers (national ID / identity number, SSN, passport, driver's
  licence, tax ID) introduced by an explicit label and containing digits.

Credential-like material (private key blocks, common token formats and
``password: …`` / ``api_key = …`` style assignments) is detected separately by
:func:`detect_credentials`, which returns spans **without keeping the values**.
Credentials are redacted before storage in every scope and never become
findings. Missing a detection is preferable to storing sensitive data without
consent, so every detector is deliberately label-gated and conservative.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import date

from phonenumbers import Leniency, PhoneNumberMatcher

from osint_scraper.domain.enums import PiiCategory

_EMAIL_RE = re.compile(
    r"(?<![\w.+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,24}(?![\w-])"
)

_MONTHS: dict[str, int] = {
    "jan": 1, "january": 1,
    "feb": 2, "february": 2,
    "mar": 3, "march": 3,
    "apr": 4, "april": 4,
    "may": 5,
    "jun": 6, "june": 6,
    "jul": 7, "july": 7,
    "aug": 8, "august": 8,
    "sep": 9, "sept": 9, "september": 9,
    "oct": 10, "october": 10,
    "nov": 11, "november": 11,
    "dec": 12, "december": 12,
}
_MONTH_ALT = "|".join(sorted(_MONTHS, key=len, reverse=True))
_CURRENT_YEAR = date.today().year

_DOB_LABEL_RE = re.compile(
    r"\b(?:date\s+of\s+birth|birth\s*date|d\.?\s*o\.?\s*b\.?|born(?:\s+on)?)\b\s*[:\-\u2013]?\s*",
    re.IGNORECASE,
)
_DOB_VALUE_RE = re.compile(
    rf"(?:"
    rf"\d{{4}}[-/.]\d{{1,2}}[-/.]\d{{1,2}}"
    rf"|\d{{1,2}}[-/.]\d{{1,2}}[-/.]\d{{2,4}}"
    rf"|\d{{1,2}}(?:st|nd|rd|th)?\s+(?:{_MONTH_ALT})\.?,?\s+\d{{4}}"
    rf"|(?:{_MONTH_ALT})\.?\s+\d{{1,2}}(?:st|nd|rd|th)?,?\s+\d{{4}}"
    rf")(?![\w-])",
    re.IGNORECASE,
)

_ADDRESS_LABEL_RE = re.compile(
    r"\b(?:postal\s+address|residential\s+address|home\s+address|mailing\s+address|"
    r"street\s+address|address)\b[ \t]*:[ \t]*",
    re.IGNORECASE,
)

_ID_LABEL_RE = re.compile(
    r"\b(?:national\s+id(?:entity)?(?:\s+number)?|identity\s+number|id\s+number|"
    r"ssn|social\s+security\s+number|passport(?:\s+(?:number|no\.?))?|"
    r"driver'?s?\s+licen[cs]e(?:\s+(?:number|no\.?))?|"
    r"tax\s+id(?:entification)?(?:\s+number)?|tin)\b\s*[:\-#]?\s*",
    re.IGNORECASE,
)
_ID_VALUE_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9\-/]{5,19}(?![\w-])")

_CREDENTIAL_ASSIGNMENT_RE = re.compile(
    r"\b(?:password|passwd|pwd|client[_-]?secret|api[_-]?key|apikey|"
    r"access[_-]?token|auth[_-]?token|refresh[_-]?token|private[_-]?key|secret)\b"
    r"\s*[:=]\s*(?:(\"|')([^\"'\n]{4,200})\1|([^\s\"'<>\[\]]{6,200}))",
    re.IGNORECASE,
)
_CREDENTIAL_TOKEN_RES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "private_key_block",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?"
            r"-----END [A-Z0-9 ]*PRIVATE KEY-----"
        ),
    ),
    ("aws_access_key_id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    (
        "github_token",
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
    ),
    ("api_secret_token", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("bearer_token", re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{20,}")),
    (
        "jwt",
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    ),
    (
        "url_credentials",
        re.compile(r"\b[a-z][a-z0-9+.-]*://[^/\s:@]+:[^/\s@]+@", re.IGNORECASE),
    ),
)


@dataclass(frozen=True)
class Detection:
    category: PiiCategory
    value: str
    start: int
    end: int


@dataclass(frozen=True)
class CredentialSpan:
    """A credential-like span. The secret value is intentionally never kept."""

    kind: str
    start: int
    end: int


def _overlaps(start: int, end: int, occupied: list[tuple[int, int]]) -> bool:
    return any(not (end <= s or start >= e) for s, e in occupied)


def _valid_date(day: int, month: int, year: int) -> bool:
    if not (1900 <= year <= _CURRENT_YEAR):
        return False
    try:
        date(year, month, day)
    except ValueError:
        return False
    return True


def _valid_dob_value(raw: str) -> bool:
    """Validate a matched date literal; returns True when it is a real date."""
    text = raw.strip().rstrip(".")
    iso = re.fullmatch(r"(\d{4})[-/.](\d{1,2})[-/.](\d{1,2})", text)
    if iso:
        return _valid_date(int(iso.group(3)), int(iso.group(2)), int(iso.group(1)))
    numeric = re.fullmatch(r"(\d{1,2})[-/.](\d{1,2})[-/.](\d{2,4})", text)
    if numeric:
        first, second, year_text = numeric.groups()
        year = int(year_text)
        if len(year_text) == 2:
            year += 1900 if year >= 30 else 2000
        if _valid_date(int(first), int(second), year):
            return True
        return _valid_date(int(second), int(first), year)
    day_first = re.fullmatch(
        r"(\d{1,2})(?:st|nd|rd|th)?\s+([A-Za-z]+)\.?,?\s+(\d{4})", text
    )
    if day_first:
        month = _MONTHS.get(day_first.group(2).lower())
        return month is not None and _valid_date(
            int(day_first.group(1)), month, int(day_first.group(3))
        )
    month_first = re.fullmatch(
        r"([A-Za-z]+)\.?\s+(\d{1,2})(?:st|nd|rd|th)?,?\s+(\d{4})", text
    )
    if month_first:
        month = _MONTHS.get(month_first.group(1).lower())
        return month is not None and _valid_date(
            int(month_first.group(2)), month, int(month_first.group(3))
        )
    return False


def _looks_secret_like(value: str) -> bool:
    if len(value) < 6:
        return False
    has_digit = any(ch.isdigit() for ch in value)
    has_symbol = any(not ch.isalnum() for ch in value)
    mixed_case = any(ch.islower() for ch in value) and any(ch.isupper() for ch in value)
    return has_digit or has_symbol or mixed_case


def detect_credentials(text: str) -> list[CredentialSpan]:
    """Detect credential-like spans without retaining their values."""
    spans: list[CredentialSpan] = []
    occupied: list[tuple[int, int]] = []

    def add(kind: str, start: int, end: int) -> None:
        if start >= end or _overlaps(start, end, occupied):
            return
        spans.append(CredentialSpan(kind=kind, start=start, end=end))
        occupied.append((start, end))

    for kind, pattern in _CREDENTIAL_TOKEN_RES:
        for match in pattern.finditer(text):
            add(kind, match.start(), match.end())

    for match in _CREDENTIAL_ASSIGNMENT_RE.finditer(text):
        if match.group(2) is not None:
            value = match.group(2)
            quoted = True
        else:
            value = match.group(3) or ""
            quoted = False
        if not quoted and not _looks_secret_like(value):
            continue
        outcome = match.group(3) if match.group(3) is not None else match.group(2)
        if outcome is None:
            continue
        value_start = match.start(3) if match.group(3) is not None else match.start(2)
        add("credential_assignment", value_start, value_start + len(outcome))

    spans.sort(key=lambda item: (item.start, item.end))
    return spans


def detect_pii(text: str) -> list[Detection]:
    """Detect supported PII categories and return non-overlapping spans."""
    detections: list[Detection] = []
    occupied: list[tuple[int, int]] = []

    def add(category: PiiCategory, value: str, start: int, end: int) -> None:
        if _overlaps(start, end, occupied):
            return
        detections.append(Detection(category=category, value=value, start=start, end=end))
        occupied.append((start, end))

    for email_match in _EMAIL_RE.finditer(text):
        add(
            PiiCategory.PERSONAL_EMAIL,
            email_match.group(0),
            email_match.start(),
            email_match.end(),
        )

    for label_match in _DOB_LABEL_RE.finditer(text):
        value_match = _DOB_VALUE_RE.match(text, label_match.end())
        if value_match is None:
            continue
        raw = value_match.group(0)
        if not _valid_dob_value(raw):
            continue
        value = raw.rstrip(".")
        add(PiiCategory.DATE_OF_BIRTH, value, value_match.start(), value_match.start() + len(value))

    for label_match in _ADDRESS_LABEL_RE.finditer(text):
        line_end = text.find("\n", label_match.end())
        if line_end == -1:
            line_end = len(text)
        segment = text[label_match.end() : line_end]
        # Stop at an obvious sentence/template boundary, keep commas and unit markers.
        segment = segment.split("  ", 1)[0][:160]
        value = segment.strip().rstrip(".;|")
        if len(value) < 8 or not any(ch.isdigit() for ch in value[:60]):
            continue
        if not any(ch.isalpha() for ch in value):
            continue
        start = text.find(value, label_match.end(), line_end)
        if start == -1:
            start = label_match.end()
        add(PiiCategory.POSTAL_ADDRESS, value, start, start + len(value))

    for label_match in _ID_LABEL_RE.finditer(text):
        value_match = _ID_VALUE_RE.match(text, label_match.end())
        if value_match is None and label_match.end() < len(text):
            # Allow one separator/space between label and value.
            offset = label_match.end()
            while offset < len(text) and text[offset] in " \t":
                offset += 1
            value_match = _ID_VALUE_RE.match(text, offset)
        if value_match is None:
            continue
        raw = value_match.group(0)
        if sum(ch.isdigit() for ch in raw) < 4:
            continue
        add(PiiCategory.NATIONAL_ID, raw, value_match.start(), value_match.end())

    matcher = PhoneNumberMatcher(text, None, leniency=Leniency.VALID)
    for phone_match in matcher:
        add(
            PiiCategory.PHONE,
            phone_match.raw_string,
            phone_match.start,
            phone_match.end,
        )

    detections.sort(key=lambda item: item.start)
    return detections


def overlapping_credential_spans(
    detections: list[Detection], credential_spans: list[CredentialSpan]
) -> list[Detection]:
    """Drop PII detections that fall inside a credential span (credentials win)."""
    if not credential_spans:
        return detections
    return [
        detection
        for detection in detections
        if not _overlaps(
            detection.start,
            detection.end,
            [(span.start, span.end) for span in credential_spans],
        )
    ]


def redact_text(
    text: str,
    detections: list[Detection],
    credential_spans: list[CredentialSpan] | None = None,
) -> str:
    """Replace PII and credential spans with typed placeholders."""
    replacements: dict[tuple[int, int], str] = {
        (d.start, d.end): f"[REDACTED:{d.category.value}]" for d in detections
    }
    for span in credential_spans or []:
        replacements[(span.start, span.end)] = "[REDACTED:credential]"
    if not replacements:
        return text
    result = text
    for (start, end), placeholder in sorted(
        replacements.items(), key=lambda item: (item[0][0], item[0][1]), reverse=True
    ):
        result = result[:start] + placeholder + result[end:]
    return result


def redact_detections(text: str, detections: list[Detection]) -> str:
    """Replace detected PII spans with typed placeholders."""
    return redact_text(text, detections)
