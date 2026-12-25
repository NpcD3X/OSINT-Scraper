# SPDX-License-Identifier: AGPL-3.0-only
"""Build a consistent report view from stored session data."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime

from osint_scraper.domain.enums import SensitiveScope, Sensitivity
from osint_scraper.errors import ReportError
from osint_scraper.storage.models import ConsentRow, FindingRow, QueryRow, SessionRow, SourceRow
from osint_scraper.storage.repository import Storage

REDACTED_SENSITIVE = "[REDACTED:sensitive]"


@dataclass(frozen=True)
class FindingView:
    id: str
    source_id: str | None
    category: str
    sensitivity: str
    text: str
    evidence_quote: str | None
    confidence: float
    verification_status: str
    extraction_method: str
    claim_subject: str | None
    claim_predicate: str | None
    claim_object: str | None
    evidence_span_start: int | None
    evidence_span_end: int | None
    redacted: bool


@dataclass(frozen=True)
class ReportData:
    session: SessionRow
    consent: ConsentRow | None
    queries: list[QueryRow]
    sources: list[SourceRow]
    findings: list[FindingView]
    include_sensitive: bool
    generated_at: datetime


def _finding_view(row: FindingRow, *, include_sensitive: bool) -> FindingView:
    is_sensitive = row.sensitivity in {
        Sensitivity.PERSONAL.value,
        Sensitivity.RESTRICTED.value,
    }
    redact = is_sensitive and not include_sensitive
    return FindingView(
        id=row.id,
        source_id=row.source_id,
        category=row.category,
        sensitivity=row.sensitivity,
        text=REDACTED_SENSITIVE if redact else row.text,
        evidence_quote=REDACTED_SENSITIVE if redact else row.evidence_quote,
        confidence=row.confidence,
        verification_status=row.verification_status,
        extraction_method=row.extraction_method,
        claim_subject=row.claim_subject,
        claim_predicate=row.claim_predicate,
        claim_object=row.claim_object,
        evidence_span_start=row.evidence_span_start,
        evidence_span_end=row.evidence_span_end,
        redacted=redact,
    )


def build_report(
    storage: Storage,
    session_id: str,
    *,
    include_sensitive: bool = False,
) -> ReportData:
    """Assemble a report view.

    Sensitive findings are redacted unless ``include_sensitive`` is true *and*
    the session itself had full sensitive scope. Exports should default to
    redacted; only explicit user action should pass ``include_sensitive=True``.
    """
    session = storage.get_session(session_id)
    if session is None:
        raise ReportError(f"No research session with id {session_id!r}.")
    can_include = (
        include_sensitive and session.sensitive_scope == SensitiveScope.FULL.value
    )
    findings = [
        _finding_view(row, include_sensitive=can_include)
        for row in storage.list_findings(session_id)
    ]
    return ReportData(
        session=session,
        consent=storage.get_consent(session_id),
        queries=storage.list_queries(session_id),
        sources=storage.list_sources(session_id),
        findings=findings,
        include_sensitive=can_include,
        generated_at=datetime.now(UTC),
    )
