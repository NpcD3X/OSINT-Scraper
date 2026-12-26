# SPDX-License-Identifier: AGPL-3.0-only
"""Build a consistent report view from stored session data."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from datetime import UTC, datetime

from osint_scraper.domain.enums import (
    SENSITIVE_LEAD_KINDS,
    SensitiveScope,
    Sensitivity,
    SessionStatus,
    SourceStatus,
    TargetKind,
)
from osint_scraper.domain.models import Target
from osint_scraper.errors import ReportError
from osint_scraper.identity.resolution import IdentityCluster, confirmed_clusters
from osint_scraper.storage.models import (
    AuditEventRow,
    ConsentRow,
    FindingRow,
    IdentityLinkRow,
    LeadRow,
    QueryRow,
    RemediationRow,
    SessionRow,
    SourceRow,
)
from osint_scraper.storage.repository import Storage
from osint_scraper.verification.assessment import (
    Contradiction,
    SourceReliability,
    assess_source_reliability,
    find_contradictions,
)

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
class QueryView:
    id: str
    query_text: str
    family: str
    status: str
    provider: str | None
    result_count: int
    error: str | None
    created_at: datetime | None
    finished_at: datetime | None
    redacted: bool = False


@dataclass(frozen=True)
class LeadView:
    id: str
    session_id: str
    source_id: str | None
    kind: str
    value_normalized: str
    value_display: str
    status: str
    reason: str | None
    created_at: datetime | None
    reviewed_at: datetime | None
    redacted: bool = False


@dataclass(frozen=True)
class CoverageSummary:
    queries_planned: int
    queries_run: int
    queries_failed: int
    search_hits: int
    sources_attempted: int
    sources_extracted: int
    sources_blocked_robots: int
    sources_blocked_policy: int
    sources_failed: int
    distinct_domains: int
    sources_duplicate: int = 0
    expansion_queries: int = 0
    expansion_rounds: int = 0
    leads_discovered: int = 0
    leads_used: int = 0
    source_status_counts: dict[str, int] = field(default_factory=dict)
    gaps: tuple[str, ...] = ()


@dataclass(frozen=True)
class ClaimVerificationSummary:
    total: int
    directly_supported: int
    single_source: int
    corroborated: int
    conflicting: int
    other: int
    unconfirmed_claim_ids: tuple[str, ...] = ()
    corroborated_claim_ids: tuple[str, ...] = ()
    conflicting_claim_ids: tuple[str, ...] = ()


@dataclass(frozen=True)
class PrivacyExposureSummary:
    sensitive_findings: int
    remediation_total: int
    remediation_by_status: dict[str, int] = field(default_factory=dict)
    remediation_by_exposure_type: dict[str, int] = field(default_factory=dict)
    open_items: int = 0
    verified_removed: int = 0
    unredacted_in_this_report: bool = False


@dataclass(frozen=True)
class MethodologyInfo:
    policy_profile: str
    sensitive_scope: str
    purpose: str
    relationship: str
    search_provider: str | None
    fallback_search_providers: tuple[str, ...]
    llm_provider: str | None
    claim_extraction_mode: str
    external_llm_sensitive_consent: bool
    concurrency: int
    retry_max_attempts: int
    extraction_fallback_min_chars: int | None
    pipeline_steps: tuple[str, ...]


@dataclass(frozen=True)
class ReportData:
    session: SessionRow
    consent: ConsentRow | None
    queries: list[QueryView]
    leads: list[LeadView]
    sources: list[SourceRow]
    findings: list[FindingView]
    identity_links: list[IdentityLinkRow]
    identity_clusters: list[IdentityCluster]
    source_reliability: dict[str, SourceReliability]
    contradictions: list[Contradiction]
    remediation_items: list[RemediationRow]
    include_sensitive: bool
    generated_at: datetime
    coverage: CoverageSummary
    claim_summary: ClaimVerificationSummary
    privacy_exposure: PrivacyExposureSummary
    methodology: MethodologyInfo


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


_CLAIM_METHODS = frozenset({"llm", "deterministic"})
_UNCONFIRMED_STATUSES = frozenset(
    {"single_source", "conflicting", "possible_match", "unverified"}
)
_SENSITIVE_LEVELS = frozenset({Sensitivity.PERSONAL.value, Sensitivity.RESTRICTED.value})


_SENSITIVE_EXPANSION_FAMILIES = frozenset({"expansion_email", "expansion_phone"})


def _query_view(row: QueryRow, *, include_sensitive: bool) -> QueryView:
    # Queries generated from sensitive (email/phone) leads can contain the raw
    # identifier. Exports stay redacted unless the full-scope session explicitly
    # requests --include-sensitive, mirroring finding redaction.
    redact = (
        not include_sensitive and row.family in _SENSITIVE_EXPANSION_FAMILIES
    )
    return QueryView(
        id=row.id,
        query_text=REDACTED_SENSITIVE if redact else row.query_text,
        family=row.family,
        status=row.status,
        provider=row.provider,
        result_count=row.result_count,
        error=row.error,
        created_at=row.created_at,
        finished_at=row.finished_at,
        redacted=redact,
    )


def _lead_view(row: LeadRow, *, include_sensitive: bool) -> LeadView:
    # Email/phone leads only exist in full scope; hide their values from default
    # exports and the redacted terminal view, like other sensitive findings.
    redact = not include_sensitive and row.kind in SENSITIVE_LEAD_KINDS
    return LeadView(
        id=row.id,
        session_id=row.session_id,
        source_id=row.source_id,
        kind=row.kind,
        value_normalized=REDACTED_SENSITIVE if redact else row.value_normalized,
        value_display=REDACTED_SENSITIVE if redact else row.value_display,
        status=row.status,
        reason=row.reason,
        created_at=row.created_at,
        reviewed_at=row.reviewed_at,
        redacted=redact,
    )


def _build_coverage(
    session: SessionRow, queries: list[QueryView], sources: list[SourceRow]
) -> CoverageSummary:
    summary = session.summary or {}
    status_counts = Counter(source.status for source in sources)
    blocked_robots = status_counts[SourceStatus.BLOCKED_ROBOTS.value]
    blocked_policy = status_counts[SourceStatus.BLOCKED_POLICY.value]
    failed = (
        status_counts[SourceStatus.FETCH_FAILED.value]
        + status_counts[SourceStatus.UNSUPPORTED.value]
        + status_counts[SourceStatus.EXTRACTION_FAILED.value]
    )
    extracted = status_counts[SourceStatus.EXTRACTED.value]
    queries_failed = sum(1 for query in queries if query.status == "failed")
    queries_run = int(summary.get("queries_run", len(queries)))
    queries_planned = int(summary.get("queries_planned", queries_run))
    search_hits = int(summary.get("search_hits", 0))
    domains = {source.domain for source in sources if source.status == SourceStatus.EXTRACTED.value and source.domain}

    gaps: list[str] = []
    if queries_run == 0:
        gaps.append("No queries were run (budget exhausted or no provider available).")
    elif queries_planned > queries_run:
        gaps.append(
            f"Only {queries_run} of {queries_planned} planned queries were executed; "
            "the remaining queries were skipped by a budget or earlier failure."
        )
    if queries_failed:
        gaps.append(f"{queries_failed} query(ies) failed; see the Queries table for errors.")
    if blocked_robots:
        gaps.append(
            f"{blocked_robots} source(s) were disallowed by robots.txt and were not fetched or "
            "sent to any fallback extractor."
        )
    if blocked_policy:
        gaps.append(
            f"{blocked_policy} source(s) were blocked by the URL/SSRF/content policy and were "
            "not fetched or sent to any fallback extractor."
        )
    if failed:
        gaps.append(f"{failed} source(s) could not be fetched, parsed or extracted.")
    if extracted == 0:
        gaps.append("No sources were successfully extracted in this session.")
    if summary.get("llm_pages_skipped_egress"):
        gaps.append(
            f"{summary['llm_pages_skipped_egress']} page(s) were skipped for the external LLM "
            "because full-scope text lacked external-AI egress consent."
        )
    if summary.get("llm_skipped_budget"):
        gaps.append(
            f"{summary['llm_skipped_budget']} page(s) were skipped for LLM claim extraction "
            "because the cost cap was reached."
        )
    if summary.get("llm_errors"):
        gaps.append(f"{summary['llm_errors']} LLM claim-extraction call(s) failed (non-fatal).")
    if session.status in {SessionStatus.PARTIAL.value, SessionStatus.FAILED.value} or summary.get(
        "hit_limit"
    ):
        gaps.append(
            f"Session status is '{session.status}': coverage is incomplete and may be limited "
            "by budget, policy blocking, provider errors or the time limit."
        )
    if session.error:
        gaps.append(f"Session error: {session.error}")
    return CoverageSummary(
        queries_planned=queries_planned,
        queries_run=queries_run,
        queries_failed=queries_failed,
        search_hits=search_hits,
        sources_attempted=len(sources),
        sources_extracted=extracted,
        sources_blocked_robots=blocked_robots,
        sources_blocked_policy=blocked_policy,
        sources_failed=failed,
        distinct_domains=len(domains),
        sources_duplicate=status_counts[SourceStatus.DUPLICATE.value],
        expansion_queries=int(summary.get("expansion_queries_run", 0)),
        expansion_rounds=int(summary.get("expansion_rounds_run", 0)),
        leads_discovered=int(summary.get("leads_discovered", 0)),
        leads_used=int(summary.get("leads_used", 0)),
        source_status_counts=dict(sorted(status_counts.items())),
        gaps=tuple(gaps),
    )


def _build_claim_summary(findings: list[FindingView]) -> ClaimVerificationSummary:
    claims = [
        finding
        for finding in findings
        if finding.claim_predicate is not None or finding.extraction_method in _CLAIM_METHODS
    ]
    counts = Counter(finding.verification_status for finding in claims)
    known = {"directly_supported", "single_source", "corroborated", "conflicting"}
    other = sum(count for status, count in counts.items() if status not in known)
    return ClaimVerificationSummary(
        total=len(claims),
        directly_supported=counts["directly_supported"],
        single_source=counts["single_source"],
        corroborated=counts["corroborated"],
        conflicting=counts["conflicting"],
        other=other,
        unconfirmed_claim_ids=tuple(
            finding.id for finding in claims if finding.verification_status in _UNCONFIRMED_STATUSES
        ),
        corroborated_claim_ids=tuple(
            finding.id for finding in claims if finding.verification_status == "corroborated"
        ),
        conflicting_claim_ids=tuple(
            finding.id for finding in claims if finding.verification_status == "conflicting"
        ),
    )


def _build_privacy_exposure(
    findings: list[FindingView],
    remediation_items: list[RemediationRow],
    *,
    include_sensitive: bool,
) -> PrivacyExposureSummary:
    sensitive_findings = sum(1 for f in findings if f.sensitivity in _SENSITIVE_LEVELS)
    by_status = Counter(item.status for item in remediation_items)
    by_exposure = Counter(item.exposure_type for item in remediation_items)
    verified_removed = by_status.get("verified_removed", 0)
    return PrivacyExposureSummary(
        sensitive_findings=sensitive_findings,
        remediation_total=len(remediation_items),
        remediation_by_status=dict(sorted(by_status.items())),
        remediation_by_exposure_type=dict(sorted(by_exposure.items())),
        open_items=len(remediation_items) - verified_removed,
        verified_removed=verified_removed,
        unredacted_in_this_report=include_sensitive,
    )


def _build_methodology(
    session: SessionRow,
    consent: ConsentRow | None,
    audit_events: list[AuditEventRow],
) -> MethodologyInfo:
    config = session.config_snapshot or {}
    research = config.get("research", {}) if isinstance(config, dict) else {}
    retry = research.get("retry", {}) if isinstance(research, dict) else {}
    started = next(
        (event for event in audit_events if event.event == "session_started"), None
    )
    fallbacks: list[str] = []
    if started is not None and isinstance(started.details, dict):
        raw_fallbacks = started.details.get("fallback_search_providers")
        if isinstance(raw_fallbacks, list):
            fallbacks = [str(name) for name in raw_fallbacks]
    min_chars = research.get("extraction_fallback_min_chars") if isinstance(research, dict) else None
    return MethodologyInfo(
        policy_profile=consent.policy_profile if consent is not None else "strict",
        sensitive_scope=session.sensitive_scope,
        purpose=session.purpose,
        relationship=session.relationship,
        search_provider=session.search_provider,
        fallback_search_providers=tuple(fallbacks),
        llm_provider=session.llm_provider,
        claim_extraction_mode="llm" if session.llm_provider else "deterministic",
        external_llm_sensitive_consent=bool(consent.external_llm_sensitive) if consent else False,
        concurrency=int(research.get("concurrency", 1)) if isinstance(research, dict) else 1,
        retry_max_attempts=int(retry.get("max_attempts", 1)) if isinstance(retry, dict) else 1,
        extraction_fallback_min_chars=(
            int(min_chars) if isinstance(min_chars, int) and not isinstance(min_chars, bool) else None
        ),
        pipeline_steps=(
            "query_planning",
            "search_with_retry_and_fallback",
            "policy_bound_fetch_and_extraction",
            "sensitive_detection_and_credential_redaction",
            "evidence_storage",
            "claim_extraction_and_exact_quote_verification",
            "identity_link_proposal",
            "cross_source_verification",
            "remediation_item_generation",
            "reporting",
        ),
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
    raw_findings = storage.list_findings(session_id)
    findings = [
        _finding_view(row, include_sensitive=can_include) for row in raw_findings
    ]
    sources = storage.list_sources(session_id)
    identity_links = storage.list_identity_links(session_id)
    target = Target(
        kind=TargetKind(session.target_kind),
        value=session.target_value,
        context=session.target_context,
    )
    source_reliability = {
        source.id: assess_source_reliability(source, target) for source in sources
    }
    contradictions = find_contradictions(raw_findings, sources)
    queries = [
        _query_view(row, include_sensitive=can_include)
        for row in storage.list_queries(session_id)
    ]
    leads = [
        _lead_view(row, include_sensitive=can_include)
        for row in storage.list_leads(session_id)
    ]
    remediation_items = storage.list_remediation_items(session_id)
    consent = storage.get_consent(session_id)
    audit_events = storage.list_audit_events(session_id)
    return ReportData(
        session=session,
        consent=consent,
        queries=queries,
        leads=leads,
        sources=sources,
        findings=findings,
        identity_links=identity_links,
        identity_clusters=confirmed_clusters(sources, identity_links),
        source_reliability=source_reliability,
        contradictions=contradictions,
        remediation_items=remediation_items,
        include_sensitive=can_include,
        generated_at=datetime.now(UTC),
        coverage=_build_coverage(session, queries, sources),
        claim_summary=_build_claim_summary(findings),
        privacy_exposure=_build_privacy_exposure(
            findings, remediation_items, include_sensitive=can_include
        ),
        methodology=_build_methodology(session, consent, audit_events),
    )
