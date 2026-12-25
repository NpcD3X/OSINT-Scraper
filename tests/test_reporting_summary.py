# SPDX-License-Identifier: AGPL-3.0-only
from __future__ import annotations

import io
import json

from rich.console import Console

from osint_scraper.domain.enums import (
    Depth,
    FindingCategory,
    RemediationStatus,
    ResearchPurpose,
    SensitiveScope,
    Sensitivity,
    SessionStatus,
    SourceStatus,
    SubjectRelationship,
    TargetKind,
    VerificationStatus,
)
from osint_scraper.domain.models import utcnow
from osint_scraper.reporting.builder import build_report
from osint_scraper.reporting.jsonfmt import render_json
from osint_scraper.reporting.markdown import render_markdown
from osint_scraper.reporting.terminal import render_terminal
from osint_scraper.storage.models import (
    ConsentRow,
    FindingRow,
    QueryRow,
    RemediationRow,
    SessionRow,
    SourceRow,
)
from osint_scraper.storage.repository import Storage

SESSION_ID = "ses_summary"


def _seed_report_data(storage: Storage) -> None:
    storage.add_session(
        SessionRow(
            id=SESSION_ID,
            target_kind=TargetKind.PERSON.value,
            target_value="Alice Example",
            purpose=ResearchPurpose.PERSONAL_AUDIT.value,
            relationship=SubjectRelationship.SELF.value,
            depth=Depth.STANDARD.value,
            sensitive_consent=True,
            sensitive_scope=SensitiveScope.FULL.value,
            jurisdiction="GDPR",
            search_provider="tinysearch",
            llm_provider=None,
            status=SessionStatus.PARTIAL.value,
            config_snapshot={
                "research": {
                    "concurrency": 4,
                    "retry": {"max_attempts": 3},
                    "extraction_fallback_min_chars": 200,
                }
            },
            summary={
                "queries_planned": 4,
                "queries_run": 2,
                "queries_failed": 1,
                "search_hits": 3,
                "hit_limit": True,
                "llm_skipped_budget": 1,
                "llm_pages_skipped_egress": 2,
                "llm_errors": 1,
                "single_source_claims": 1,
                "corroborated_claims": 2,
                "conflicting_claims": 1,
            },
        )
    )
    storage.add_consent(
        ConsentRow(
            id="con_summary",
            session_id=SESSION_ID,
            sensitive_discovery=True,
            scope=SensitiveScope.FULL.value,
            external_llm_sensitive=False,
            jurisdiction="GDPR",
            policy_profile="strict",
        )
    )
    storage.add_audit_event(
        "session_started",
        session_id=SESSION_ID,
        details={
            "fallback_search_providers": ["tavily"],
            "search_provider": "tinysearch",
        },
    )
    storage.add_query(
        QueryRow(
            id="qry_ok",
            session_id=SESSION_ID,
            query_text='"Alice Example"',
            family="identity",
            status="done",
            provider="tinysearch",
            result_count=3,
        )
    )
    storage.add_query(
        QueryRow(
            id="qry_bad",
            session_id=SESSION_ID,
            query_text='"Alice Example" Example Corp',
            family="professional",
            status="failed",
            provider="tinysearch",
            error="HTTP 503",
        )
    )

    def add_source(source_id: str, domain: str, status: str) -> None:
        storage.add_source(
            SourceRow(
                id=source_id,
                session_id=SESSION_ID,
                url=f"https://{domain}/page",
                canonical_url=f"https://{domain}/page",
                domain=domain,
                status=status,
                fetched_at=utcnow(),
            )
        )

    add_source("src_a", "a.example", SourceStatus.EXTRACTED.value)
    add_source("src_b", "b.example", SourceStatus.EXTRACTED.value)
    add_source("src_robots", "robots.example", SourceStatus.BLOCKED_ROBOTS.value)
    add_source("src_policy", "policy.example", SourceStatus.BLOCKED_POLICY.value)
    add_source("src_failed", "failed.example", SourceStatus.FETCH_FAILED.value)
    add_source("src_unsupported", "pdf.example", SourceStatus.UNSUPPORTED.value)

    def add_claim(
        finding_id: str,
        source_id: str,
        verification: VerificationStatus,
        obj: str,
    ) -> None:
        storage.add_finding(
            FindingRow(
                id=finding_id,
                session_id=SESSION_ID,
                source_id=source_id,
                category=FindingCategory.EMPLOYMENT.value,
                sensitivity=Sensitivity.PROFESSIONAL.value,
                text=f"Alice Example works at {obj}",
                evidence_quote=f"Alice Example works at {obj}",
                confidence=0.8,
                verification_status=verification.value,
                extraction_method="deterministic",
                claim_subject="Alice Example",
                claim_predicate="works at",
                claim_object=obj,
            )
        )

    add_claim("fnd_corr_a", "src_a", VerificationStatus.CORROBORATED, "Example Corp")
    add_claim("fnd_corr_b", "src_b", VerificationStatus.CORROBORATED, "Example Corp")
    add_claim("fnd_single", "src_a", VerificationStatus.SINGLE_SOURCE, "Other Corp")
    add_claim("fnd_conflict", "src_b", VerificationStatus.CONFLICTING, "Third Corp")
    storage.add_finding(
        FindingRow(
            id="fnd_sensitive",
            session_id=SESSION_ID,
            source_id="src_a",
            category=FindingCategory.SENSITIVE_PERSONAL.value,
            sensitivity=Sensitivity.RESTRICTED.value,
            text="alice@example.com",
            evidence_quote="alice@example.com",
            confidence=1.0,
            verification_status=VerificationStatus.DIRECTLY_SUPPORTED.value,
            extraction_method="sensitive_detector",
        )
    )
    storage.add_finding(
        FindingRow(
            id="fnd_sensitive_b",
            session_id=SESSION_ID,
            source_id="src_b",
            category=FindingCategory.SENSITIVE_PERSONAL.value,
            sensitivity=Sensitivity.RESTRICTED.value,
            text="12 March 1990",
            evidence_quote="12 March 1990",
            confidence=1.0,
            verification_status=VerificationStatus.DIRECTLY_SUPPORTED.value,
            extraction_method="sensitive_detector",
        )
    )
    storage.add_remediation_item(
        RemediationRow(
            id="rem_open",
            session_id=SESSION_ID,
            finding_id="fnd_sensitive",
            source_id="src_a",
            exposure_type="email",
            status=RemediationStatus.IDENTIFIED.value,
        )
    )
    storage.add_remediation_item(
        RemediationRow(
            id="rem_done",
            session_id=SESSION_ID,
            finding_id="fnd_sensitive_b",
            source_id="src_b",
            exposure_type="personal_data",
            status=RemediationStatus.VERIFIED_REMOVED.value,
        )
    )


def test_report_exposes_methodology_coverage_claim_and_exposure_summaries(
    storage: Storage,
) -> None:
    _seed_report_data(storage)
    report = build_report(storage, SESSION_ID)

    coverage = report.coverage
    assert coverage.queries_planned == 4
    assert coverage.queries_run == 2
    assert coverage.queries_failed == 1
    assert coverage.search_hits == 3
    assert coverage.sources_attempted == 6
    assert coverage.sources_extracted == 2
    assert coverage.sources_blocked_robots == 1
    assert coverage.sources_blocked_policy == 1
    assert coverage.sources_failed == 2
    assert coverage.distinct_domains == 2
    assert coverage.source_status_counts == {
        "blocked_policy": 1,
        "blocked_robots": 1,
        "extracted": 2,
        "fetch_failed": 1,
        "unsupported": 1,
    }
    gaps = "\n".join(coverage.gaps)
    assert "Only 2 of 4 planned queries" in gaps
    assert "1 query(ies) failed" in gaps
    assert "disallowed by robots.txt" in gaps
    assert "blocked by the URL/SSRF/content policy" in gaps
    assert "2 source(s) could not be fetched" in gaps
    assert "skipped for the external LLM" in gaps
    assert "skipped for LLM claim extraction" in gaps
    assert "LLM claim-extraction call(s) failed" in gaps
    assert "Session status is 'partial'" in gaps

    claims = report.claim_summary
    assert claims.total == 4
    assert claims.corroborated == 2
    assert claims.single_source == 1
    assert claims.conflicting == 1
    assert claims.other == 0
    assert claims.unconfirmed_claim_ids == ("fnd_single", "fnd_conflict")
    assert claims.corroborated_claim_ids == ("fnd_corr_a", "fnd_corr_b")
    assert claims.conflicting_claim_ids == ("fnd_conflict",)

    exposure = report.privacy_exposure
    assert exposure.sensitive_findings == 2
    assert exposure.remediation_total == 2
    assert exposure.open_items == 1
    assert exposure.verified_removed == 1
    assert exposure.remediation_by_status == {
        "identified": 1,
        "verified_removed": 1,
    }
    assert exposure.remediation_by_exposure_type == {"email": 1, "personal_data": 1}
    assert exposure.unredacted_in_this_report is False

    methodology = report.methodology
    assert methodology.policy_profile == "strict"
    assert methodology.sensitive_scope == "full"
    assert methodology.search_provider == "tinysearch"
    assert methodology.fallback_search_providers == ("tavily",)
    assert methodology.llm_provider is None
    assert methodology.claim_extraction_mode == "deterministic"
    assert methodology.external_llm_sensitive_consent is False
    assert methodology.concurrency == 4
    assert methodology.retry_max_attempts == 3
    assert methodology.extraction_fallback_min_chars == 200
    assert methodology.pipeline_steps[0] == "query_planning"

    payload = json.loads(render_json(report))
    assert payload["schema_version"] == "report-v1"
    assert payload["coverage"]["sources_extracted"] == 2
    assert payload["coverage"]["gaps"] == list(coverage.gaps)
    assert payload["verification"]["claim_summary"]["total"] == 4
    assert payload["verification"]["claim_summary"]["unconfirmed_claim_ids"] == [
        "fnd_single",
        "fnd_conflict",
    ]
    assert payload["privacy_exposure"]["open_items"] == 1
    assert payload["privacy_exposure"]["verified_removed"] == 1
    assert payload["methodology"]["claim_extraction_mode"] == "deterministic"
    assert payload["methodology"]["fallback_search_providers"] == ["tavily"]
    assert "alice@example.com" not in json.dumps(
        {k: v for k, v in payload.items() if k != "methodology"}, default=str
    )

    markdown = render_markdown(report)
    assert "## Methodology" in markdown
    assert "## Coverage and gaps" in markdown
    assert "Coverage gaps and limitations" in markdown
    assert "## Claim verification summary" in markdown
    assert "Unconfirmed claims (not corroborated):** 2 of 4" in markdown
    assert "## Privacy exposure summary" in markdown
    assert "verified removed (recheck only) | 1" in markdown
    assert "alice@example.com" not in markdown
    assert "fnd_single" in markdown and "fnd_conflict" in markdown

    output = io.StringIO()
    render_terminal(report, console=Console(file=output, force_terminal=False, width=200))
    terminal_text = output.getvalue()
    for expected in (
        "Methodology",
        "Coverage and gaps",
        "Coverage gap:",
        "Claim verification summary",
        "Unconfirmed claims",
        "Privacy exposure summary",
    ):
        assert expected in terminal_text
    assert "alice@example.com" not in terminal_text


def test_report_with_no_gaps_or_claims_reports_clean_summaries(storage: Storage) -> None:
    storage.add_session(
        SessionRow(
            id="ses_clean",
            target_kind=TargetKind.DOMAIN.value,
            target_value="example.com",
            purpose=ResearchPurpose.PUBLIC_COMPANY_RESEARCH.value,
            relationship=SubjectRelationship.THIRD_PARTY.value,
            depth=Depth.QUICK.value,
            sensitive_consent=False,
            sensitive_scope=SensitiveScope.NONE.value,
            jurisdiction="GDPR",
            status=SessionStatus.COMPLETED.value,
            summary={"queries_planned": 1, "queries_run": 1, "search_hits": 1},
        )
    )
    storage.add_source(
        SourceRow(
            id="src_clean",
            session_id="ses_clean",
            url="https://example.com/",
            canonical_url="https://example.com/",
            domain="example.com",
            status=SourceStatus.EXTRACTED.value,
            fetched_at=utcnow(),
        )
    )
    report = build_report(storage, "ses_clean")
    assert report.coverage.gaps == ()
    assert report.coverage.distinct_domains == 1
    assert report.claim_summary.total == 0
    assert report.privacy_exposure.remediation_total == 0
    assert report.methodology.sensitive_scope == "none"
    markdown = render_markdown(report)
    assert "_No specific coverage gaps were recorded for this session._" in markdown
    assert "_No claim findings were extracted in this session._" in markdown
    assert "_No sensitive findings or remediation items were recorded in this session._" in markdown
    output = io.StringIO()
    render_terminal(report, console=Console(file=output, force_terminal=False, width=200))
    assert "No claim findings were extracted" in output.getvalue()


def test_methodology_reflects_llm_mode_and_egress_consent(storage: Storage) -> None:
    storage.add_session(
        SessionRow(
            id="ses_llm",
            target_kind=TargetKind.PERSON.value,
            target_value="Bob Example",
            purpose=ResearchPurpose.PERSONAL_AUDIT.value,
            relationship=SubjectRelationship.SELF.value,
            depth=Depth.QUICK.value,
            sensitive_consent=True,
            sensitive_scope=SensitiveScope.FULL.value,
            jurisdiction="GDPR",
            search_provider="tavily",
            llm_provider="openrouter",
            status=SessionStatus.COMPLETED.value,
        )
    )
    storage.add_consent(
        ConsentRow(
            id="con_llm",
            session_id="ses_llm",
            sensitive_discovery=True,
            scope=SensitiveScope.FULL.value,
            external_llm_sensitive=True,
            jurisdiction="GDPR",
            policy_profile="strict",
        )
    )
    methodology = build_report(storage, "ses_llm").methodology
    assert methodology.claim_extraction_mode == "llm"
    assert methodology.llm_provider == "openrouter"
    assert methodology.external_llm_sensitive_consent is True
    assert methodology.fallback_search_providers == ()
