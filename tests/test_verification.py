# SPDX-License-Identifier: AGPL-3.0-only
from __future__ import annotations

from datetime import UTC, datetime

from osint_scraper.config.settings import AppConfig
from osint_scraper.domain.enums import (
    Depth,
    ResearchPurpose,
    SubjectRelationship,
    TargetKind,
)
from osint_scraper.domain.models import SessionRequest, Target
from osint_scraper.engine.runner import ResearchRunner
from osint_scraper.providers.base import SearchHit
from osint_scraper.providers.extract.http import DirectHttpExtractor
from osint_scraper.providers.search.mock import MockSearchProvider
from osint_scraper.reporting.builder import build_report
from osint_scraper.reporting.jsonfmt import render_json
from osint_scraper.reporting.markdown import render_markdown
from osint_scraper.storage.blobs import BlobStore
from osint_scraper.storage.models import FindingRow, SourceRow
from osint_scraper.storage.repository import Storage
from osint_scraper.verification.assessment import (
    assess_claim_statuses,
    assess_source_reliability,
    find_contradictions,
)
from tests.helpers import make_transport, resolver_for


def _source(source_id: str, domain: str) -> SourceRow:
    return SourceRow(
        id=source_id,
        session_id="ses_test",
        url=f"https://{domain}/page",
        canonical_url=f"https://{domain}/page",
        domain=domain,
        status="extracted",
    )


def _claim(
    finding_id: str,
    source_id: str,
    *,
    subject: str = "Alice Example",
    predicate: str = "works at",
    obj: str = "Example Corp",
    method: str = "deterministic",
) -> FindingRow:
    return FindingRow(
        id=finding_id,
        session_id="ses_test",
        source_id=source_id,
        category="employment",
        sensitivity="professional",
        text=f"{subject} — {predicate} — {obj}",
        evidence_quote="quote",
        confidence=0.7,
        verification_status="directly_supported",
        extraction_method=method,
        claim_subject=subject,
        claim_predicate=predicate,
        claim_object=obj,
        created_at=datetime(2026, 12, 25, tzinfo=UTC),
    )


def test_source_reliability_tiers() -> None:
    person = Target(kind=TargetKind.PERSON, value="Alice Example")
    domain_target = Target(kind=TargetKind.DOMAIN, value="example.com")
    email_target = Target(kind=TargetKind.EMAIL, value="alice@example.com")

    primary = assess_source_reliability(_source("s1", "example.com"), domain_target)
    assert primary.tier == "primary"
    assert "target's own domain" in primary.rationale
    assert assess_source_reliability(_source("s2", "example.com"), email_target).tier == "primary"

    official = assess_source_reliability(_source("s3", "irs.gov"), person)
    assert official.tier == "official"
    assert "government" in official.rationale
    assert assess_source_reliability(_source("s4", "gov.uk"), person).tier == "official"

    social = assess_source_reliability(_source("s5", "linkedin.com"), person)
    assert social.tier == "social_or_directory"
    assert "linkedin.com" in social.rationale

    unknown = assess_source_reliability(_source("s6", "example.org"), person)
    assert unknown.tier == "unclassified"
    assert "heuristic only" in unknown.rationale
    assert unknown.as_dict()["tier"] == "unclassified"


def test_claim_statuses_corroborated_conflicting_and_single_source() -> None:
    sources = [_source("s1", "alpha.com"), _source("s2", "beta.org"), _source("s3", "gamma.net")]
    findings = [
        _claim("f1", "s1"),  # works at Example Corp
        _claim("f2", "s2"),  # same claim on an independent domain -> corroborated
        _claim("f3", "s1", predicate="is", obj="CEO at Example Corp", method="llm"),
        _claim("f4", "s2", predicate="is", obj="CTO at Example Corp", method="llm"),
        _claim("f5", "s1", predicate="joined", obj="Example Corp in 2021"),
        FindingRow(
            id="f6",
            session_id="ses_test",
            source_id="s1",
            category="sensitive_personal",
            sensitivity="restricted",
            text="alice@example.com",
            verification_status="directly_supported",
            extraction_method="sensitive_detector",
        ),
    ]
    statuses = assess_claim_statuses(findings, sources)
    assert statuses == {
        "f1": "corroborated",
        "f2": "corroborated",
        "f3": "conflicting",
        "f4": "conflicting",
        "f5": "single_source",
    }
    assert "f6" not in statuses

    contradictions = find_contradictions(findings, sources)
    assert len(contradictions) == 1
    contradiction = contradictions[0]
    assert contradiction.subject == "Alice Example"
    assert contradiction.predicate == "is"
    assert set(contradiction.objects) == {"CEO at Example Corp", "CTO at Example Corp"}
    assert set(contradiction.finding_ids) == {"f3", "f4"}
    assert set(contradiction.source_ids) == {"s1", "s2"}
    payload = contradiction.as_dict()
    assert payload["predicate"] == "is"
    assert len(payload["objects"]) == 2  # type: ignore[arg-type]


def test_multi_valued_event_claims_do_not_conflict() -> None:
    sources = [_source("s1", "alpha.com"), _source("s2", "beta.org"), _source("s3", "gamma.net")]
    findings = [
        _claim("f1", "s1", predicate="announced", obj="layoffs in 2024", method="deterministic"),
        _claim("f2", "s2", predicate="announced", obj="a new product", method="deterministic"),
        _claim("f3", "s3", predicate="announced", obj="layoffs in 2024", method="deterministic"),
        _claim("f4", "s1", predicate="works at", obj="Example Corp"),
        _claim("f5", "s2", predicate="works at", obj="Other Org"),
    ]
    statuses = assess_claim_statuses(findings, sources)
    # Same announcement on two independent domains is corroborated; the
    # different announcement is single-source, not a contradiction.
    assert statuses["f1"] == "corroborated"
    assert statuses["f3"] == "corroborated"
    assert statuses["f2"] == "single_source"
    assert statuses["f4"] == "single_source"
    assert statuses["f5"] == "single_source"
    assert "conflicting" not in statuses.values()
    assert find_contradictions(findings, sources) == []


def test_functional_predicate_still_conflicts() -> None:
    sources = [_source("s1", "alpha.com"), _source("s2", "beta.org")]
    findings = [
        _claim("f1", "s1", predicate="founded in", obj="1998"),
        _claim("f2", "s2", predicate="founded in", obj="2005"),
    ]
    statuses = assess_claim_statuses(findings, sources)
    assert statuses == {"f1": "conflicting", "f2": "conflicting"}
    contradictions = find_contradictions(findings, sources)
    assert len(contradictions) == 1
    assert set(contradictions[0].objects) == {"1998", "2005"}


def test_same_domain_duplicates_do_not_count_as_corroborated() -> None:
    sources = [_source("s1", "example.com"), _source("s2", "example.com")]
    findings = [_claim("f1", "s1"), _claim("f2", "s2")]
    statuses = assess_claim_statuses(findings, sources)
    assert statuses == {"f1": "single_source", "f2": "single_source"}
    assert find_contradictions(findings, sources) == []


def _config() -> AppConfig:
    config = AppConfig()
    config.research.http.per_host_delay_seconds = 0.0
    config.research.http.timeout_seconds = 2.0
    config.research.retry.max_attempts = 1
    config.research.concurrency = 2
    return config


async def test_runner_corroborates_and_flags_conflicting_claims(
    storage: Storage, blobs: BlobStore
) -> None:
    pages = {
        "https://alpha.com/p1": (
            "<html><head><title>Profile one</title></head><body><article>"
            "<h1>Profile one</h1><p>Alice Example works at Example Corp as a research lead. "
            "This page contains enough text for extraction.</p></article></body></html>"
        ),
        "https://beta.org/p2": (
            "<html><head><title>Profile two</title></head><body><article>"
            "<h1>Profile two</h1><p>Alice Example works at Example Corp in a senior role. "
            "This page contains enough text for extraction.</p></article></body></html>"
        ),
        "https://gamma.net/p3": (
            "<html><head><title>Profile three</title></head><body><article>"
            "<h1>Profile three</h1><p>Alice Example is the CEO of Example Corp today. "
            "This page contains enough text for extraction.</p></article></body></html>"
        ),
        "https://delta.io/p4": (
            "<html><head><title>Profile four</title></head><body><article>"
            "<h1>Profile four</h1><p>Alice Example is the CTO of Example Corp today. "
            "This page contains enough text for extraction.</p></article></body></html>"
        ),
    }
    transport, _calls = make_transport(
        {url: (200, "text/html", html) for url, html in pages.items()}
    )
    config = _config()
    extractor = DirectHttpExtractor(
        config.research.http, resolver=resolver_for(), transport=transport
    )
    hits = [SearchHit(title=f"Profile {i}", url=url) for i, url in enumerate(pages)]
    search = MockSearchProvider(
        responder=lambda query, max_results: hits if query == '"Alice Example"' else []
    )
    request = SessionRequest(
        target=Target(kind=TargetKind.PERSON, value="Alice Example"),
        purpose=ResearchPurpose.PERSONAL_AUDIT,
        relationship=SubjectRelationship.SELF,
        depth=Depth.QUICK,
        sensitive_consent=False,
    )
    runner = ResearchRunner(
        storage=storage,
        blobs=blobs,
        config=config,
        search_provider=search,
        extraction_provider=extractor,
    )
    summary = await runner.run(request)

    assert summary.sources_extracted == 4
    assert summary.claims_extracted == 4
    assert summary.corroborated_claims == 2
    assert summary.conflicting_claims == 2
    assert summary.single_source_claims == 0
    findings = storage.list_findings(summary.session_id)
    by_predicate: dict[str, list[FindingRow]] = {}
    for finding in findings:
        assert finding.extraction_method == "deterministic"
        by_predicate.setdefault(finding.claim_predicate or "", []).append(finding)
    assert all(f.verification_status == "corroborated" for f in by_predicate["works at"])
    assert all(f.verification_status == "conflicting" for f in by_predicate["is"])

    report = build_report(storage, summary.session_id)
    assert len(report.contradictions) == 1
    assert report.contradictions[0].predicate == "is"
    assert len(report.contradictions[0].objects) == 2
    markdown = render_markdown(report)
    assert "## Contradictions" in markdown
    assert "CEO at Example Corp" in markdown
    assert "CTO at Example Corp" in markdown
    assert "No contradictions detected" not in markdown
    payload_json = render_json(report)
    import json

    payload = json.loads(payload_json)
    assert payload["session"]["summary"]["corroborated_claims"] == 2
    assert payload["session"]["summary"]["conflicting_claims"] == 2
    assert len(payload["verification"]["contradictions"]) == 1
    assert payload["verification"]["contradictions"][0]["predicate"] == "is"
    assert {s["reliability"]["tier"] for s in payload["sources"]} == {"unclassified"}
