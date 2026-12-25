# SPDX-License-Identifier: AGPL-3.0-only
from __future__ import annotations

import io
import json

from rich.console import Console

from osint_scraper.config.settings import AppConfig
from osint_scraper.domain.enums import (
    Depth,
    ResearchPurpose,
    SessionStatus,
    SubjectRelationship,
    TargetKind,
)
from osint_scraper.domain.models import SessionRequest, Target, utcnow
from osint_scraper.engine.runner import ResearchRunner
from osint_scraper.providers.base import SearchHit
from osint_scraper.providers.extract.http import DirectHttpExtractor
from osint_scraper.providers.search.mock import MockSearchProvider
from osint_scraper.reporting.builder import build_report
from osint_scraper.reporting.jsonfmt import render_json
from osint_scraper.reporting.markdown import render_markdown
from osint_scraper.reporting.terminal import render_terminal
from osint_scraper.storage.blobs import BlobStore
from osint_scraper.storage.repository import Storage
from tests.helpers import make_transport, resolver_for

PAGE_ONE = (
    "<html><head><title>Alice Example | Example Corp</title>"
    '<meta name="author" content="Alice Example"></head><body><article>'
    "<h1>Alice Example</h1><p>Alice Example works at Example Corp as a research lead. "
    "She leads privacy work and public publications.</p></article></body></html>"
)
PAGE_TWO = (
    "<html><head><title>Alice Example - Profile</title>"
    '<meta name="author" content="Alice Example"></head><body><article>'
    "<h1>Alice Example</h1><p>Alice Example joined Example Corp in 2021. "
    "Alice Example is the CEO of Example Corp.</p></article></body></html>"
)
URL_ONE = "https://example.com/alice-story"
URL_TWO = "https://example.org/alice-profile"


def _config() -> AppConfig:
    config = AppConfig()
    config.research.http.per_host_delay_seconds = 0.0
    config.research.http.timeout_seconds = 2.0
    config.research.retry.max_attempts = 1
    config.research.concurrency = 2
    return config


def _request() -> SessionRequest:
    return SessionRequest(
        target=Target(kind=TargetKind.PERSON, value="Alice Example"),
        purpose=ResearchPurpose.PERSONAL_AUDIT,
        relationship=SubjectRelationship.SELF,
        depth=Depth.QUICK,
        sensitive_consent=False,
    )


def _runner(storage: Storage, blobs: BlobStore) -> ResearchRunner:
    config = _config()
    routes = {
        URL_ONE: (200, "text/html", PAGE_ONE),
        URL_TWO: (200, "text/html", PAGE_TWO),
    }
    transport, _calls = make_transport(routes)
    extractor = DirectHttpExtractor(
        config.research.http, resolver=resolver_for(), transport=transport
    )
    hits = [
        SearchHit(title="Alice Example | Example Corp", url=URL_ONE),
        SearchHit(title="Alice Example - Profile", url=URL_TWO),
    ]
    search = MockSearchProvider(
        responder=lambda query, max_results: hits if query == '"Alice Example"' else []
    )
    return ResearchRunner(
        storage=storage,
        blobs=blobs,
        config=config,
        search_provider=search,
        extraction_provider=extractor,
    )


async def test_deterministic_claims_and_identity_links_are_proposed_not_merged(
    storage: Storage, blobs: BlobStore
) -> None:
    summary = await _runner(storage, blobs).run(_request())

    assert summary.status is SessionStatus.COMPLETED
    assert summary.sources_extracted == 2
    assert summary.claims_extracted == 3
    assert summary.llm_calls == 0
    assert summary.identity_links_proposed == 1

    findings = storage.list_findings(summary.session_id)
    assert len(findings) == 3
    assert all(f.extraction_method == "deterministic" for f in findings)
    assert all(f.verification_status == "single_source" for f in findings)
    assert summary.single_source_claims == 3
    assert summary.corroborated_claims == 0
    assert summary.conflicting_claims == 0
    assert all(f.claim_subject == "Alice Example" for f in findings)
    assert {f.claim_predicate for f in findings} == {"works at", "joined", "is"}
    assert {f.category for f in findings} <= {"employment"}
    sources = storage.list_sources(summary.session_id)
    texts = {
        source.id: blobs.get_text(source.text_hash)
        for source in sources
        if source.text_hash is not None
    }
    for finding in findings:
        text = texts[finding.source_id or ""]
        assert finding.evidence_quote
        assert text[finding.evidence_span_start : finding.evidence_span_end] == finding.evidence_quote
        assert finding.evidence_quote in text

    links = storage.list_identity_links(summary.session_id)
    assert len(links) == 1
    link = links[0]
    assert link.status == "proposed"
    assert link.level == "strong_possible"
    assert link.score == 0.7
    assert {signal["name"] for signal in link.signals} == {
        "author_matches_target",
        "title_mention",
    }
    # Nothing is auto-merged: no cluster exists before human confirmation.
    report_before = build_report(storage, summary.session_id)
    assert report_before.identity_clusters == []
    markdown_before = render_markdown(report_before)
    assert "## Identity" in markdown_before
    assert "No confirmed identity clusters yet" in markdown_before
    assert link.id in markdown_before
    assert "strong_possible" in markdown_before
    assert "author_matches_target" in markdown_before
    payload_before = json.loads(render_json(report_before))
    assert payload_before["identity"]["clusters"] == []
    assert len(payload_before["identity"]["links"]) == 1
    assert payload_before["session"]["summary"]["identity_links_proposed"] == 1
    assert payload_before["verification"]["contradictions"] == []
    assert payload_before["sources"][0]["reliability"]["tier"] == "unclassified"
    assert "Reliability" in markdown_before
    assert "## Contradictions" in markdown_before
    output = io.StringIO()
    render_terminal(report_before, console=Console(file=output, force_terminal=False, width=220))
    terminal_text = output.getvalue()
    assert "Identity links (never auto-merged)" in terminal_text
    assert link.id in terminal_text
    assert "author_matches_target" in terminal_text

    # Human confirmation is the only way to form a cluster.
    storage.update_identity_link(
        link.id, status="confirmed", reason="same byline and name", reviewed_at=utcnow()
    )
    report_after = build_report(storage, summary.session_id)
    assert len(report_after.identity_clusters) == 1
    member_ids = report_after.identity_clusters[0].member_source_ids
    assert set(member_ids) == {sources[0].id, sources[1].id}
    markdown_after = render_markdown(report_after)
    assert "Confirmed clusters" in markdown_after
    assert "Alice Example" in markdown_after
    payload_after = json.loads(render_json(report_after))
    assert payload_after["identity"]["links"][0]["status"] == "confirmed"
    assert payload_after["identity"]["clusters"][0]["member_source_ids"] == list(member_ids)

    # Session deletion cascades identity links.
    assert storage.delete_session(summary.session_id) is True
    assert storage.list_identity_links(summary.session_id) == []


async def test_name_only_sources_do_not_get_identity_links(
    storage: Storage, blobs: BlobStore
) -> None:
    config = _config()
    page_one = (
        "<html><head><title>Alice Example</title></head><body><article>"
        "<h1>Alice Example</h1><p>Alice Example works at Example Corp as a research lead. "
        "This page has enough readable content for extraction.</p></article></body></html>"
    )
    page_two = (
        "<html><head><title>Alice Example</title></head><body><article>"
        "<h1>Alice Example</h1><p>Alice Example joined Another Org in 2020. "
        "This second page also has enough readable text for extraction.</p></article></body></html>"
    )
    routes = {
        "https://example.com/a": (200, "text/html", page_one),
        "https://other.org/b": (200, "text/html", page_two),
    }
    transport, _calls = make_transport(routes)
    extractor = DirectHttpExtractor(
        config.research.http, resolver=resolver_for(), transport=transport
    )
    hits = [
        SearchHit(title="Alice Example", url="https://example.com/a"),
        SearchHit(title="Alice Example", url="https://other.org/b"),
    ]
    search = MockSearchProvider(
        responder=lambda query, max_results: hits if query == '"Alice Example"' else []
    )
    runner = ResearchRunner(
        storage=storage,
        blobs=blobs,
        config=config,
        search_provider=search,
        extraction_provider=extractor,
    )
    summary = await runner.run(_request())
    assert summary.sources_extracted == 2
    # Both sources only share a name-in-title signal (0.10), below the weak threshold.
    assert summary.identity_links_proposed == 0
    assert storage.list_identity_links(summary.session_id) == []
    # Deterministic claims are still extracted from the stored text.
    assert summary.claims_extracted >= 2
