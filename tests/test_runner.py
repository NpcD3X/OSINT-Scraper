# SPDX-License-Identifier: AGPL-3.0-only
from __future__ import annotations

import io
import json
from pathlib import Path

from rich.console import Console

from osint_scraper.config.settings import AppConfig, DepthSettings
from osint_scraper.content.canonical import canonicalize_url
from osint_scraper.domain.enums import (
    Depth,
    ResearchPurpose,
    SessionStatus,
    SubjectRelationship,
    TargetKind,
)
from osint_scraper.domain.models import SessionRequest, Target
from osint_scraper.engine.runner import ResearchRunner
from osint_scraper.providers.base import SearchResponse
from osint_scraper.providers.errors import ProviderAuthError
from osint_scraper.providers.extract.http import DirectHttpExtractor
from osint_scraper.providers.search.mock import MockSearchProvider
from osint_scraper.reporting.builder import build_report
from osint_scraper.reporting.jsonfmt import render_json
from osint_scraper.reporting.markdown import render_markdown
from osint_scraper.reporting.terminal import render_terminal
from osint_scraper.storage.blobs import BlobStore
from osint_scraper.storage.repository import Storage
from tests.helpers import make_transport, resolver_for

PERSON_PAGE = (
    "<html><head><title>Alice Example Profile</title></head><body><article>"
    "<h1>Alice Example</h1><p>Alice Example works at Example Corp on research projects. "
    "You can reach her at alice@example.com or +44 20 7946 0958 for more information "
    "about the public project and its publications.</p></article></body></html>"
)
PROFILE_PAGE = (
    "<html><head><title>Alice at Example Org</title></head><body><article>"
    "<h1>Alice at Example Org</h1><p>Alice Example is listed as a contributor to the "
    "open research programme at Example Org. This page describes the programme in "
    "some detail for readers.</p></article></body></html>"
)
HITS = [
    {"title": "Alice profile", "url": "https://example.com/alice?utm_source=news", "snippet": "Alice"},
    {"title": "Alice duplicate", "url": "https://example.com/alice?utm_source=social", "snippet": "dup"},
    {"title": "Alice at Org", "url": "https://example.org/profile", "snippet": "profile"},
    {"title": "Blocked page", "url": "https://blocked.example/private", "snippet": "blocked"},
    {"title": "Gone page", "url": "https://missing.example/gone", "snippet": "missing"},
]


def _config(**overrides) -> AppConfig:
    config = AppConfig()
    config.research.http.per_host_delay_seconds = 0.0
    config.research.http.timeout_seconds = 2.0
    config.research.retry.max_attempts = 1
    for key, value in overrides.items():
        setattr(config, key, value)
    return config


def _runner(
    storage: Storage,
    blobs: BlobStore,
    config: AppConfig,
    search: MockSearchProvider,
) -> tuple[ResearchRunner, list[str]]:
    routes = {
        "https://example.com/alice?utm_source=news": (200, "text/html", PERSON_PAGE),
        "https://example.org/profile": (200, "text/html", PROFILE_PAGE),
        "https://blocked.example/robots.txt": (200, "text/plain", "User-agent: *\nDisallow: /\n"),
        "https://blocked.example/private": (200, "text/html", PERSON_PAGE),
    }
    transport, calls = make_transport(routes)
    extractor = DirectHttpExtractor(
        config.research.http, resolver=resolver_for(), transport=transport
    )
    runner = ResearchRunner(
        storage=storage,
        blobs=blobs,
        config=config,
        search_provider=search,
        extraction_provider=extractor,
    )
    return runner, calls


def _mock_search() -> MockSearchProvider:
    from osint_scraper.providers.base import SearchHit

    hits = [SearchHit(title=h["title"], url=h["url"], snippet=h["snippet"]) for h in HITS]

    def responder(query: str, max_results: int):
        if query == '"Jane Doe"':
            return hits[:max_results]
        return []

    return MockSearchProvider(responder=responder)


def _request(
    *,
    consent: bool,
    purpose: ResearchPurpose = ResearchPurpose.PERSONAL_AUDIT,
    relationship: SubjectRelationship = SubjectRelationship.SELF,
    depth: Depth = Depth.QUICK,
    context: str | None = None,
) -> SessionRequest:
    return SessionRequest(
        target=Target(kind=TargetKind.PERSON, value="Jane Doe", context=context),
        purpose=purpose,
        relationship=relationship,
        depth=depth,
        sensitive_consent=consent,
    )


async def test_run_without_consent_redacts_before_storage(
    storage: Storage, blobs: BlobStore
) -> None:
    config = _config()
    config.reporting.include_raw_snapshots = True  # still forbidden without full scope
    runner, calls = _runner(storage, blobs, config, _mock_search())
    summary = await runner.run(_request(consent=False))

    assert summary.status is SessionStatus.COMPLETED
    assert summary.queries_planned == 4
    assert summary.queries_run == 4
    assert summary.search_hits == 5
    assert summary.pages_attempted == 4  # duplicate canonical URL skipped
    assert summary.sources_extracted == 2
    assert summary.sources_blocked_robots == 1
    assert summary.sources_failed == 1
    assert summary.sensitive_findings == 0
    assert summary.redactions >= 2
    assert summary.hit_limit is False

    sources = storage.list_sources(summary.session_id)
    extracted = {s.canonical_url: s for s in sources if s.status == "extracted"}
    assert set(extracted) == {
        canonicalize_url("https://example.com/alice?utm_source=news"),
        "https://example.org/profile",
    }
    alice = extracted["https://example.com/alice"]
    assert alice.title == "Alice Example"
    assert alice.text_hash
    assert alice.raw_hash is None  # no raw snapshot without full scope
    assert alice.redaction_count >= 2
    stored = blobs.get_text(alice.text_hash)
    assert "alice@example.com" not in stored
    assert "+44 20 7946 0958" not in stored
    assert "[REDACTED:personal_email]" in stored
    assert "[REDACTED:phone]" in stored
    assert "Example Corp" in stored

    blocked = next(s for s in sources if s.status == "blocked_robots")
    assert blocked.url == "https://blocked.example/private"
    assert blocked.text_hash is None
    failed = next(s for s in sources if s.status == "fetch_failed")
    assert failed.status_code == 404
    assert failed.url == "https://missing.example/gone"

    assert storage.list_findings(summary.session_id) == []
    assert storage.get_consent(summary.session_id) is not None
    session = storage.get_session(summary.session_id)
    assert session is not None
    assert session.sensitive_scope == "none"
    assert session.status == "completed"
    assert session.summary["sources_extracted"] == 2
    assert len(storage.list_queries(summary.session_id)) == 4
    assert len(storage.list_provider_calls(summary.session_id)) == 4
    # Blocked page was never requested; robots.txt was respected.
    assert "https://blocked.example/private" not in calls

    report = build_report(storage, summary.session_id)
    markdown = render_markdown(report)
    assert "alice@example.com" not in markdown
    assert "https://blocked.example/private" in markdown
    assert "No findings were recorded" in markdown
    payload = json.loads(render_json(report))
    assert payload["schema_version"] == "report-v1"
    assert payload["session"]["id"] == summary.session_id
    assert "alice@example.com" not in json.dumps(payload)
    output = io.StringIO()
    render_terminal(report, console=Console(file=output, force_terminal=False, width=140))
    assert "OSINT research report" in output.getvalue()
    assert "alice@example.com" not in output.getvalue()


async def test_run_with_full_consent_stores_findings_and_redacts_exports(
    storage: Storage, blobs: BlobStore
) -> None:
    config = _config()
    config.reporting.include_raw_snapshots = True
    runner, _calls = _runner(storage, blobs, config, _mock_search())
    summary = await runner.run(_request(consent=True))

    assert summary.status is SessionStatus.COMPLETED
    session = storage.get_session(summary.session_id)
    assert session is not None
    assert session.sensitive_scope == "full"
    assert session.sensitive_consent is True
    assert summary.sensitive_findings >= 2

    alice = next(
        s for s in storage.list_sources(summary.session_id) if s.status == "extracted" and s.domain == "example.com"
    )
    assert alice.text_hash
    assert alice.raw_hash is not None
    stored = blobs.get_text(alice.text_hash)
    assert "alice@example.com" in stored  # full local evidence is permitted
    assert "+44 20 7946 0958" in stored
    assert "alice@example.com" in blobs.get_text(alice.raw_hash)

    findings = storage.list_findings(summary.session_id)
    assert {f.text for f in findings} >= {"alice@example.com"}
    assert all(f.sensitivity == "restricted" for f in findings)
    assert all(f.category == "sensitive_personal" for f in findings)
    assert all(f.extraction_method == "sensitive_detector" for f in findings)
    assert all(f.evidence_quote == f.text for f in findings)
    assert summary.claims_extracted == 0
    assert summary.llm_calls == 0

    redacted_report = build_report(storage, summary.session_id)
    redacted_md = render_markdown(redacted_report)
    assert "alice@example.com" not in redacted_md
    assert "[REDACTED:sensitive]" in redacted_md
    redacted_json = render_json(redacted_report)
    assert "alice@example.com" not in redacted_json
    assert '"redacted": true' in redacted_json

    full_report = build_report(storage, summary.session_id, include_sensitive=True)
    full_md = render_markdown(full_report)
    assert "alice@example.com" in full_md
    assert "+44 20 7946 0958" in full_md

    output = io.StringIO()
    render_terminal(full_report, console=Console(file=output, force_terminal=False, width=140))
    assert "alice@example.com" in output.getvalue()


async def test_company_audit_with_consent_is_professional_only(
    storage: Storage, blobs: BlobStore
) -> None:
    runner, _calls = _runner(storage, blobs, _config(), _mock_search())
    summary = await runner.run(
        _request(
            consent=True,
            purpose=ResearchPurpose.COMPANY_AUDIT,
            relationship=SubjectRelationship.THIRD_PARTY,
        )
    )
    session = storage.get_session(summary.session_id)
    assert session is not None
    assert session.sensitive_scope == "professional_only"
    assert summary.sensitive_findings == 0
    assert summary.redactions >= 2
    assert storage.list_findings(summary.session_id) == []
    # include_sensitive cannot override the session's scope
    report = build_report(storage, summary.session_id, include_sensitive=True)
    assert report.include_sensitive is False
    assert "alice@example.com" not in render_markdown(report)


async def test_person_audit_third_party_is_professional_only(
    storage: Storage, blobs: BlobStore
) -> None:
    runner, _calls = _runner(storage, blobs, _config(), _mock_search())
    summary = await runner.run(
        _request(
            consent=True,
            purpose=ResearchPurpose.PERSONAL_AUDIT,
            relationship=SubjectRelationship.THIRD_PARTY,
        )
    )
    session = storage.get_session(summary.session_id)
    assert session is not None
    assert session.sensitive_scope == "professional_only"
    assert summary.sensitive_findings == 0


async def test_page_budget_limit_marks_partial(storage: Storage, blobs: BlobStore) -> None:
    config = _config()
    config.research.depth_presets["quick"] = DepthSettings(
        max_queries=1, max_pages=1, max_seconds=60, max_expansion_rounds=0, max_results_per_query=5
    )
    runner, _calls = _runner(storage, blobs, config, _mock_search())
    summary = await runner.run(_request(consent=False))
    assert summary.status is SessionStatus.PARTIAL
    assert summary.hit_limit is True
    assert summary.queries_run == 1
    assert summary.pages_attempted == 1
    assert summary.sources_extracted == 1
    session = storage.get_session(summary.session_id)
    assert session is not None
    assert session.status == "partial"
    assert session.summary["hit_limit"] is True


class _AuthFailingSearch(MockSearchProvider):
    async def search(self, query: str, *, max_results: int = 5, options=None) -> SearchResponse:
        raise ProviderAuthError("search provider rejected the API key")


async def test_auth_failure_marks_session_failed(storage: Storage, blobs: BlobStore) -> None:
    runner, _calls = _runner(storage, blobs, _config(), _AuthFailingSearch())
    summary = await runner.run(_request(consent=False))
    assert summary.status is SessionStatus.FAILED
    assert "rejected the API key" in (summary.error or "")
    assert summary.queries_run == 1
    session = storage.get_session(summary.session_id)
    assert session is not None
    assert session.status == "failed"
    assert session.error and "rejected" in session.error
    queries = storage.list_queries(summary.session_id)
    assert len(queries) == 1
    assert queries[0].status == "failed"
    calls = storage.list_provider_calls(summary.session_id)
    assert len(calls) == 1
    assert calls[0].status == "failed"
    assert storage.list_audit_events(summary.session_id)[-1].event == "session_finished"


async def test_unexpected_error_persists_failed_status(
    storage: Storage, blobs: BlobStore, tmp_path: Path
) -> None:
    class ExplodingSearch(MockSearchProvider):
        async def search(self, query: str, *, max_results: int = 5, options=None) -> SearchResponse:
            raise RuntimeError("boom")

    runner, _calls = _runner(storage, blobs, _config(), ExplodingSearch())
    import pytest

    with pytest.raises(RuntimeError):
        await runner.run(_request(consent=False))
    sessions = storage.list_sessions()
    assert len(sessions) == 1
    assert sessions[0].status == "failed"
    assert "RuntimeError" in (sessions[0].error or "")
