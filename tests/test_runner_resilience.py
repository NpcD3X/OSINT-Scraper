# SPDX-License-Identifier: AGPL-3.0-only
from __future__ import annotations

import asyncio
import io
import json
from collections.abc import Callable

import pytest
from rich.console import Console

from osint_scraper.config.settings import (
    AppConfig,
    ProviderPricing,
    ProviderSettings,
)
from osint_scraper.domain.enums import (
    Depth,
    ProviderKind,
    ResearchPurpose,
    SessionStatus,
    SubjectRelationship,
    TargetKind,
)
from osint_scraper.domain.models import SessionRequest, Target, utcnow
from osint_scraper.engine.runner import ResearchRunner
from osint_scraper.providers.base import (
    ExtractedDocument,
    ProviderHealth,
    ProviderInfo,
    SearchHit,
    SearchResponse,
)
from osint_scraper.providers.errors import (
    ProviderAuthError,
    ProviderRateLimitedError,
    ProviderTransientError,
)
from osint_scraper.providers.search.mock import MockSearchProvider
from osint_scraper.reporting.builder import build_report
from osint_scraper.reporting.jsonfmt import render_json
from osint_scraper.reporting.markdown import render_markdown
from osint_scraper.reporting.terminal import render_terminal
from osint_scraper.storage.blobs import BlobStore
from osint_scraper.storage.models import ProviderCallRow
from osint_scraper.storage.repository import Storage
from tests.helpers import FakeLLMProvider

CLAIMS_JSON = json.dumps(
    {
        "claims": [
            {
                "subject": "Alice Example",
                "predicate": "works at",
                "object": "Example Corp",
                "category": "employment",
                "quote": "Alice Example works at Example Corp",
                "confidence": 0.9,
            }
        ]
    }
)


def _search_info(name: str) -> ProviderInfo:
    return ProviderInfo(
        name=name,
        kind=ProviderKind.SEARCH,
        title=name,
        description="Test search provider.",
        requires_api_key=False,
        external_egress=False,
    )


class FlakySearch(MockSearchProvider):
    """Search provider that plays scripted outcomes, then returns empty results."""

    def __init__(self, outcomes: list[object], name: str = "mock") -> None:
        super().__init__(hits=[])
        if name != "mock":
            self.info = _search_info(name)
        self.outcomes = list(outcomes)
        self.calls = 0

    async def search(self, query: str, *, max_results: int = 5, options=None) -> SearchResponse:
        self.calls += 1
        if self.outcomes:
            outcome = self.outcomes.pop(0)
            if isinstance(outcome, Exception):
                raise outcome
            assert isinstance(outcome, SearchResponse)
            return outcome
        return SearchResponse(query=query, hits=[], provider=self.info.name)


class AlwaysFailingSearch(MockSearchProvider):
    def __init__(self, error_factory: Callable[[], Exception], name: str = "mock") -> None:
        super().__init__(hits=[])
        if name != "mock":
            self.info = _search_info(name)
        self._error_factory = error_factory
        self.calls = 0

    async def search(self, query: str, *, max_results: int = 5, options=None) -> SearchResponse:
        self.calls += 1
        raise self._error_factory()


class ProbeExtractor:
    """Extraction provider that measures concurrent in-flight calls."""

    info = ProviderInfo(
        name="probe",
        kind=ProviderKind.EXTRACTION,
        title="Probe",
        description="Test extraction provider.",
        requires_api_key=False,
        external_egress=False,
    )

    def __init__(self, delay: float = 0.02) -> None:
        self.delay = delay
        self.active = 0
        self.max_active = 0
        self.calls = 0

    async def extract(self, url: str) -> ExtractedDocument:
        self.calls += 1
        self.active += 1
        self.max_active = max(self.max_active, self.active)
        try:
            await asyncio.sleep(self.delay)
        finally:
            self.active -= 1
        text = (
            "Alice Example works at Example Corp as a research lead. "
            "She joined Example Corp in 2021."
        )
        return ExtractedDocument(
            url=url,
            final_url=url,
            title=f"Page for {url}",
            author=None,
            published_at=None,
            site_name=None,
            description=None,
            text=text,
            content_type="text/html",
            status_code=200,
            extraction_provider="probe",
            raw_html=None,
        )

    async def health_check(self) -> ProviderHealth:
        return ProviderHealth(ok=True, message="ok")

    async def aclose(self) -> None:
        return None


def _config() -> AppConfig:
    config = AppConfig()
    config.research.http.per_host_delay_seconds = 0.0
    config.research.http.timeout_seconds = 2.0
    config.research.retry.max_attempts = 1
    config.research.retry.base_delay_seconds = 0.0
    config.research.retry.jitter = 0.0
    return config


def _request() -> SessionRequest:
    return SessionRequest(
        target=Target(kind=TargetKind.PERSON, value="Alice Example"),
        purpose=ResearchPurpose.PERSONAL_AUDIT,
        relationship=SubjectRelationship.SELF,
        depth=Depth.QUICK,
        sensitive_consent=False,
    )


def _runner(
    storage: Storage,
    blobs: BlobStore,
    config: AppConfig,
    search,
    extractor=None,
    *,
    llm=None,
    fallback=(),
    sleep=None,
) -> ResearchRunner:
    return ResearchRunner(
        storage=storage,
        blobs=blobs,
        config=config,
        search_provider=search,
        extraction_provider=extractor or ProbeExtractor(delay=0.0),
        llm_provider=llm,
        fallback_search_providers=list(fallback),
        sleep=sleep,
        rng=lambda: 0.5,
    )


async def test_transient_search_error_is_retried_with_backoff(
    storage: Storage, blobs: BlobStore
) -> None:
    config = _config()
    config.research.retry.max_attempts = 3
    config.research.retry.base_delay_seconds = 0.5
    sleeps: list[float] = []

    async def fake_sleep(delay: float) -> None:
        sleeps.append(delay)

    search = FlakySearch(
        [ProviderTransientError("503"), SearchResponse(query="", hits=[], provider="mock")]
    )
    summary = await _runner(storage, blobs, config, search, sleep=fake_sleep).run(_request())

    assert summary.status is SessionStatus.COMPLETED
    assert summary.queries_run == 4
    assert search.calls == 5  # 2 attempts for query 1, 1 each for queries 2-4
    assert sleeps == [0.5]
    calls = storage.list_provider_calls(summary.session_id)
    failed = [c for c in calls if c.status == "failed"]
    ok = [c for c in calls if c.kind == "search" and c.status == "ok"]
    assert len(failed) == 1
    assert failed[0].error == "503"
    assert len(ok) == 4
    assert summary.error is None


async def test_retry_after_header_wins_over_backoff(
    storage: Storage, blobs: BlobStore
) -> None:
    config = _config()
    config.research.retry.max_attempts = 3
    config.research.retry.base_delay_seconds = 0.2
    sleeps: list[float] = []

    async def fake_sleep(delay: float) -> None:
        sleeps.append(delay)

    search = FlakySearch(
        [
            ProviderRateLimitedError("429", retry_after=2.4),
            SearchResponse(query="", hits=[], provider="mock"),
        ]
    )
    summary = await _runner(storage, blobs, config, search, sleep=fake_sleep).run(_request())
    assert summary.status is SessionStatus.COMPLETED
    assert sleeps == [2.4]


async def test_exhausted_retries_mark_query_failed_and_session_partial(
    storage: Storage, blobs: BlobStore
) -> None:
    config = _config()
    config.research.retry.max_attempts = 3
    search = FlakySearch(
        [
            ProviderTransientError("err-1"),
            ProviderTransientError("err-2"),
            ProviderTransientError("err-3"),
        ]
    )
    summary = await _runner(storage, blobs, config, search).run(_request())
    assert summary.status is SessionStatus.PARTIAL
    assert summary.queries_run == 4
    assert search.calls == 6  # 3 attempts + 3 later single-attempt queries
    queries = storage.list_queries(summary.session_id)
    assert queries[0].status == "failed"
    assert queries[0].error == "err-3"
    calls = storage.list_provider_calls(summary.session_id)
    assert len([c for c in calls if c.status == "failed"]) == 3


async def test_auth_errors_are_not_retried(storage: Storage, blobs: BlobStore) -> None:
    config = _config()
    config.research.retry.max_attempts = 5
    search = FlakySearch([ProviderAuthError("bad key")])
    summary = await _runner(storage, blobs, config, search).run(_request())
    assert summary.status is SessionStatus.FAILED
    assert summary.error == "bad key"
    assert summary.queries_run == 1
    assert search.calls == 1
    calls = storage.list_provider_calls(summary.session_id)
    assert len(calls) == 1
    assert calls[0].status == "failed"


async def test_circuit_breaker_opens_and_fast_fails_later_queries(
    storage: Storage, blobs: BlobStore
) -> None:
    config = _config()
    config.research.retry.max_attempts = 5
    config.research.retry.circuit_failure_threshold = 2
    config.research.retry.circuit_cooldown_seconds = 60.0
    sleeps: list[float] = []

    async def fake_sleep(delay: float) -> None:
        sleeps.append(delay)

    search = AlwaysFailingSearch(lambda: ProviderTransientError("upstream down"))
    summary = await _runner(storage, blobs, config, search, sleep=fake_sleep).run(_request())

    assert summary.status is SessionStatus.PARTIAL
    assert summary.queries_run == 4
    assert search.calls == 2  # breaker opened after two failed attempts
    assert len(sleeps) == 1
    queries = storage.list_queries(summary.session_id)
    assert all(q.status == "failed" for q in queries)
    assert "Circuit breaker opened" in (queries[0].error or "")
    assert all("Circuit breaker open" in (q.error or "") for q in queries[1:])
    # Only the two real attempts were logged; circuit-open rejections make no call.
    calls = storage.list_provider_calls(summary.session_id)
    assert len(calls) == 2
    assert all(c.status == "failed" for c in calls)


async def test_search_falls_back_to_second_provider(storage: Storage, blobs: BlobStore) -> None:
    config = _config()
    primary = AlwaysFailingSearch(lambda: ProviderTransientError("primary down"), name="primary")
    fallback = MockSearchProvider(
        hits=[SearchHit(title="Fallback page", url="https://example.com/fallback")]
    )
    summary = await _runner(
        storage, blobs, config, primary, fallback=[fallback]
    ).run(_request())

    assert summary.status is SessionStatus.COMPLETED
    assert summary.queries_run == 4
    assert summary.sources_extracted == 1
    assert primary.calls == 4
    assert len(fallback.queries) == 4
    queries = storage.list_queries(summary.session_id)
    assert all(q.status == "done" for q in queries)
    assert all(q.provider == "mock" for q in queries)
    calls = storage.list_provider_calls(summary.session_id)
    assert len([c for c in calls if c.provider == "primary" and c.status == "failed"]) == 4
    assert len([c for c in calls if c.provider == "mock" and c.status == "ok"]) == 4


async def test_bounded_concurrent_fetching_respects_concurrency_limit(
    storage: Storage, blobs: BlobStore
) -> None:
    def _hits() -> list[SearchHit]:
        return [
            SearchHit(title=f"Page {index}", url=f"https://example.com/page{index}")
            for index in range(6)
        ]

    def _search() -> MockSearchProvider:
        return MockSearchProvider(
            responder=lambda query, max_results: _hits() if query == '"Alice Example"' else []
        )

    config = _config()
    config.research.concurrency = 3
    config.research.depth_presets["quick"].max_results_per_query = 10
    extractor = ProbeExtractor(delay=0.03)
    summary = await _runner(storage, blobs, config, _search(), extractor).run(_request())
    assert summary.status is SessionStatus.COMPLETED
    assert summary.sources_extracted == 6
    assert extractor.calls == 6
    assert extractor.max_active == 3

    config_serial = _config()
    config_serial.research.concurrency = 1
    config_serial.research.depth_presets["quick"].max_results_per_query = 10
    serial_extractor = ProbeExtractor(delay=0.01)
    summary_serial = await _runner(
        storage, blobs, config_serial, _search(), serial_extractor
    ).run(_request())
    assert summary_serial.sources_extracted == 6
    assert serial_extractor.max_active == 1


async def test_cost_ledger_and_per_run_cap_stop_query_loop(
    storage: Storage, blobs: BlobStore
) -> None:
    config = _config()
    config.research.depth_presets["quick"].max_results_per_query = 5
    config.research.concurrency = 2
    config.providers["mock"] = ProviderSettings(
        enabled=True, pricing=ProviderPricing(per_call_usd=0.5, per_unit_usd=0.1)
    )
    config.budget.per_run_usd = 1.0
    hits = [
        SearchHit(title="Page A", url="https://example.com/a"),
        SearchHit(title="Page B", url="https://example.com/b"),
    ]
    search = MockSearchProvider(
        responder=lambda query, max_results: hits if query == '"Alice Example"' else []
    )
    summary = await _runner(storage, blobs, config, search).run(_request())

    assert summary.status is SessionStatus.PARTIAL
    assert summary.cost_limit_reached is True
    assert summary.hit_limit is True
    assert summary.queries_run == 2
    assert len(search.queries) == 2
    assert summary.sources_extracted == 2
    assert summary.cost_usd == pytest.approx(1.2)  # 0.7 + 0.5 (soft cap overshoot for one query)
    assert summary.max_cost_usd == pytest.approx(1.0)
    assert summary.cost_unknown_calls == 0
    assert summary.cost_warnings == ()
    calls = storage.list_provider_calls(summary.session_id)
    assert sorted(c.cost_usd for c in calls if c.kind == "search" and c.status == "ok") == [
        pytest.approx(0.5),
        pytest.approx(0.7),
    ]
    assert storage.monthly_cost_usd() == pytest.approx(1.2)
    session = storage.get_session(summary.session_id)
    assert session is not None
    assert session.budget_snapshot["spent_usd"] == pytest.approx(1.2)
    assert session.budget_snapshot["max_cost_usd"] == pytest.approx(1.0)
    assert session.summary["cost_limit_reached"] is True
    payload = json.loads(render_json(build_report(storage, summary.session_id)))
    assert payload["session"]["summary"]["cost_usd"] == pytest.approx(1.2)


async def test_cost_cap_without_pricing_warns_and_counts_unknown(
    storage: Storage, blobs: BlobStore
) -> None:
    config = _config()
    config.budget.per_run_usd = 1.0
    search = MockSearchProvider(hits=[])
    summary = await _runner(storage, blobs, config, search).run(_request())

    assert summary.status is SessionStatus.COMPLETED
    assert summary.cost_limit_reached is False
    assert summary.cost_usd == 0.0
    assert summary.cost_unknown_calls == 4
    assert summary.max_cost_usd == pytest.approx(1.0)
    assert len(summary.cost_warnings) == 1
    assert "mock" in summary.cost_warnings[0]
    assert "pricing is not set" in summary.cost_warnings[0]
    calls = storage.list_provider_calls(summary.session_id)
    assert all(c.cost_usd is None for c in calls)

    report = build_report(storage, summary.session_id)
    markdown = render_markdown(report)
    assert "**Cost warning:**" in markdown
    assert "pricing is not set for search provider 'mock'" in markdown
    payload = json.loads(render_json(report))
    assert payload["session"]["summary"]["cost_unknown_calls"] == 4
    assert payload["session"]["summary"]["cost_warnings"]
    output = io.StringIO()
    render_terminal(report, console=Console(file=output, force_terminal=False, width=200))
    assert "Cost warning" in output.getvalue()


class _TinyFetchOnlyExtractor:
    info = ProviderInfo(
        name="tinyfetch",
        kind=ProviderKind.EXTRACTION,
        title="TinyFetch",
        description="test",
        requires_api_key=False,
        external_egress=True,
    )

    async def extract(self, url: str) -> ExtractedDocument:
        return ExtractedDocument(
            url=url,
            final_url=url,
            title="Rendered page",
            author=None,
            published_at=None,
            site_name=None,
            description=None,
            text="x" * 500,
            content_type="text/markdown",
            status_code=200,
            extraction_provider="tinyfetch",
            raw_html=None,
            provider_metadata={"latency_ms": 123},
        )

    async def health_check(self) -> ProviderHealth:
        return ProviderHealth(ok=True, message="ok")

    async def aclose(self) -> None:
        return None


async def test_tinyfetch_extraction_is_logged_and_costed(
    storage: Storage, blobs: BlobStore
) -> None:
    config = _config()
    config.providers["mock"] = ProviderSettings(
        enabled=True, pricing=ProviderPricing(per_call_usd=0.0)
    )
    config.providers["tinyfetch"] = ProviderSettings(
        enabled=True, pricing=ProviderPricing(per_call_usd=0.25)
    )
    search = MockSearchProvider(
        responder=lambda query, max_results: (
            [SearchHit(title="Page", url="https://example.com/a")]
            if query == '"Alice Example"'
            else []
        )
    )
    runner = ResearchRunner(
        storage=storage,
        blobs=blobs,
        config=config,
        search_provider=search,
        extraction_provider=_TinyFetchOnlyExtractor(),
    )
    summary = await runner.run(_request())
    assert summary.sources_extracted == 1
    assert summary.cost_usd == pytest.approx(0.25)
    assert summary.cost_unknown_calls == 0
    calls = storage.list_provider_calls(summary.session_id)
    extraction_calls = [c for c in calls if c.kind == "extraction"]
    assert len(extraction_calls) == 1
    call = extraction_calls[0]
    assert call.provider == "tinyfetch"
    assert call.status == "ok"
    assert call.latency_ms == 123
    assert call.units == 1.0
    assert call.cost_usd == pytest.approx(0.25)


class _ShortPrimaryExtractor:
    info = ProviderInfo(
        name="http",
        kind=ProviderKind.EXTRACTION,
        title="Direct HTTP",
        description="test",
        requires_api_key=False,
        external_egress=False,
    )

    async def extract(self, url: str) -> ExtractedDocument:
        return ExtractedDocument(
            url=url,
            final_url=url,
            title="Short page",
            author=None,
            published_at=None,
            site_name=None,
            description=None,
            text="too short to use",
            content_type="text/html",
            status_code=200,
            extraction_provider="http",
            raw_html=None,
        )

    async def health_check(self) -> ProviderHealth:
        return ProviderHealth(ok=True, message="ok")

    async def aclose(self) -> None:
        return None


class _FailingFallbackExtractor:
    info = ProviderInfo(
        name="tinyfetch",
        kind=ProviderKind.EXTRACTION,
        title="TinyFetch",
        description="test",
        requires_api_key=False,
        external_egress=True,
    )

    def __init__(self) -> None:
        self.calls = 0

    async def extract(self, url: str) -> ExtractedDocument:
        self.calls += 1
        raise ProviderTransientError("TinyFish server error (HTTP 503).")

    async def health_check(self) -> ProviderHealth:
        return ProviderHealth(ok=True, message="ok")

    async def aclose(self) -> None:
        return None


async def test_failed_tinyfetch_attempts_are_logged_and_warned_before_run(
    storage: Storage, blobs: BlobStore
) -> None:
    from osint_scraper.providers.extract.router import HybridExtractor

    config = _config()
    config.research.retry.max_attempts = 2
    config.providers["mock"] = ProviderSettings(
        enabled=True, pricing=ProviderPricing(per_call_usd=0.0)
    )
    config.budget.per_run_usd = 1.0
    fallback = _FailingFallbackExtractor()
    extractor = HybridExtractor(
        _ShortPrimaryExtractor(),
        fallback,
        min_chars=200,
        retry_policy=config.research.retry,
        sleep=lambda delay: asyncio.sleep(0),
    )
    search = MockSearchProvider(
        responder=lambda query, max_results: (
            [SearchHit(title="Page", url="https://example.com/a")]
            if query == '"Alice Example"'
            else []
        )
    )
    summary = await _runner(storage, blobs, config, search, extractor=extractor).run(
        _request()
    )

    # The short but usable primary document is kept when the fallback fails.
    assert summary.sources_extracted == 1
    assert fallback.calls == 2
    assert any(
        "pricing is not set for extraction provider 'tinyfetch'" in warning
        for warning in summary.cost_warnings
    )
    calls = storage.list_provider_calls(summary.session_id)
    failed = [c for c in calls if c.kind == "extraction" and c.status == "failed"]
    assert len(failed) == 2
    assert all(c.provider == "tinyfetch" for c in failed)
    assert all(c.cost_usd is None for c in failed)
    assert failed[0].error is not None and "attempt 1" in failed[0].error
    assert failed[1].error is not None and "attempt 2" in failed[1].error
    assert all(c.latency_ms is not None and c.latency_ms >= 0 for c in failed)

    # With explicit zero pricing for the free allowance the warning goes away.
    config2 = _config()
    config2.research.retry.max_attempts = 1
    config2.providers["mock"] = ProviderSettings(
        enabled=True, pricing=ProviderPricing(per_call_usd=0.0)
    )
    config2.providers["tinyfetch"] = ProviderSettings(
        enabled=True, pricing=ProviderPricing(per_call_usd=0.0)
    )
    config2.budget.per_run_usd = 1.0
    extractor2 = HybridExtractor(
        _ShortPrimaryExtractor(),
        _FailingFallbackExtractor(),
        min_chars=200,
        retry_policy=config2.research.retry,
    )
    summary2 = await _runner(storage, blobs, config2, search, extractor=extractor2).run(
        _request()
    )
    assert summary2.cost_warnings == ()


async def test_llm_cost_cap_skips_further_llm_calls(
    storage: Storage, blobs: BlobStore
) -> None:
    config = _config()
    config.research.concurrency = 1
    config.research.depth_presets["quick"].max_results_per_query = 5
    config.providers["mock"] = ProviderSettings(
        enabled=True, pricing=ProviderPricing(per_call_usd=0.0)
    )
    config.providers["fake-llm"] = ProviderSettings(
        enabled=True,
        pricing=ProviderPricing(input_per_million_usd=1.0, output_per_million_usd=2.0),
    )
    config.budget.per_run_usd = 0.001
    hits = [
        SearchHit(title="Page A", url="https://example.com/a"),
        SearchHit(title="Page B", url="https://example.com/b"),
    ]
    search = MockSearchProvider(
        responder=lambda query, max_results: hits if query == '"Alice Example"' else []
    )
    llm = FakeLLMProvider(
        CLAIMS_JSON,
        name="fake-llm",
        usage={"prompt_tokens": 1000, "completion_tokens": 500, "total_tokens": 1500},
    )
    summary = await _runner(storage, blobs, config, search, llm=llm).run(_request())

    assert summary.sources_extracted == 2
    assert summary.llm_calls == 1
    assert len(llm.calls) == 1
    assert summary.claims_extracted == 1
    assert summary.llm_skipped_budget == 1
    assert summary.queries_run == 1  # next query is not started once the cap is reached
    assert summary.status is SessionStatus.PARTIAL
    assert summary.cost_limit_reached is True
    assert summary.cost_usd == pytest.approx(0.002)
    assert summary.max_cost_usd == pytest.approx(0.001)
    assert summary.cost_warnings == ()
    calls = storage.list_provider_calls(summary.session_id)
    llm_calls = [c for c in calls if c.kind == "llm"]
    assert len(llm_calls) == 1
    assert llm_calls[0].status == "ok"
    assert llm_calls[0].cost_usd == pytest.approx(0.002)
    assert llm_calls[0].units == 1500.0


async def test_monthly_cap_uses_recorded_spend(
    storage: Storage, blobs: BlobStore
) -> None:
    storage.add_provider_call(
        ProviderCallRow(
            id="cal_seed",
            session_id=None,
            provider="mock",
            kind="search",
            status="ok",
            cost_usd=0.9,
            created_at=utcnow(),
        )
    )
    config = _config()
    config.providers["mock"] = ProviderSettings(
        enabled=True, pricing=ProviderPricing(per_call_usd=0.5)
    )
    config.budget.monthly_usd = 1.0
    config.budget.per_run_usd = None
    search = MockSearchProvider(hits=[])
    summary = await _runner(storage, blobs, config, search).run(_request())

    assert summary.cost_limit_reached is True
    assert summary.queries_run == 1
    assert summary.status is SessionStatus.PARTIAL
    assert summary.cost_usd == pytest.approx(0.5)
    assert summary.max_cost_usd == pytest.approx(0.1)  # 1.0 monthly - 0.9 already spent
    assert summary.cost_warnings == ()
    assert storage.monthly_cost_usd() == pytest.approx(1.4)
    session = storage.get_session(summary.session_id)
    assert session is not None
    assert session.budget_snapshot["max_cost_usd"] == pytest.approx(0.1)


async def test_exhausted_monthly_cap_prevents_any_query(
    storage: Storage, blobs: BlobStore
) -> None:
    storage.add_provider_call(
        ProviderCallRow(
            id="cal_seed",
            session_id=None,
            provider="mock",
            kind="search",
            status="ok",
            cost_usd=2.0,
            created_at=utcnow(),
        )
    )
    config = _config()
    config.providers["mock"] = ProviderSettings(
        enabled=True, pricing=ProviderPricing(per_call_usd=0.0)
    )
    config.budget.monthly_usd = 1.0
    search = MockSearchProvider(hits=[])
    summary = await _runner(storage, blobs, config, search).run(_request())

    assert summary.queries_run == 0
    assert len(search.queries) == 0
    assert summary.cost_limit_reached is True
    assert summary.hit_limit is True
    assert summary.status is SessionStatus.PARTIAL
    assert summary.max_cost_usd == 0.0
    assert summary.cost_usd == 0.0
    assert any("Monthly budget cap" in warning for warning in summary.cost_warnings)
    assert storage.monthly_cost_usd() == pytest.approx(2.0)
