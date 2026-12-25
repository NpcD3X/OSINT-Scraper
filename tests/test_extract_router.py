# SPDX-License-Identifier: AGPL-3.0-only
from __future__ import annotations

import pytest

from osint_scraper.config.settings import RetrySettings
from osint_scraper.content.extract import ExtractionError
from osint_scraper.content.fetcher import (
    FetchBlocked,
    FetchFailed,
    FetchUnsupported,
)
from osint_scraper.domain.enums import ProviderKind
from osint_scraper.providers.base import (
    ExtractedDocument,
    ProviderHealth,
    ProviderInfo,
)
from osint_scraper.providers.errors import (
    ProviderAuthError,
    ProviderRateLimitedError,
    ProviderTransientError,
)
from osint_scraper.providers.extract.router import HybridExtractor

URL = "https://example.com/page"


def _doc(provider: str, text: str, url: str = URL) -> ExtractedDocument:
    return ExtractedDocument(
        url=url,
        final_url=url,
        title="Page",
        author=None,
        published_at=None,
        site_name=None,
        description=None,
        text=text,
        content_type="text/html",
        status_code=200,
        extraction_provider=provider,
    )


class FakeExtractor:
    def __init__(
        self,
        name: str,
        outcome: ExtractedDocument | Exception,
        *,
        external_egress: bool = False,
    ) -> None:
        self.info = ProviderInfo(
            name=name,
            kind=ProviderKind.EXTRACTION,
            title=name,
            description="test",
            requires_api_key=False,
            external_egress=external_egress,
        )
        self.outcome = outcome
        self.calls = 0
        self.closed = False

    async def extract(self, url: str) -> ExtractedDocument:
        self.calls += 1
        if isinstance(self.outcome, Exception):
            raise self.outcome
        return self.outcome

    async def health_check(self) -> ProviderHealth:
        return ProviderHealth(ok=True, message=f"{self.info.name} ok")

    async def aclose(self) -> None:
        self.closed = True


class PolicyProbe:
    def __init__(self, error: Exception | None = None) -> None:
        self.calls: list[str] = []
        self._error = error

    async def __call__(self, url: str) -> None:
        self.calls.append(url)
        if self._error is not None:
            raise self._error


async def test_short_direct_extraction_uses_fallback() -> None:
    primary = FakeExtractor("http", _doc("http", "too short"))
    fallback = FakeExtractor("tinyfetch", _doc("tinyfetch", "x" * 500), external_egress=True)
    policy = PolicyProbe()
    router = HybridExtractor(primary, fallback, policy_check=policy, min_chars=200)
    doc = await router.extract(URL)
    assert doc.extraction_provider == "tinyfetch"
    assert primary.calls == 1
    assert fallback.calls == 1
    assert policy.calls == [URL]
    assert router.info.external_egress is True
    health = await router.health_check()
    assert health.ok is True
    assert "tinyfetch" in health.message
    await router.aclose()
    assert primary.closed is True
    assert fallback.closed is True


async def test_long_direct_extraction_does_not_call_fallback() -> None:
    primary = FakeExtractor("http", _doc("http", "x" * 500))
    fallback = FakeExtractor("tinyfetch", _doc("tinyfetch", "fallback"), external_egress=True)
    policy = PolicyProbe()
    router = HybridExtractor(primary, fallback, policy_check=policy, min_chars=200)
    doc = await router.extract(URL)
    assert doc.extraction_provider == "http"
    assert fallback.calls == 0
    assert policy.calls == []
    await router.aclose()


async def test_policy_and_http_failures_never_fall_back() -> None:
    for error in (
        FetchBlocked("robots", kind="robots"),
        FetchBlocked("private IP", kind="policy"),
        FetchFailed("HTTP 403", status_code=403),
    ):
        primary = FakeExtractor("http", error)
        fallback = FakeExtractor("tinyfetch", _doc("tinyfetch", "x" * 500), external_egress=True)
        policy = PolicyProbe()
        router = HybridExtractor(primary, fallback, policy_check=policy)
        with pytest.raises(type(error)):
            await router.extract(URL)
        assert fallback.calls == 0
        assert policy.calls == []
        await router.aclose()


async def test_extraction_error_or_unsupported_triggers_fallback() -> None:
    for primary_error in (
        ExtractionError("no readable text"),
        FetchUnsupported("unsupported content type: application/pdf"),
    ):
        primary = FakeExtractor("http", primary_error)
        fallback = FakeExtractor("tinyfetch", _doc("tinyfetch", "x" * 500), external_egress=True)
        policy = PolicyProbe()
        router = HybridExtractor(primary, fallback, policy_check=policy)
        doc = await router.extract(URL)
        assert doc.extraction_provider == "tinyfetch"
        assert fallback.calls == 1
        assert policy.calls == [URL]
        await router.aclose()


async def test_policy_check_failure_blocks_fallback() -> None:
    primary = FakeExtractor("http", ExtractionError("no text"))
    fallback = FakeExtractor("tinyfetch", _doc("tinyfetch", "x" * 500), external_egress=True)
    policy = PolicyProbe(FetchBlocked("Blocked by robots.txt", kind="robots"))
    router = HybridExtractor(primary, fallback, policy_check=policy)
    with pytest.raises(FetchBlocked) as excinfo:
        await router.extract(URL)
    assert excinfo.value.kind == "robots"
    assert fallback.calls == 0
    await router.aclose()


async def test_fallback_failure_keeps_short_primary_document() -> None:
    short = _doc("http", "short but usable")
    primary = FakeExtractor("http", short)
    for fallback_error in (
        ProviderTransientError("TinyFish down"),
        FetchFailed("TinyFetch error: timeout"),
        ExtractionError("empty"),
    ):
        fallback = FakeExtractor("tinyfetch", fallback_error, external_egress=True)
        policy = PolicyProbe()
        router = HybridExtractor(primary, fallback, policy_check=policy, min_chars=200)
        doc = await router.extract(URL)
        assert doc is short
        assert fallback.calls == 1
        await router.aclose()


class SequenceExtractor(FakeExtractor):
    def __init__(self, name: str, outcomes: list, *, external_egress: bool = True) -> None:
        super().__init__(name, outcomes[0], external_egress=external_egress)
        self._outcomes = list(outcomes)

    async def extract(self, url: str) -> ExtractedDocument:
        self.calls += 1
        outcome = self._outcomes.pop(0)
        if isinstance(outcome, Exception):
            raise outcome
        return outcome


async def test_fallback_transient_errors_are_retried_with_backoff() -> None:
    primary = FakeExtractor("http", ExtractionError("no readable text"))
    fallback = SequenceExtractor(
        "tinyfetch",
        [
            ProviderTransientError("503", retry_after=0.2),
            ProviderRateLimitedError("429", retry_after=1.5),
            _doc("tinyfetch", "x" * 500),
        ],
    )
    sleeps: list[float] = []

    async def fake_sleep(delay: float) -> None:
        sleeps.append(delay)

    policy = RetrySettings(
        max_attempts=3,
        base_delay_seconds=0.5,
        max_delay_seconds=10.0,
        jitter=0.0,
        circuit_failure_threshold=5,
        circuit_cooldown_seconds=60.0,
    )
    router = HybridExtractor(
        primary,
        fallback,
        policy_check=PolicyProbe(),
        retry_policy=policy,
        sleep=fake_sleep,
        rng=lambda: 0.5,
    )
    doc = await router.extract(URL)
    assert doc.extraction_provider == "tinyfetch"
    assert fallback.calls == 3
    assert sleeps == [pytest.approx(0.5), pytest.approx(1.5)]
    await router.aclose()


async def test_fallback_retry_exhaustion_and_non_retryable_errors() -> None:
    policy = RetrySettings(
        max_attempts=2,
        base_delay_seconds=0.0,
        max_delay_seconds=10.0,
        jitter=0.0,
        circuit_failure_threshold=10,
        circuit_cooldown_seconds=60.0,
    )
    sleeps: list[float] = []

    async def fake_sleep(delay: float) -> None:
        sleeps.append(delay)

    primary = FakeExtractor("http", ExtractionError("no readable text"))
    fallback = SequenceExtractor(
        "tinyfetch", [ProviderTransientError("503"), ProviderTransientError("503 again")]
    )
    router = HybridExtractor(
        primary,
        fallback,
        policy_check=PolicyProbe(),
        retry_policy=policy,
        sleep=fake_sleep,
    )
    with pytest.raises(FetchFailed) as excinfo:
        await router.extract(URL)
    assert "Fallback provider error" in str(excinfo.value)
    assert fallback.calls == 2
    assert sleeps == [0.0]
    await router.aclose()

    auth_fallback = SequenceExtractor("tinyfetch", [ProviderAuthError("bad key")])
    router = HybridExtractor(
        FakeExtractor("http", ExtractionError("no text")),
        auth_fallback,
        policy_check=PolicyProbe(),
        retry_policy=policy,
        sleep=fake_sleep,
    )
    with pytest.raises(FetchFailed):
        await router.extract(URL)
    assert auth_fallback.calls == 1  # auth errors are not retried
    await router.aclose()


async def test_fallback_extraction_error_is_not_misclassified_as_fetch_failed() -> None:
    primary = FakeExtractor(
        "http", FetchUnsupported("unsupported content type: application/pdf")
    )
    fallback = FakeExtractor("tinyfetch", ExtractionError("no readable text"), external_egress=True)
    router = HybridExtractor(primary, fallback, policy_check=PolicyProbe())
    with pytest.raises(ExtractionError) as excinfo:
        await router.extract(URL)
    assert "Fallback extraction failed" in str(excinfo.value)
    await router.aclose()


async def test_fallback_failure_when_primary_failed_raises_fetch_failed() -> None:
    primary = FakeExtractor("http", ExtractionError("no readable text"))
    fallback = FakeExtractor(
        "tinyfetch", ProviderTransientError("TinyFish down"), external_egress=True
    )
    router = HybridExtractor(primary, fallback, policy_check=PolicyProbe())
    with pytest.raises(FetchFailed) as excinfo:
        await router.extract(URL)
    assert "TinyFish down" in str(excinfo.value)
    await router.aclose()


async def test_fallback_empty_text_falls_back_to_primary_or_raises() -> None:
    empty_fallback = FakeExtractor("tinyfetch", _doc("tinyfetch", "   "), external_egress=True)
    short = _doc("http", "short primary")
    router = HybridExtractor(
        FakeExtractor("http", short),
        empty_fallback,
        policy_check=PolicyProbe(),
        min_chars=200,
    )
    assert (await router.extract(URL)) is short
    await router.aclose()

    router = HybridExtractor(
        FakeExtractor("http", ExtractionError("no text")),
        FakeExtractor("tinyfetch", _doc("tinyfetch", "  "), external_egress=True),
        policy_check=PolicyProbe(),
    )
    with pytest.raises(ExtractionError):
        await router.extract(URL)
    await router.aclose()


async def test_failed_fallback_attempts_are_reported_to_attempt_sink() -> None:
    policy = RetrySettings(
        max_attempts=2,
        base_delay_seconds=0.0,
        max_delay_seconds=10.0,
        jitter=0.0,
        circuit_failure_threshold=10,
        circuit_cooldown_seconds=60.0,
    )
    attempts: list = []

    async def fake_sleep(delay: float) -> None:
        return None

    primary = FakeExtractor("http", ExtractionError("no readable text"))
    fallback = SequenceExtractor(
        "tinyfetch",
        [ProviderTransientError("503"), FetchFailed("TinyFetch error: timeout", status_code=504)],
    )
    router = HybridExtractor(
        primary,
        fallback,
        policy_check=PolicyProbe(),
        retry_policy=policy,
        sleep=fake_sleep,
        attempt_sink=attempts.append,
    )
    with pytest.raises(FetchFailed):
        await router.extract(URL)
    assert len(attempts) == 2
    assert attempts[0].provider == "tinyfetch"
    assert attempts[0].attempt == 1
    assert "ProviderTransientError: 503" in attempts[0].error
    assert attempts[1].attempt == 2
    assert "FetchFailed: TinyFetch error: timeout" in attempts[1].error
    assert all(item.url == URL and item.latency_ms >= 0 for item in attempts)

    # Detaching the sink stops reporting.
    router.set_attempt_sink(None)
    attempts.clear()
    single = FakeExtractor("tinyfetch", ProviderAuthError("bad key"), external_egress=True)
    router = HybridExtractor(
        FakeExtractor("http", ExtractionError("no text")),
        single,
        policy_check=PolicyProbe(),
        attempt_sink=attempts.append,
    )
    with pytest.raises(FetchFailed):
        await router.extract(URL)
    assert len(attempts) == 1
    assert "ProviderAuthError: bad key" in attempts[0].error
    router.set_attempt_sink(None)
    with pytest.raises(FetchFailed):
        await router.extract(URL)
    assert len(attempts) == 1
    await router.aclose()


async def test_without_fallback_primary_behaviour_is_unchanged() -> None:
    long_doc = _doc("http", "x" * 500)
    router = HybridExtractor(FakeExtractor("http", long_doc))
    assert router.info.external_egress is False
    assert (await router.extract(URL)) is long_doc
    await router.aclose()

    error = ExtractionError("no text")
    router = HybridExtractor(FakeExtractor("http", error))
    with pytest.raises(ExtractionError):
        await router.extract(URL)
    await router.aclose()
