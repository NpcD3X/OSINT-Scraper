# SPDX-License-Identifier: AGPL-3.0-only
"""Policy-aware extraction router: direct HTTP first, optional TinyFetch fallback.

Fallback rules (strict):

* ``FetchBlocked`` (robots.txt / SSRF / policy) from the primary is final —
  the URL is never sent to a fallback provider.
* ``FetchFailed`` (HTTP errors, network failures, timeouts) from the primary is
  final — fallback is not used to bypass a site returning errors/bot blocks.
* Fallback is only attempted when the direct fetch was allowed by policy and
  extraction was unsupported, empty, failed with an extraction error, or the
  direct text is shorter than ``min_chars``.
* Before calling the fallback, the URL policy (valid public URL, public DNS,
  robots.txt) is checked again; a blocked result raises ``FetchBlocked``.
* If the primary produced a short but usable document and the fallback fails,
  the primary document is kept. If the primary failed and the fallback fails,
  a ``FetchFailed`` is raised so the source is recorded as fetch_failed.
"""

from __future__ import annotations

import asyncio
import logging
import random
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass

from osint_scraper.config.settings import RetrySettings
from osint_scraper.content.extract import ExtractionError
from osint_scraper.content.fetcher import (
    FetchBlocked,
    FetchError,
    FetchFailed,
    FetchUnsupported,
)
from osint_scraper.domain.enums import ProviderKind
from osint_scraper.providers.base import (
    ExtractedDocument,
    ExtractionProvider,
    ProviderHealth,
    ProviderInfo,
)
from osint_scraper.providers.errors import (
    ProviderCircuitOpenError,
    ProviderError,
    ProviderRateLimitedError,
    ProviderTransientError,
)
from osint_scraper.providers.resilience import CircuitBreaker, compute_backoff_delay

logger = logging.getLogger("osint_scraper.extraction")


@dataclass(frozen=True)
class FallbackAttempt:
    """One failed attempt against the fallback extraction provider.

    Successful fallback results are reported by the engine from the returned
    ``ExtractedDocument``; only failures need this side channel.
    """

    provider: str
    url: str
    attempt: int
    latency_ms: int
    error: str


AttemptSink = Callable[[FallbackAttempt], None]


class HybridExtractor:
    """Direct extraction with an optional policy-checked fallback extractor."""

    def __init__(
        self,
        primary: ExtractionProvider,
        fallback: ExtractionProvider | None = None,
        *,
        policy_check: Callable[[str], Awaitable[None]] | None = None,
        min_chars: int = 200,
        retry_policy: RetrySettings | None = None,
        sleep: Callable[[float], Awaitable[None]] | None = None,
        rng: Callable[[], float] | None = None,
        attempt_sink: AttemptSink | None = None,
    ) -> None:
        self._primary = primary
        self._fallback = fallback
        self._policy_check = policy_check
        self._min_chars = max(0, min_chars)
        self._retry_policy = retry_policy
        self._sleep = sleep if sleep is not None else asyncio.sleep
        self._rng = rng if rng is not None else random.random
        self._attempt_sink = attempt_sink
        self._breaker: CircuitBreaker | None = None
        if fallback is not None and retry_policy is not None:
            self._breaker = CircuitBreaker(
                failure_threshold=retry_policy.circuit_failure_threshold,
                cooldown_seconds=retry_policy.circuit_cooldown_seconds,
            )
        fallback_egress = bool(fallback is not None and fallback.info.external_egress)
        self.info = ProviderInfo(
            name="hybrid",
            kind=ProviderKind.EXTRACTION,
            title="Direct HTTP + fallback extraction",
            description=(
                "Direct policy-bound HTTP extraction with an optional third-party "
                "fallback for JS-heavy/unsupported pages."
            ),
            requires_api_key=False,
            external_egress=fallback_egress,
        )

    @property
    def fallback_provider_name(self) -> str | None:
        """Name of the configured fallback provider, if any."""
        return self._fallback.info.name if self._fallback is not None else None

    def set_attempt_sink(self, sink: AttemptSink | None) -> None:
        """Bind (or clear) a per-run observer for failed fallback attempts."""
        self._attempt_sink = sink

    def _report_failure(
        self, url: str, attempt: int, latency_ms: int, exc: BaseException
    ) -> None:
        sink = self._attempt_sink
        if sink is None or self._fallback is None:
            return
        try:
            sink(
                FallbackAttempt(
                    provider=self._fallback.info.name,
                    url=url,
                    attempt=attempt,
                    latency_ms=latency_ms,
                    error=f"{type(exc).__name__}: {exc}",
                )
            )
        except Exception:  # pragma: no cover - observer errors must not break extraction
            logger.exception("Fallback attempt observer failed")

    async def extract(self, url: str) -> ExtractedDocument:
        primary_doc: ExtractedDocument | None = None
        primary_exc: Exception | None = None
        try:
            primary_doc = await self._primary.extract(url)
        except (FetchBlocked, FetchFailed):
            raise
        except (FetchUnsupported, ExtractionError) as exc:
            primary_exc = exc

        if self._fallback is None:
            if primary_doc is not None:
                return primary_doc
            if primary_exc is not None:
                raise primary_exc
            raise ExtractionError("Direct extraction returned no document.")  # pragma: no cover

        if primary_doc is not None and len(primary_doc.text.strip()) >= self._min_chars:
            return primary_doc

        if self._policy_check is not None:
            await self._policy_check(url)

        try:
            fallback_doc = await self._extract_fallback(url)
        except ExtractionError as exc:
            logger.warning("Fallback extraction failed for %s: %s", url, exc)
            if primary_doc is not None:
                return primary_doc
            raise ExtractionError(f"Fallback extraction failed: {exc}") from exc
        except FetchError as exc:
            logger.warning("Fallback fetch failed for %s: %s", url, exc)
            if primary_doc is not None:
                return primary_doc
            if isinstance(exc, (FetchFailed, FetchBlocked)):
                raise
            raise FetchFailed(f"Fallback extraction failed: {exc}") from exc
        except ProviderError as exc:
            logger.warning("Fallback provider error for %s: %s", url, exc)
            if primary_doc is not None:
                return primary_doc
            raise FetchFailed(f"Fallback provider error: {exc}") from exc

        if not fallback_doc.text.strip():
            if primary_doc is not None:
                return primary_doc
            raise ExtractionError("Fallback extraction returned no readable text.")
        return fallback_doc

    async def _extract_fallback(self, url: str) -> ExtractedDocument:
        """Call the fallback, retrying only provider-level retryable errors."""
        assert self._fallback is not None
        policy = self._retry_policy
        if policy is None or policy.max_attempts <= 1:
            started = time.monotonic()
            try:
                return await self._fallback.extract(url)
            except Exception as exc:
                latency_ms = int((time.monotonic() - started) * 1000)
                self._report_failure(url, 1, latency_ms, exc)
                raise
        breaker = self._breaker
        attempts = 0
        while True:
            if breaker is not None and not breaker.allow_request():
                raise ProviderCircuitOpenError(
                    f"Circuit breaker open for {self._fallback.info.name}."
                )
            attempts += 1
            started = time.monotonic()
            try:
                document = await self._fallback.extract(url)
            except (ProviderTransientError, ProviderRateLimitedError) as exc:
                latency_ms = int((time.monotonic() - started) * 1000)
                self._report_failure(url, attempts, latency_ms, exc)
                if breaker is not None:
                    breaker.record_failure()
                if breaker is not None and breaker.is_open:
                    raise ProviderCircuitOpenError(
                        f"Circuit breaker opened for {self._fallback.info.name} "
                        f"after {attempts} failed attempt(s)."
                    ) from exc
                if attempts >= policy.max_attempts:
                    raise
                delay = compute_backoff_delay(
                    attempts,
                    policy,
                    rand=self._rng,
                    retry_after=getattr(exc, "retry_after", None),
                )
                logger.info(
                    "Retrying fallback extraction with %s after attempt %d/%d in %.2fs: %s",
                    self._fallback.info.name,
                    attempts,
                    policy.max_attempts,
                    delay,
                    exc,
                )
                await self._sleep(delay)
            except Exception as exc:
                # Non-retryable provider/fetch errors are final for this attempt.
                latency_ms = int((time.monotonic() - started) * 1000)
                self._report_failure(url, attempts, latency_ms, exc)
                raise
            else:
                if breaker is not None:
                    breaker.record_success()
                return document

    async def health_check(self) -> ProviderHealth:
        health = await self._primary.health_check()
        if not health.ok or self._fallback is None:
            return health
        return ProviderHealth(
            ok=health.ok,
            message=(
                f"{health.message} Fallback provider {self._fallback.info.name} is "
                "configured for short/unsupported pages."
            ),
        )

    async def aclose(self) -> None:
        await self._primary.aclose()
        if self._fallback is not None:
            await self._fallback.aclose()
