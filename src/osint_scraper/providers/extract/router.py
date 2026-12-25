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

import logging
from collections.abc import Awaitable, Callable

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
from osint_scraper.providers.errors import ProviderError

logger = logging.getLogger("osint_scraper.extraction")


class HybridExtractor:
    """Direct extraction with an optional policy-checked fallback extractor."""

    def __init__(
        self,
        primary: ExtractionProvider,
        fallback: ExtractionProvider | None = None,
        *,
        policy_check: Callable[[str], Awaitable[None]] | None = None,
        min_chars: int = 200,
    ) -> None:
        self._primary = primary
        self._fallback = fallback
        self._policy_check = policy_check
        self._min_chars = max(0, min_chars)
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
            fallback_doc = await self._fallback.extract(url)
        except (FetchError, ExtractionError, ProviderError) as exc:
            logger.warning("Fallback extraction failed for %s: %s", url, exc)
            if primary_doc is not None:
                return primary_doc
            raise FetchFailed(f"Fallback extraction failed: {exc}") from exc

        if not fallback_doc.text.strip():
            if primary_doc is not None:
                return primary_doc
            raise ExtractionError("Fallback extraction returned no readable text.")
        return fallback_doc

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
