# SPDX-License-Identifier: AGPL-3.0-only
"""TinyFetch (TinyFish) extraction adapter.

Docs: https://docs.tinyfish.ai/tinyfetch/api/fetch
Endpoint: POST https://api.fetch.tinyfish.ai with the ``X-API-Key`` header.

TinyFetch is a third-party extraction service: the target URL leaves the
machine and TinyFish fetches/renders the page. The research pipeline only calls
it through :class:`HybridExtractor`, after the direct policy-bound fetch allowed
the URL and direct HTTP extraction was unsupported, empty or below the minimum
character threshold. Policy-blocked URLs are never sent to TinyFish.
"""

from __future__ import annotations

from typing import Any

import httpx

from osint_scraper import __version__
from osint_scraper.content.extract import ExtractionError
from osint_scraper.content.fetcher import FetchFailed
from osint_scraper.domain.enums import ProviderKind
from osint_scraper.providers.base import (
    ExtractedDocument,
    ProviderHealth,
    ProviderInfo,
)
from osint_scraper.providers.errors import (
    ProviderAuthError,
    ProviderBadResponseError,
    ProviderQuotaError,
    ProviderRateLimitedError,
    ProviderTransientError,
)
from osint_scraper.providers.resilience import parse_retry_after

DEFAULT_BASE_URL = "https://api.fetch.tinyfish.ai"


class TinyFishExtractor:
    info = ProviderInfo(
        name="tinyfetch",
        kind=ProviderKind.EXTRACTION,
        title="TinyFetch (TinyFish)",
        description=(
            "TinyFish TinyFetch API: fetches/renders a URL and returns clean markdown. "
            "Third-party egress: URLs are sent to TinyFish. Requires a TinyFish API key. "
            "Free on the Hobby plan up to a daily allowance."
        ),
        requires_api_key=True,
        external_egress=True,
        env_vars=("TINYFISH_API_KEY", "OSINT_SCRAPER_TINYFISH_API_KEY"),
        default_base_url=DEFAULT_BASE_URL,
    )

    def __init__(
        self,
        api_key: str,
        *,
        base_url: str | None = None,
        timeout_seconds: float = 150.0,
        per_url_timeout_ms: int | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        if not api_key or not api_key.strip():
            raise ValueError("TinyFish API key must not be empty.")
        self._api_key = api_key.strip()
        self._base_url = (base_url or DEFAULT_BASE_URL).rstrip("/")
        if per_url_timeout_ms is not None and not (1 <= per_url_timeout_ms <= 110_000):
            raise ValueError("per_url_timeout_ms must be between 1 and 110000.")
        self._per_url_timeout_ms = per_url_timeout_ms
        self._owns_client = client is None
        self._client = client or httpx.AsyncClient(
            transport=transport,
            timeout=httpx.Timeout(timeout_seconds),
            headers={
                "User-Agent": f"OSINT-Scraper/{__version__}",
                "Accept": "application/json",
            },
        )

    @staticmethod
    def _raise_for_status(response: httpx.Response) -> None:
        status = response.status_code
        if status < 400:
            return
        retry_after = parse_retry_after(response.headers.get("retry-after"))
        if status == 401:
            raise ProviderAuthError("TinyFish rejected the API key (HTTP 401).")
        if status in (402, 403):
            raise ProviderQuotaError(
                f"TinyFish refused the request for quota/billing reasons (HTTP {status})."
            )
        if status == 429:
            raise ProviderRateLimitedError(
                "TinyFish rate limit or daily allowance reached (HTTP 429).",
                retry_after=retry_after,
            )
        if status >= 500 or status == 408:
            raise ProviderTransientError(
                f"TinyFish server error (HTTP {status}).", retry_after=retry_after
            )
        raise ProviderBadResponseError(f"TinyFetch request rejected (HTTP {status}).")

    async def extract(self, url: str) -> ExtractedDocument:
        payload: dict[str, Any] = {"urls": [url], "format": "markdown"}
        if self._per_url_timeout_ms is not None:
            payload["per_url_timeout_ms"] = self._per_url_timeout_ms
        try:
            response = await self._client.post(
                self._base_url,
                json=payload,
                headers={"X-API-Key": self._api_key},
            )
        except httpx.TimeoutException as exc:
            raise ProviderTransientError("TinyFetch request timed out.") from exc
        except httpx.HTTPError as exc:
            raise ProviderTransientError("TinyFetch request failed.") from exc
        self._raise_for_status(response)
        try:
            data = response.json()
        except ValueError as exc:
            raise ProviderBadResponseError("TinyFetch returned invalid JSON.") from exc
        if not isinstance(data, dict):
            raise ProviderBadResponseError("TinyFetch returned a non-object response.")
        errors = data.get("errors")
        results = data.get("results")
        if isinstance(errors, list) and errors:
            error_item = next(
                (
                    item
                    for item in errors
                    if isinstance(item, dict) and item.get("url") == url
                ),
                errors[0] if isinstance(errors[0], dict) else None,
            )
            if isinstance(error_item, dict):
                code = str(error_item.get("error") or "unknown_error")
                status = error_item.get("status")
                raise FetchFailed(
                    f"TinyFetch error: {code}",
                    status_code=int(status) if isinstance(status, int) else None,
                )
            raise FetchFailed("TinyFetch returned a per-URL error.")
        if not isinstance(results, list) or not results:
            raise ProviderBadResponseError("TinyFetch response is missing results.")
        result = next(
            (item for item in results if isinstance(item, dict) and item.get("url") == url),
            results[0] if isinstance(results[0], dict) else None,
        )
        if not isinstance(result, dict):
            raise ProviderBadResponseError("TinyFetch returned a malformed result.")
        text = result.get("text")
        if not isinstance(text, str) or not text.strip():
            raise ExtractionError("TinyFetch returned no readable text.")
        published = result.get("published_date")
        final_url = result.get("final_url")
        title = result.get("title")
        author = result.get("author")
        description = result.get("description")
        metadata: dict[str, Any] = {}
        if result.get("language"):
            metadata["language"] = result["language"]
        if data.get("request_id"):
            metadata["tinyfish_request_id"] = data["request_id"]
        latency_ms = result.get("latency_ms")
        if isinstance(latency_ms, (int, float)) and not isinstance(latency_ms, bool):
            metadata["latency_ms"] = int(latency_ms)
        return ExtractedDocument(
            url=url,
            final_url=str(final_url) if isinstance(final_url, str) and final_url else url,
            title=str(title) if isinstance(title, str) and title else None,
            author=str(author) if isinstance(author, str) and author else None,
            published_at=str(published) if isinstance(published, str) and published else None,
            site_name=None,
            description=str(description) if isinstance(description, str) and description else None,
            text=text,
            content_type="text/markdown",
            status_code=200,
            extraction_provider=self.info.name,
            raw_html=None,
            provider_metadata=metadata,
        )

    async def health_check(self) -> ProviderHealth:
        """Fetch one tiny public page (may count toward the daily allowance)."""
        try:
            await self.extract("https://example.com")
        except Exception as exc:
            return ProviderHealth(ok=False, message=str(exc))
        return ProviderHealth(
            ok=True,
            message=(
                "TinyFetch responded successfully (one TinyFish fetch request may count "
                "toward your plan allowance)."
            ),
        )

    async def aclose(self) -> None:
        if self._owns_client:
            await self._client.aclose()
