# SPDX-License-Identifier: AGPL-3.0-only
"""TinySearch (TinyFish) web-search API adapter.

Docs: https://docs.tinyfish.ai/tinysearch/api/search
Endpoint: GET https://api.search.tinyfish.ai with the ``X-API-Key`` header.
"""

from __future__ import annotations

from typing import Any

import httpx

from osint_scraper import __version__
from osint_scraper.domain.enums import ProviderKind
from osint_scraper.providers.base import (
    ProviderHealth,
    ProviderInfo,
    SearchHit,
    SearchResponse,
)
from osint_scraper.providers.errors import (
    ProviderAuthError,
    ProviderBadResponseError,
    ProviderQuotaError,
    ProviderRateLimitedError,
    ProviderTransientError,
)
from osint_scraper.providers.resilience import parse_retry_after

DEFAULT_BASE_URL = "https://api.search.tinyfish.ai"

_ALLOWED_OPTION_KEYS = (
    "location",
    "language",
    "purpose",
    "domain_type",
    "page",
    "recency_minutes",
    "after_date",
    "before_date",
    "pub_year_min",
    "pub_year_max",
)


class TinySearchProvider:
    info = ProviderInfo(
        name="tinysearch",
        kind=ProviderKind.SEARCH,
        title="TinySearch (TinyFish)",
        description=(
            "TinyFish TinySearch API. Sends queries to TinyFish; requires a TinyFish API key. "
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
        timeout_seconds: float = 30.0,
        transport: httpx.AsyncBaseTransport | None = None,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        if not api_key or not api_key.strip():
            raise ValueError("TinyFish API key must not be empty.")
        self._api_key = api_key.strip()
        self._base_url = (base_url or DEFAULT_BASE_URL).rstrip("/")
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
        raise ProviderBadResponseError(f"TinySearch request rejected (HTTP {status}).")

    async def search(
        self,
        query: str,
        *,
        max_results: int = 5,
        options: dict[str, Any] | None = None,
    ) -> SearchResponse:
        options = options or {}
        params: dict[str, Any] = {"query": query}
        for key in _ALLOWED_OPTION_KEYS:
            value = options.get(key)
            if value is not None:
                params[key] = value
        for key in ("include_domains", "exclude_domains"):
            value = options.get(key)
            if isinstance(value, (list, tuple)):
                params[key] = ",".join(str(item) for item in value)
            elif value:
                params[key] = str(value)
        try:
            response = await self._client.get(
                self._base_url,
                params=params,
                headers={"X-API-Key": self._api_key},
            )
        except httpx.TimeoutException as exc:
            raise ProviderTransientError("TinySearch request timed out.") from exc
        except httpx.HTTPError as exc:
            raise ProviderTransientError("TinySearch request failed.") from exc
        self._raise_for_status(response)
        try:
            data = response.json()
        except ValueError as exc:
            raise ProviderBadResponseError("TinySearch returned invalid JSON.") from exc
        if not isinstance(data, dict) or not isinstance(data.get("results"), list):
            raise ProviderBadResponseError("TinySearch response is missing a results list.")
        hits: list[SearchHit] = []
        for item in data["results"]:
            if not isinstance(item, dict):
                continue
            url = item.get("url")
            if not isinstance(url, str) or not url.strip():
                continue
            title = item.get("title")
            snippet = item.get("snippet")
            date = item.get("date")
            hits.append(
                SearchHit(
                    title=str(title).strip() if title else url.strip(),
                    url=url.strip(),
                    snippet=str(snippet).strip() if snippet else "",
                    score=None,
                    published_at=str(date).strip() if date else None,
                )
            )
        return SearchResponse(query=query, hits=hits[:max_results], provider=self.info.name)

    async def health_check(self) -> ProviderHealth:
        """Run one minimal TinySearch request (may count toward the daily allowance)."""
        try:
            await self.search("open source osint", max_results=1)
        except Exception as exc:
            return ProviderHealth(ok=False, message=str(exc))
        return ProviderHealth(
            ok=True,
            message=(
                "TinySearch responded successfully (one TinyFish search request may count "
                "toward your plan allowance)."
            ),
        )

    async def aclose(self) -> None:
        if self._owns_client:
            await self._client.aclose()
