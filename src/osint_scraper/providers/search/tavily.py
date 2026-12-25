# SPDX-License-Identifier: AGPL-3.0-only
"""Tavily search API adapter.

Uses only the public HTTP API; no vendor SDK. The API key is sent as an
``Authorization: Bearer`` header (per the current Tavily API reference) and
is never logged.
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

DEFAULT_BASE_URL = "https://api.tavily.com"


class TavilySearchProvider:
    info = ProviderInfo(
        name="tavily",
        kind=ProviderKind.SEARCH,
        title="Tavily",
        description="Web search API. Sends queries to Tavily; requires an API key.",
        requires_api_key=True,
        external_egress=True,
        env_vars=("TAVILY_API_KEY", "OSINT_SCRAPER_TAVILY_API_KEY"),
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
            raise ValueError("Tavily API key must not be empty.")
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
        if status in (401, 403):
            raise ProviderAuthError(f"Tavily rejected the API key (HTTP {status}).")
        if status in (432, 433):
            raise ProviderQuotaError(
                f"Tavily key/plan usage limit exceeded (HTTP {status})."
            )
        if status in (429, 434):
            raise ProviderRateLimitedError(
                f"Tavily rate limit/capacity reached (HTTP {status}).",
                retry_after=retry_after,
            )
        if status >= 500 or status == 408:
            raise ProviderTransientError(
                f"Tavily server error (HTTP {status}).", retry_after=retry_after
            )
        raise ProviderBadResponseError(f"Tavily request rejected (HTTP {status}).")

    async def search(
        self,
        query: str,
        *,
        max_results: int = 5,
        options: dict[str, Any] | None = None,
    ) -> SearchResponse:
        options = options or {}
        search_depth = str(options.get("search_depth", "basic"))
        payload: dict[str, Any] = {
            "query": query,
            "max_results": max(1, min(int(max_results), 20)),
            "search_depth": search_depth,
            "include_answer": False,
            "include_raw_content": False,
        }
        for key in ("topic", "days", "include_domains", "exclude_domains"):
            if key in options:
                payload[key] = options[key]
        try:
            response = await self._client.post(
                f"{self._base_url}/search",
                json=payload,
                headers={"Authorization": f"Bearer {self._api_key}"},
            )
        except httpx.TimeoutException as exc:
            raise ProviderTransientError("Tavily request timed out.") from exc
        except httpx.HTTPError as exc:
            raise ProviderTransientError("Tavily request failed.") from exc
        self._raise_for_status(response)
        try:
            data = response.json()
        except ValueError as exc:
            raise ProviderBadResponseError("Tavily returned invalid JSON.") from exc
        raw_results = data.get("results") if isinstance(data, dict) else None
        if not isinstance(raw_results, list):
            raise ProviderBadResponseError("Tavily response is missing a results list.")
        hits: list[SearchHit] = []
        for item in raw_results:
            if not isinstance(item, dict):
                continue
            url = item.get("url")
            if not isinstance(url, str) or not url.strip():
                continue
            title = item.get("title")
            snippet = item.get("content")
            score = item.get("score")
            hits.append(
                SearchHit(
                    title=str(title).strip() if title else url,
                    url=url.strip(),
                    snippet=str(snippet).strip() if snippet else "",
                    score=float(score) if isinstance(score, (int, float)) else None,
                )
            )
        return SearchResponse(query=query, hits=hits[:max_results], provider=self.info.name)

    async def health_check(self) -> ProviderHealth:
        """Run a minimal one-result basic search (consumes one API credit)."""
        try:
            await self.search("osint scraper", max_results=1, options={"search_depth": "basic"})
        except Exception as exc:
            return ProviderHealth(ok=False, message=str(exc))
        return ProviderHealth(
            ok=True,
            message="Tavily responded successfully (one basic search credit was used).",
        )

    async def aclose(self) -> None:
        if self._owns_client:
            await self._client.aclose()
