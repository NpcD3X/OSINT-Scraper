# SPDX-License-Identifier: AGPL-3.0-only
"""Deterministic in-memory search provider for tests and offline development."""

from __future__ import annotations

from collections.abc import Callable, Iterable
from typing import Any

from osint_scraper.domain.enums import ProviderKind
from osint_scraper.providers.base import (
    ProviderHealth,
    ProviderInfo,
    SearchHit,
    SearchResponse,
)


class MockSearchProvider:
    info = ProviderInfo(
        name="mock",
        kind=ProviderKind.SEARCH,
        title="Mock search (testing only)",
        description="Deterministic fixture provider. Makes no network requests.",
        requires_api_key=False,
        external_egress=False,
    )

    def __init__(
        self,
        hits: Iterable[SearchHit] = (),
        *,
        responder: Callable[[str, int], list[SearchHit]] | None = None,
    ) -> None:
        self._hits = list(hits)
        self._responder = responder
        self.queries: list[str] = []

    async def search(
        self,
        query: str,
        *,
        max_results: int = 5,
        options: dict[str, Any] | None = None,
    ) -> SearchResponse:
        self.queries.append(query)
        if self._responder is not None:
            hits = self._responder(query, max_results)
        else:
            hits = self._hits[:max_results]
        return SearchResponse(query=query, hits=list(hits), provider=self.info.name)

    async def health_check(self) -> ProviderHealth:
        return ProviderHealth(ok=True, message="Mock search provider is ready.")

    async def aclose(self) -> None:
        return None
