# SPDX-License-Identifier: AGPL-3.0-only
"""Provider contracts and normalised result types."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Protocol, runtime_checkable

from osint_scraper.domain.enums import ProviderKind


@dataclass(frozen=True)
class ProviderInfo:
    """Static description of a provider, used for discovery and disclosure."""

    name: str
    kind: ProviderKind
    title: str
    description: str
    requires_api_key: bool
    external_egress: bool
    env_vars: tuple[str, ...] = ()
    default_base_url: str | None = None
    requires_model: bool = False


@dataclass(frozen=True)
class ProviderHealth:
    ok: bool
    message: str


@dataclass(frozen=True)
class SearchHit:
    title: str
    url: str
    snippet: str = ""
    score: float | None = None
    published_at: str | None = None


@dataclass(frozen=True)
class SearchResponse:
    query: str
    hits: list[SearchHit]
    provider: str


@dataclass(frozen=True)
class ExtractedDocument:
    url: str
    final_url: str
    title: str | None
    author: str | None
    published_at: str | None
    site_name: str | None
    description: str | None
    text: str
    content_type: str
    status_code: int
    extraction_provider: str
    raw_html: str | None = None
    provider_metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class LLMMessage:
    role: str
    content: str


@dataclass(frozen=True)
class LLMResponse:
    text: str
    model: str
    provider: str
    usage: dict[str, int] = field(default_factory=dict)


@runtime_checkable
class SearchProvider(Protocol):
    info: ProviderInfo

    async def search(
        self, query: str, *, max_results: int = 5, options: dict[str, Any] | None = None
    ) -> SearchResponse: ...

    async def health_check(self) -> ProviderHealth: ...

    async def aclose(self) -> None: ...


@runtime_checkable
class ExtractionProvider(Protocol):
    info: ProviderInfo

    async def extract(self, url: str) -> ExtractedDocument: ...

    async def health_check(self) -> ProviderHealth: ...

    async def aclose(self) -> None: ...


@runtime_checkable
class LLMProvider(Protocol):
    info: ProviderInfo

    async def complete(
        self,
        messages: list[LLMMessage],
        *,
        model: str | None = None,
        json_schema: dict[str, Any] | None = None,
        temperature: float = 0.0,
    ) -> LLMResponse: ...

    async def health_check(self) -> ProviderHealth: ...

    async def aclose(self) -> None: ...
