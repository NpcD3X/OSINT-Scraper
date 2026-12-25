# SPDX-License-Identifier: AGPL-3.0-only
"""Direct HTTP extraction adapter (policy-bound fetch + readability parsing)."""

from __future__ import annotations

import httpx

from osint_scraper.config.settings import HttpSettings
from osint_scraper.content.extract import extract_page
from osint_scraper.content.fetcher import SafeFetcher
from osint_scraper.domain.enums import ProviderKind
from osint_scraper.providers.base import (
    ExtractedDocument,
    ProviderHealth,
    ProviderInfo,
)
from osint_scraper.security.netguard import Resolver


class DirectHttpExtractor:
    info = ProviderInfo(
        name="http",
        kind=ProviderKind.EXTRACTION,
        title="Direct HTTP",
        description=(
            "Fetches public pages directly and extracts readable text. No API key, "
            "no third-party egress; respects robots.txt, rate limits and SSRF guards."
        ),
        requires_api_key=False,
        external_egress=False,
    )

    def __init__(
        self,
        settings: HttpSettings,
        *,
        resolver: Resolver | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._fetcher = SafeFetcher(settings, resolver=resolver, transport=transport)

    async def check_policy(self, url: str) -> None:
        """Validate URL/SSRF/robots policy without fetching the page."""
        await self._fetcher.check_policy(url)

    async def extract(self, url: str) -> ExtractedDocument:
        response = await self._fetcher.fetch_page(url)
        main_type = response.content_type.split(";", 1)[0].strip().lower()
        page = extract_page(response.text, response.final_url, content_type=response.content_type)
        return ExtractedDocument(
            url=url,
            final_url=response.final_url,
            title=page.title,
            author=page.author,
            published_at=page.published_at,
            site_name=page.site_name,
            description=page.description,
            text=page.text,
            content_type=response.content_type,
            status_code=response.status_code,
            extraction_provider=self.info.name,
            raw_html=response.text if main_type in {"text/html", "application/xhtml+xml"} else None,
        )

    async def health_check(self) -> ProviderHealth:
        return ProviderHealth(
            ok=True,
            message="Direct HTTP extractor is ready (no API key required).",
        )

    async def aclose(self) -> None:
        await self._fetcher.aclose()
