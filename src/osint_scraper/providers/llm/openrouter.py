# SPDX-License-Identifier: AGPL-3.0-only
"""OpenRouter LLM adapter (OpenAI-compatible chat completions)."""

from __future__ import annotations

from typing import Any

import httpx

from osint_scraper import __version__
from osint_scraper.domain.enums import ProviderKind
from osint_scraper.providers.base import LLMMessage, LLMResponse, ProviderHealth, ProviderInfo
from osint_scraper.providers.errors import (
    ProviderAuthError,
    ProviderBadResponseError,
    ProviderNotConfiguredError,
    ProviderQuotaError,
    ProviderRateLimitedError,
    ProviderTransientError,
)
from osint_scraper.providers.resilience import parse_retry_after

DEFAULT_BASE_URL = "https://openrouter.ai/api/v1"


class OpenRouterProvider:
    info = ProviderInfo(
        name="openrouter",
        kind=ProviderKind.LLM,
        title="OpenRouter",
        description="External LLM API. Sends prompts/content to OpenRouter and the chosen model provider.",
        requires_api_key=True,
        external_egress=True,
        env_vars=("OPENROUTER_API_KEY", "OSINT_SCRAPER_OPENROUTER_API_KEY"),
        default_base_url=DEFAULT_BASE_URL,
        requires_model=True,
    )

    def __init__(
        self,
        api_key: str,
        *,
        default_model: str | None = None,
        base_url: str | None = None,
        timeout_seconds: float = 90.0,
        transport: httpx.AsyncBaseTransport | None = None,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        if not api_key or not api_key.strip():
            raise ValueError("OpenRouter API key must not be empty.")
        self._api_key = api_key.strip()
        self._default_model = default_model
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

    def _headers(self) -> dict[str, str]:
        return {
            "Authorization": f"Bearer {self._api_key}",
            "HTTP-Referer": "https://github.com/NpcD3X/OSINT-Scraper",
            "X-Title": "OSINT-Scraper",
        }

    @staticmethod
    def _raise_for_status(response: httpx.Response) -> None:
        status = response.status_code
        if status < 400:
            return
        retry_after = parse_retry_after(response.headers.get("retry-after"))
        if status in (401, 403):
            raise ProviderAuthError(f"OpenRouter rejected the API key (HTTP {status}).")
        if status == 402:
            raise ProviderQuotaError("OpenRouter reports insufficient credits (HTTP 402).")
        if status == 429:
            raise ProviderRateLimitedError(
                "OpenRouter rate limit reached (HTTP 429).", retry_after=retry_after
            )
        if status >= 500 or status == 408:
            raise ProviderTransientError(
                f"OpenRouter server error (HTTP {status}).", retry_after=retry_after
            )
        raise ProviderBadResponseError(f"OpenRouter request rejected (HTTP {status}).")

    async def complete(
        self,
        messages: list[LLMMessage],
        *,
        model: str | None = None,
        json_schema: dict[str, Any] | None = None,
        temperature: float = 0.0,
    ) -> LLMResponse:
        selected_model = model or self._default_model
        if not selected_model:
            raise ProviderNotConfiguredError(
                "No OpenRouter model configured. Set one with "
                "`osint-scraper providers set-model openrouter <model>`."
            )
        payload: dict[str, Any] = {
            "model": selected_model,
            "messages": [{"role": m.role, "content": m.content} for m in messages],
            "temperature": temperature,
        }
        if json_schema is not None:
            payload["response_format"] = {
                "type": "json_schema",
                "json_schema": {
                    "name": "response",
                    "strict": True,
                    "schema": json_schema,
                },
            }
        try:
            response = await self._client.post(
                f"{self._base_url}/chat/completions",
                json=payload,
                headers=self._headers(),
            )
        except httpx.TimeoutException as exc:
            raise ProviderTransientError("OpenRouter request timed out.") from exc
        except httpx.HTTPError as exc:
            raise ProviderTransientError("OpenRouter request failed.") from exc
        self._raise_for_status(response)
        try:
            data = response.json()
            choices = data["choices"]
            content = choices[0]["message"]["content"]
        except (ValueError, KeyError, IndexError, TypeError) as exc:
            raise ProviderBadResponseError("OpenRouter returned a malformed response.") from exc
        if not isinstance(content, str):
            raise ProviderBadResponseError("OpenRouter returned no text content.")
        usage_raw = data.get("usage") if isinstance(data, dict) else None
        usage: dict[str, int] = {}
        if isinstance(usage_raw, dict):
            for key in ("prompt_tokens", "completion_tokens", "total_tokens"):
                value = usage_raw.get(key)
                if isinstance(value, int):
                    usage[key] = value
        return LLMResponse(
            text=content,
            model=str(data.get("model") or selected_model),
            provider=self.info.name,
            usage=usage,
        )

    async def health_check(self) -> ProviderHealth:
        """Validate the key against OpenRouter's key endpoint (no tokens spent)."""
        try:
            response = await self._client.get(
                f"{self._base_url}/key", headers=self._headers()
            )
            self._raise_for_status(response)
        except Exception as exc:
            return ProviderHealth(ok=False, message=str(exc))
        return ProviderHealth(ok=True, message="OpenRouter key is valid.")

    async def aclose(self) -> None:
        if self._owns_client:
            await self._client.aclose()
