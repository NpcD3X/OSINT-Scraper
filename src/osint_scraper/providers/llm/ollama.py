# SPDX-License-Identifier: AGPL-3.0-only
"""Local Ollama LLM adapter (no API key, local by default)."""

from __future__ import annotations

from typing import Any

import httpx

from osint_scraper import __version__
from osint_scraper.domain.enums import ProviderKind
from osint_scraper.providers.base import LLMMessage, LLMResponse, ProviderHealth, ProviderInfo
from osint_scraper.providers.errors import (
    ProviderBadResponseError,
    ProviderNotConfiguredError,
    ProviderRateLimitedError,
    ProviderTransientError,
)
from osint_scraper.providers.resilience import parse_retry_after

DEFAULT_BASE_URL = "http://localhost:11434"


class OllamaProvider:
    info = ProviderInfo(
        name="ollama",
        kind=ProviderKind.LLM,
        title="Ollama (local)",
        description=(
            "Local Ollama server. Prompts stay on your machine unless you configure "
            "a remote base_url."
        ),
        requires_api_key=False,
        external_egress=False,
        default_base_url=DEFAULT_BASE_URL,
        requires_model=True,
    )

    def __init__(
        self,
        *,
        default_model: str | None = None,
        base_url: str | None = None,
        timeout_seconds: float = 180.0,
        transport: httpx.AsyncBaseTransport | None = None,
        client: httpx.AsyncClient | None = None,
    ) -> None:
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

    @staticmethod
    def _raise_for_status(response: httpx.Response) -> None:
        status = response.status_code
        if status < 400:
            return
        retry_after = parse_retry_after(response.headers.get("retry-after"))
        if status == 404:
            raise ProviderBadResponseError("Ollama endpoint or model not found (HTTP 404).")
        if status == 429:
            raise ProviderRateLimitedError(
                "Ollama rate limit reached (HTTP 429).", retry_after=retry_after
            )
        if status >= 500 or status == 408:
            raise ProviderTransientError(
                f"Ollama server error (HTTP {status}).", retry_after=retry_after
            )
        raise ProviderBadResponseError(f"Ollama request rejected (HTTP {status}).")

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
                "No Ollama model configured. Set one with "
                "`osint-scraper providers set-model ollama <model>`."
            )
        payload: dict[str, Any] = {
            "model": selected_model,
            "messages": [{"role": m.role, "content": m.content} for m in messages],
            "stream": False,
            "options": {"temperature": temperature},
        }
        if json_schema is not None:
            payload["format"] = json_schema
        try:
            response = await self._client.post(f"{self._base_url}/api/chat", json=payload)
        except httpx.TimeoutException as exc:
            raise ProviderTransientError("Ollama request timed out.") from exc
        except httpx.HTTPError as exc:
            raise ProviderTransientError("Ollama request failed.") from exc
        self._raise_for_status(response)
        try:
            data = response.json()
            content = data["message"]["content"]
        except (ValueError, KeyError, TypeError) as exc:
            raise ProviderBadResponseError("Ollama returned a malformed response.") from exc
        if not isinstance(content, str):
            raise ProviderBadResponseError("Ollama returned no text content.")
        usage: dict[str, int] = {}
        for src, dst in (("prompt_eval_count", "prompt_tokens"), ("eval_count", "completion_tokens")):
            value = data.get(src)
            if isinstance(value, int):
                usage[dst] = value
        if "prompt_tokens" in usage and "completion_tokens" in usage:
            usage["total_tokens"] = usage["prompt_tokens"] + usage["completion_tokens"]
        return LLMResponse(
            text=content,
            model=str(data.get("model") or selected_model),
            provider=self.info.name,
            usage=usage,
        )

    async def health_check(self) -> ProviderHealth:
        try:
            response = await self._client.get(f"{self._base_url}/api/tags")
            self._raise_for_status(response)
            data = response.json()
            if self._default_model:
                names = {
                    str(model.get("name", ""))
                    for model in data.get("models", [])
                    if isinstance(model, dict)
                }
                if not any(
                    name == self._default_model or name.startswith(f"{self._default_model}:")
                    for name in names
                ):
                    return ProviderHealth(
                        ok=False,
                        message=(
                            f"Ollama is reachable but model {self._default_model!r} "
                            "is not installed."
                        ),
                    )
        except Exception as exc:
            return ProviderHealth(ok=False, message=str(exc))
        return ProviderHealth(ok=True, message="Ollama is reachable.")

    async def aclose(self) -> None:
        if self._owns_client:
            await self._client.aclose()
