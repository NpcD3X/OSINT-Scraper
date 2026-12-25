# SPDX-License-Identifier: AGPL-3.0-only
"""Shared test helpers: a fake public resolver and httpx mock transports."""

from __future__ import annotations

import socket
from collections.abc import Callable, Mapping
from typing import Any

import httpx

from osint_scraper.domain.enums import ProviderKind
from osint_scraper.providers.base import (
    LLMMessage,
    LLMResponse,
    ProviderHealth,
    ProviderInfo,
)
from osint_scraper.providers.errors import ProviderError

PUBLIC_IP = "93.184.216.34"
PUBLIC_IP_2 = "93.184.216.35"

RouteSpec = tuple[int, str, str | bytes] | tuple[int, str, str | bytes, dict[str, str]]
Route = RouteSpec | Callable[[httpx.Request], httpx.Response]


def resolver_for(ip: str = PUBLIC_IP) -> Callable[[str, int], list[tuple[Any, ...]]]:
    def _resolve(host: str, port: int) -> list[tuple[Any, ...]]:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port))]

    return _resolve


def make_transport(
    routes: Mapping[str, Route],
) -> tuple[httpx.MockTransport, list[str]]:
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        calls.append(url)
        spec = routes.get(url)
        if spec is None:
            return httpx.Response(404, headers={"content-type": "text/plain"}, content=b"not found")
        if callable(spec):
            return spec(request)
        status, ctype, body = spec[0], spec[1], spec[2]
        extra_headers = spec[3] if len(spec) > 3 else {}
        content = body.encode("utf-8") if isinstance(body, str) else body
        headers = {"content-type": ctype, **extra_headers}
        return httpx.Response(status, headers=headers, content=content)

    return httpx.MockTransport(handler), calls


class FakeLLMProvider:
    """In-memory LLM provider for pipeline and CLI tests (no network)."""

    def __init__(
        self,
        responses: str | list[str] = '{"claims": []}',
        *,
        name: str = "fake-llm",
        external_egress: bool = False,
        usage: dict[str, int] | None = None,
        fail_with: Exception | None = None,
    ) -> None:
        self.info = ProviderInfo(
            name=name,
            kind=ProviderKind.LLM,
            title="Fake LLM",
            description="Test-only LLM provider.",
            requires_api_key=False,
            external_egress=external_egress,
        )
        self._responses = [responses] if isinstance(responses, str) else list(responses)
        self._usage = dict(usage) if usage is not None else {"total_tokens": 42}
        self._fail_with = fail_with
        self.calls: list[dict[str, Any]] = []
        self.closed = False

    async def complete(
        self,
        messages: list[LLMMessage],
        *,
        model: str | None = None,
        json_schema: dict[str, Any] | None = None,
        temperature: float = 0.0,
    ) -> LLMResponse:
        self.calls.append(
            {
                "messages": messages,
                "model": model,
                "json_schema": json_schema,
                "temperature": temperature,
            }
        )
        if self._fail_with is not None:
            if isinstance(self._fail_with, ProviderError):
                raise self._fail_with
            raise self._fail_with
        if not self._responses:
            raise AssertionError("FakeLLMProvider received more calls than scripted responses")
        index = min(len(self.calls) - 1, len(self._responses) - 1)
        return LLMResponse(
            text=self._responses[index],
            model=model or "fake-model",
            provider=self.info.name,
            usage=dict(self._usage),
        )

    async def health_check(self) -> ProviderHealth:
        return ProviderHealth(ok=True, message="Fake LLM is ready.")

    async def aclose(self) -> None:
        self.closed = True
