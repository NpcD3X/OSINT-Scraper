# SPDX-License-Identifier: AGPL-3.0-only
from __future__ import annotations

import json

import httpx
import pytest

from osint_scraper.config.settings import AppConfig, HttpSettings
from osint_scraper.content.extract import ExtractionError
from osint_scraper.content.fetcher import FetchFailed
from osint_scraper.domain.enums import ProviderKind
from osint_scraper.providers.base import LLMMessage
from osint_scraper.providers.errors import (
    ProviderAuthError,
    ProviderBadResponseError,
    ProviderNotConfiguredError,
    ProviderQuotaError,
    ProviderRateLimitedError,
    ProviderTransientError,
)
from osint_scraper.providers.extract.http import DirectHttpExtractor
from osint_scraper.providers.extract.tinyfish import TinyFishExtractor
from osint_scraper.providers.llm.ollama import OllamaProvider
from osint_scraper.providers.llm.openrouter import OpenRouterProvider
from osint_scraper.providers.registry import (
    build_extraction_provider,
    build_llm_provider,
    build_search_provider,
    get_provider_info,
    provider_infos,
    provider_status,
)
from osint_scraper.providers.search.tavily import TavilySearchProvider
from osint_scraper.providers.search.tinysearch import TinySearchProvider
from osint_scraper.security.secrets import SecretStore
from tests.helpers import make_transport


def _secrets(env: dict[str, str] | None = None) -> SecretStore:
    return SecretStore(environ=env or {}, use_keyring=False)


def test_provider_infos_and_lookup() -> None:
    infos = provider_infos()
    assert [i.name for i in infos] == [
        "tinysearch",
        "tavily",
        "http",
        "tinyfetch",
        "openrouter",
        "ollama",
    ]
    assert {i.kind for i in infos} == {ProviderKind.SEARCH, ProviderKind.EXTRACTION, ProviderKind.LLM}
    assert get_provider_info("tavily") is not None
    assert get_provider_info("tinysearch") is not None
    assert get_provider_info("tinyfetch") is not None
    assert get_provider_info("missing") is None


def test_provider_status_matrix() -> None:
    config = AppConfig()
    missing = {i.name: provider_status(i, config, _secrets()) for i in provider_infos()}
    assert missing["tavily"].status == "missing_key"
    assert missing["openrouter"].status == "missing_key"
    assert missing["tinysearch"].status == "missing_key"
    assert missing["tinyfetch"].status == "missing_key"
    assert missing["ollama"].status == "missing_model"
    assert missing["http"].status == "ready"

    env = {
        "TAVILY_API_KEY": "tvly-x",
        "OPENROUTER_API_KEY": "or-x",
        "TINYFISH_API_KEY": "tf-x",
    }
    with_keys = {i.name: provider_status(i, config, _secrets(env)) for i in provider_infos()}
    assert with_keys["tavily"].status == "ready"
    assert with_keys["tavily"].key_source == "env:TAVILY_API_KEY"
    assert with_keys["tinysearch"].status == "ready"
    assert with_keys["tinysearch"].key_source == "env:TINYFISH_API_KEY"
    assert with_keys["tinyfetch"].status == "ready"
    assert with_keys["tinyfetch"].key_source == "env:TINYFISH_API_KEY"
    assert with_keys["openrouter"].status == "missing_model"
    assert with_keys["ollama"].status == "missing_model"

    config.providers["openrouter"].model = "vendor/model"
    config.providers["ollama"].model = "llama3.2"
    config.providers["http"].enabled = False
    ready = {i.name: provider_status(i, config, _secrets(env)) for i in provider_infos()}
    assert ready["openrouter"].status == "ready"
    assert ready["ollama"].status == "ready"
    assert ready["http"].status == "disabled"


def test_build_provider_factories() -> None:
    config = AppConfig()
    with pytest.raises(ProviderNotConfiguredError):
        build_search_provider("tavily", config, _secrets())
    with pytest.raises(ProviderNotConfiguredError):
        build_search_provider("unknown", config, _secrets())
    with pytest.raises(ProviderNotConfiguredError):
        build_llm_provider("openrouter", config, _secrets())
    search = build_search_provider("tavily", config, _secrets({"TAVILY_API_KEY": "tvly-key"}))
    assert isinstance(search, TavilySearchProvider)
    config.providers["openrouter"].model = "vendor/model"
    llm = build_llm_provider("openrouter", config, _secrets({"OPENROUTER_API_KEY": "or-key"}))
    assert isinstance(llm, OpenRouterProvider)
    ollama = build_llm_provider("ollama", config, _secrets())
    assert isinstance(ollama, OllamaProvider)
    extractor = build_extraction_provider("http", config, _secrets())
    assert isinstance(extractor, DirectHttpExtractor)
    with pytest.raises(ProviderNotConfiguredError):
        build_extraction_provider("tinyfetch", config, _secrets())
    with pytest.raises(ProviderNotConfiguredError):
        build_search_provider("tinysearch", config, _secrets())
    tinysearch = build_search_provider(
        "tinysearch", config, _secrets({"TINYFISH_API_KEY": "tf-key"})
    )
    assert isinstance(tinysearch, TinySearchProvider)
    tinyfetch = build_extraction_provider(
        "tinyfetch", config, _secrets({"TINYFISH_API_KEY": "tf-key"})
    )
    assert isinstance(tinyfetch, TinyFishExtractor)
    with pytest.raises(ProviderNotConfiguredError):
        build_extraction_provider("tinyfish", config, _secrets())
    config.providers["ollama"].enabled = False
    with pytest.raises(ProviderNotConfiguredError):
        build_llm_provider("ollama", config, _secrets())


async def test_tavily_search_request_and_response() -> None:
    captured: dict[str, object] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["url"] = str(request.url)
        captured["auth"] = request.headers.get("authorization")
        captured["body"] = json.loads(request.content)
        return httpx.Response(
            200,
            json={
                "results": [
                    {
                        "title": "Example",
                        "url": "https://example.com/a",
                        "content": "A snippet",
                        "score": 0.91,
                    },
                    {"title": "Missing URL"},
                    {"url": "https://example.com/b", "title": "Second"},
                ]
            },
        )

    provider = TavilySearchProvider("tvly-secret-key", transport=httpx.MockTransport(handler))
    try:
        response = await provider.search("hello world", max_results=2, options={"search_depth": "advanced"})
    finally:
        await provider.aclose()
    assert captured["url"] == "https://api.tavily.com/search"
    assert captured["auth"] == "Bearer tvly-secret-key"
    body = captured["body"]
    assert isinstance(body, dict)
    assert "api_key" not in body
    assert body["query"] == "hello world"
    assert body["max_results"] == 2
    assert body["search_depth"] == "advanced"
    assert body["include_answer"] is False
    assert response.provider == "tavily"
    assert [h.url for h in response.hits] == ["https://example.com/a", "https://example.com/b"]
    assert response.hits[0].title == "Example"
    assert response.hits[0].snippet == "A snippet"
    assert response.hits[0].score == pytest.approx(0.91)
    assert response.hits[1].snippet == ""


@pytest.mark.parametrize(
    ("status", "error_type"),
    [
        (401, ProviderAuthError),
        (403, ProviderAuthError),
        (432, ProviderQuotaError),
        (433, ProviderQuotaError),
        (429, ProviderRateLimitedError),
        (434, ProviderRateLimitedError),
        (500, ProviderTransientError),
        (400, ProviderBadResponseError),
    ],
)
async def test_tavily_error_mapping(status: int, error_type: type[Exception]) -> None:
    transport = httpx.MockTransport(lambda request: httpx.Response(status, json={"detail": "no"}))
    provider = TavilySearchProvider("tvly-secret-key", transport=transport)
    try:
        with pytest.raises(error_type) as excinfo:
            await provider.search("q")
    finally:
        await provider.aclose()
    assert "tvly-secret-key" not in str(excinfo.value)


async def test_tavily_bad_json_and_health_check() -> None:
    bad = TavilySearchProvider(
        "tvly-key",
        transport=httpx.MockTransport(lambda request: httpx.Response(200, text="not json")),
    )
    with pytest.raises(ProviderBadResponseError):
        await bad.search("q")
    await bad.aclose()

    good = TavilySearchProvider(
        "tvly-key",
        transport=httpx.MockTransport(
            lambda request: httpx.Response(200, json={"results": []})
        ),
    )
    health = await good.health_check()
    await good.aclose()
    assert health.ok is True

    failing = TavilySearchProvider(
        "tvly-key",
        transport=httpx.MockTransport(lambda request: httpx.Response(401, json={})),
    )
    health = await failing.health_check()
    await failing.aclose()
    assert health.ok is False


async def test_openrouter_complete_payload_and_response() -> None:
    captured: dict[str, object] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["url"] = str(request.url)
        captured["auth"] = request.headers.get("authorization")
        captured["body"] = json.loads(request.content)
        return httpx.Response(
            200,
            json={
                "model": "vendor/model-v2",
                "choices": [{"message": {"content": "{\"answer\": 42}"}}],
                "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
            },
        )

    provider = OpenRouterProvider(
        "or-secret",
        default_model="vendor/model",
        transport=httpx.MockTransport(handler),
    )
    schema = {"type": "object", "properties": {"answer": {"type": "integer"}}}
    try:
        response = await provider.complete(
            [LLMMessage(role="user", content="hello")], json_schema=schema
        )
    finally:
        await provider.aclose()
    assert captured["url"] == "https://openrouter.ai/api/v1/chat/completions"
    assert captured["auth"] == "Bearer or-secret"
    body = captured["body"]
    assert isinstance(body, dict)
    assert body["model"] == "vendor/model"
    assert body["messages"] == [{"role": "user", "content": "hello"}]
    assert body["response_format"]["type"] == "json_schema"
    assert body["response_format"]["json_schema"]["schema"] == schema
    assert response.text == '{"answer": 42}'
    assert response.model == "vendor/model-v2"
    assert response.usage == {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15}


async def test_openrouter_missing_model_and_errors() -> None:
    provider = OpenRouterProvider("or-key", transport=httpx.MockTransport(lambda r: httpx.Response(500)))
    with pytest.raises(ProviderNotConfiguredError):
        await provider.complete([LLMMessage(role="user", content="x")])
    await provider.aclose()

    for status, error_type in [
        (401, ProviderAuthError),
        (402, ProviderQuotaError),
        (429, ProviderRateLimitedError),
        (503, ProviderTransientError),
    ]:
        bad = OpenRouterProvider(
            "or-key",
            default_model="m",
            transport=httpx.MockTransport(lambda r, s=status: httpx.Response(s, json={})),
        )
        with pytest.raises(error_type):
            await bad.complete([LLMMessage(role="user", content="x")])
        await bad.aclose()


async def test_openrouter_health_check() -> None:
    ok = OpenRouterProvider(
        "or-key",
        transport=httpx.MockTransport(lambda r: httpx.Response(200, json={"data": {}})),
    )
    assert (await ok.health_check()).ok is True
    await ok.aclose()
    bad = OpenRouterProvider(
        "or-key",
        transport=httpx.MockTransport(lambda r: httpx.Response(401, json={})),
    )
    assert (await bad.health_check()).ok is False
    await bad.aclose()


async def test_ollama_complete_and_health() -> None:
    captured: dict[str, object] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/chat":
            captured["url"] = str(request.url)
            captured["body"] = json.loads(request.content)
            return httpx.Response(
                200,
                json={
                    "model": "llama3.2",
                    "message": {"content": "hi"},
                    "prompt_eval_count": 7,
                    "eval_count": 3,
                },
            )
        if request.url.path == "/api/tags":
            return httpx.Response(200, json={"models": [{"name": "llama3.2:latest"}]})
        return httpx.Response(404, json={})

    provider = OllamaProvider(
        default_model="llama3.2",
        transport=httpx.MockTransport(handler),
    )
    try:
        response = await provider.complete(
            [LLMMessage(role="user", content="hello")], json_schema={"type": "object"}
        )
        health = await provider.health_check()
    finally:
        await provider.aclose()
    assert captured["url"] == "http://localhost:11434/api/chat"
    body = captured["body"]
    assert isinstance(body, dict)
    assert body["model"] == "llama3.2"
    assert body["stream"] is False
    assert body["format"] == {"type": "object"}
    assert response.text == "hi"
    assert response.usage == {"prompt_tokens": 7, "completion_tokens": 3, "total_tokens": 10}
    assert health.ok is True


async def test_ollama_health_missing_model_and_unreachable() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"models": [{"name": "other:latest"}]})

    provider = OllamaProvider(default_model="llama3.2", transport=httpx.MockTransport(handler))
    health = await provider.health_check()
    await provider.aclose()
    assert health.ok is False
    assert "not installed" in health.message

    def failing(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused", request=request)

    unreachable = OllamaProvider(
        default_model="llama3.2", transport=httpx.MockTransport(failing)
    )
    health = await unreachable.health_check()
    await unreachable.aclose()
    assert health.ok is False


async def test_provider_retry_after_headers() -> None:
    tavily = TavilySearchProvider(
        "tvly-key",
        transport=httpx.MockTransport(
            lambda request: httpx.Response(429, headers={"retry-after": "2.5"}, json={})
        ),
    )
    with pytest.raises(ProviderRateLimitedError) as excinfo:
        await tavily.search("q")
    assert excinfo.value.retry_after == pytest.approx(2.5)
    await tavily.aclose()

    openrouter = OpenRouterProvider(
        "or-key",
        default_model="m",
        transport=httpx.MockTransport(
            lambda request: httpx.Response(429, headers={"retry-after": "7"}, json={})
        ),
    )
    with pytest.raises(ProviderRateLimitedError) as excinfo:
        await openrouter.complete([LLMMessage(role="user", content="x")])
    assert excinfo.value.retry_after == pytest.approx(7.0)
    await openrouter.aclose()

    ollama = OllamaProvider(
        default_model="m",
        transport=httpx.MockTransport(
            lambda request: httpx.Response(503, headers={"retry-after": "3"}, json={})
        ),
    )
    with pytest.raises(ProviderTransientError) as excinfo:
        await ollama.complete([LLMMessage(role="user", content="x")])
    assert excinfo.value.retry_after == pytest.approx(3.0)
    await ollama.aclose()

    ollama_rate = OllamaProvider(
        default_model="m",
        transport=httpx.MockTransport(
            lambda request: httpx.Response(429, headers={"retry-after": "1.5"}, json={})
        ),
    )
    with pytest.raises(ProviderRateLimitedError) as excinfo:
        await ollama_rate.complete([LLMMessage(role="user", content="x")])
    assert excinfo.value.retry_after == pytest.approx(1.5)
    await ollama_rate.aclose()


async def test_tinysearch_request_response_and_options() -> None:
    captured: dict[str, object] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["url"] = str(request.url)
        captured["path"] = request.url.path
        captured["params"] = dict(request.url.params)
        captured["key"] = request.headers.get("x-api-key")
        return httpx.Response(
            200,
            json={
                "query": "hello world",
                "results": [
                    {
                        "position": 1,
                        "site_name": "example.com",
                        "title": "Example result",
                        "snippet": "Snippet text",
                        "url": "https://example.com/a",
                        "date": "2024-05-01",
                    },
                    {"title": "Missing URL"},
                    {
                        "position": 3,
                        "title": "Second result",
                        "snippet": "",
                        "url": "https://example.org/b",
                    },
                ],
                "total_results": 3,
                "page": 0,
            },
        )

    provider = TinySearchProvider(
        "tf-secret-key",
        transport=httpx.MockTransport(handler),
        base_url="https://api.search.tinyfish.ai",
    )
    try:
        response = await provider.search(
            "hello world",
            max_results=2,
            options={
                "location": "GB",
                "language": "en",
                "include_domains": ["example.com", "example.org"],
                "exclude_domains": "spam.test",
                "domain_type": "web",
                "purpose": "research",
            },
        )
    finally:
        await provider.aclose()
    assert captured["path"] == "/"
    params = captured["params"]
    assert isinstance(params, dict)
    assert params["query"] == "hello world"
    assert params["location"] == "GB"
    assert params["language"] == "en"
    assert params["include_domains"] == "example.com,example.org"
    assert params["exclude_domains"] == "spam.test"
    assert params["domain_type"] == "web"
    assert params["purpose"] == "research"
    assert captured["key"] == "tf-secret-key"
    assert response.provider == "tinysearch"
    assert [h.url for h in response.hits] == [
        "https://example.com/a",
        "https://example.org/b",
    ]
    assert response.hits[0].title == "Example result"
    assert response.hits[0].snippet == "Snippet text"
    assert response.hits[0].published_at == "2024-05-01"
    assert response.hits[1].snippet == ""


@pytest.mark.parametrize(
    ("status", "error_type"),
    [
        (401, ProviderAuthError),
        (402, ProviderQuotaError),
        (403, ProviderQuotaError),
        (429, ProviderRateLimitedError),
        (500, ProviderTransientError),
        (400, ProviderBadResponseError),
    ],
)
async def test_tinysearch_error_mapping(status: int, error_type: type[Exception]) -> None:
    transport = httpx.MockTransport(
        lambda request: httpx.Response(
            status, headers={"retry-after": "1.5"}, json={"error": "x"}
        )
    )
    provider = TinySearchProvider("tf-secret-key", transport=transport)
    try:
        with pytest.raises(error_type) as excinfo:
            await provider.search("q")
    finally:
        await provider.aclose()
    assert "tf-secret-key" not in str(excinfo.value)
    if error_type in (ProviderRateLimitedError, ProviderTransientError):
        assert getattr(excinfo.value, "retry_after", None) == pytest.approx(1.5)


async def test_tinysearch_bad_json_and_health_check() -> None:
    bad = TinySearchProvider(
        "tf-key",
        transport=httpx.MockTransport(lambda request: httpx.Response(200, text="not json")),
    )
    with pytest.raises(ProviderBadResponseError):
        await bad.search("q")
    await bad.aclose()

    good = TinySearchProvider(
        "tf-key",
        transport=httpx.MockTransport(
            lambda request: httpx.Response(200, json={"results": []})
        ),
    )
    health = await good.health_check()
    await good.aclose()
    assert health.ok is True

    failing = TinySearchProvider(
        "tf-key",
        transport=httpx.MockTransport(lambda request: httpx.Response(401, json={})),
    )
    health = await failing.health_check()
    await failing.aclose()
    assert health.ok is False


async def test_tinyfetch_extract_request_and_response() -> None:
    captured: dict[str, object] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["url"] = str(request.url)
        captured["method"] = request.method
        captured["key"] = request.headers.get("x-api-key")
        captured["body"] = json.loads(request.content)
        return httpx.Response(
            200,
            json={
                "results": [
                    {
                        "url": "https://example.com/a",
                        "final_url": "https://example.com/final",
                        "title": "Example page",
                        "description": "A description",
                        "language": "en",
                        "author": "Alice Example",
                        "published_date": "2024-05-01",
                        "text": "# Example\n\nRendered markdown content.",
                        "format": "markdown",
                        "latency_ms": 123,
                    }
                ],
                "errors": [],
            },
        )

    provider = TinyFishExtractor(
        "tf-secret-key",
        transport=httpx.MockTransport(handler),
        per_url_timeout_ms=30_000,
    )
    try:
        doc = await provider.extract("https://example.com/a")
    finally:
        await provider.aclose()
    assert captured["url"] == "https://api.fetch.tinyfish.ai"
    assert captured["method"] == "POST"
    assert captured["key"] == "tf-secret-key"
    assert captured["body"] == {
        "urls": ["https://example.com/a"],
        "format": "markdown",
        "per_url_timeout_ms": 30_000,
    }
    assert doc.extraction_provider == "tinyfetch"
    assert doc.final_url == "https://example.com/final"
    assert doc.title == "Example page"
    assert doc.author == "Alice Example"
    assert doc.published_at == "2024-05-01"
    assert doc.description == "A description"
    assert "Rendered markdown content." in doc.text
    assert doc.raw_html is None
    assert doc.content_type == "text/markdown"
    assert doc.provider_metadata["language"] == "en"


async def test_tinyfetch_per_url_errors_and_http_errors() -> None:
    def per_url_error(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "results": [],
                "errors": [
                    {
                        "url": "https://example.com/a",
                        "error": "page_not_found",
                        "status": 404,
                    }
                ],
            },
        )

    provider = TinyFishExtractor(
        "tf-key", transport=httpx.MockTransport(per_url_error)
    )
    with pytest.raises(FetchFailed) as excinfo:
        await provider.extract("https://example.com/a")
    await provider.aclose()
    assert "page_not_found" in str(excinfo.value)
    assert excinfo.value.status_code == 404

    def empty_text(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={"results": [{"url": "https://example.com/a", "text": "   "}], "errors": []},
        )

    empty = TinyFishExtractor("tf-key", transport=httpx.MockTransport(empty_text))
    with pytest.raises(ExtractionError):
        await empty.extract("https://example.com/a")
    await empty.aclose()

    for status, error_type in [
        (401, ProviderAuthError),
        (402, ProviderQuotaError),
        (429, ProviderRateLimitedError),
        (503, ProviderTransientError),
        (400, ProviderBadResponseError),
    ]:
        bad = TinyFishExtractor(
            "tf-key",
            transport=httpx.MockTransport(
                lambda request, s=status: httpx.Response(
                    s, headers={"retry-after": "2"}, json={}
                )
            ),
        )
        with pytest.raises(error_type):
            await bad.extract("https://example.com/a")
        await bad.aclose()


async def test_tinyfetch_health_check_and_validation() -> None:
    provider = TinyFishExtractor(
        "tf-key",
        transport=httpx.MockTransport(
            lambda request: httpx.Response(
                200,
                json={
                    "results": [{"url": "https://example.com", "text": "Example"}],
                    "errors": [],
                },
            )
        ),
    )
    health = await provider.health_check()
    await provider.aclose()
    assert health.ok is True

    failing = TinyFishExtractor(
        "tf-key",
        transport=httpx.MockTransport(lambda request: httpx.Response(401, json={})),
    )
    health = await failing.health_check()
    await failing.aclose()
    assert health.ok is False

    with pytest.raises(ValueError):
        TinyFishExtractor("tf-key", per_url_timeout_ms=0)
    with pytest.raises(ValueError):
        TinyFishExtractor("  ")


async def test_direct_http_extractor(public_resolver) -> None:
    html = (
        "<html><head><title>Doc</title></head><body><article><h1>Doc</h1>"
        "<p>A public page with enough readable content for extraction.</p></article></body></html>"
    )
    routes = {"https://example.com/doc": (200, "text/html", html)}
    transport, calls = make_transport(routes)
    settings = HttpSettings(per_host_delay_seconds=0.0, timeout_seconds=2.0)
    extractor = DirectHttpExtractor(settings, resolver=public_resolver, transport=transport)
    try:
        document = await extractor.extract("https://example.com/doc")
        health = await extractor.health_check()
    finally:
        await extractor.aclose()
    assert document.extraction_provider == "http"
    assert "readable content" in document.text
    assert document.raw_html is not None
    assert document.status_code == 200
    assert health.ok is True
    assert calls[0] == "https://example.com/robots.txt"
