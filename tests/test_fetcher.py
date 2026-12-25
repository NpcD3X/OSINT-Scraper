# SPDX-License-Identifier: AGPL-3.0-only
from __future__ import annotations

import socket

import httpx
import pytest

from osint_scraper.config.settings import HttpSettings
from osint_scraper.content.fetcher import (
    FetchBlocked,
    FetchFailed,
    FetchUnsupported,
    SafeFetcher,
    decode_body,
)
from tests.helpers import make_transport

HTML = (
    "<html><head><title>Page</title></head>"
    "<body><article><h1>Hello</h1><p>Readable body text for the test.</p></article></body></html>"
)


def _settings(**overrides) -> HttpSettings:
    values = {"per_host_delay_seconds": 0.0, "timeout_seconds": 2.0, "max_redirects": 3}
    values.update(overrides)
    return HttpSettings(**values)


async def test_fetch_page_success_and_robots_cache(public_resolver) -> None:
    routes = {
        "https://example.com/page": (200, "text/html; charset=utf-8", HTML),
        "https://example.com/page2": (200, "text/html", HTML),
    }
    transport, calls = make_transport(routes)
    async with SafeFetcher(_settings(), resolver=public_resolver, transport=transport) as fetcher:
        first = await fetcher.fetch_page("https://example.com/page")
        second = await fetcher.fetch_page("https://example.com/page2")
    assert first.status_code == 200
    assert "Readable body text" in first.text
    assert second.status_code == 200
    assert calls.count("https://example.com/robots.txt") == 1
    assert calls == [
        "https://example.com/robots.txt",
        "https://example.com/page",
        "https://example.com/page2",
    ]


async def test_check_policy_respects_robots_and_ssrf_without_fetching_page(
    public_resolver, private_resolver
) -> None:
    routes = {
        "https://example.com/robots.txt": (200, "text/plain", "User-agent: *\nDisallow: /private\n"),
        "https://example.com/private": (200, "text/html", HTML),
    }
    transport, calls = make_transport(routes)
    async with SafeFetcher(_settings(), resolver=public_resolver, transport=transport) as fetcher:
        with pytest.raises(FetchBlocked) as excinfo:
            await fetcher.check_policy("https://example.com/private")
        assert excinfo.value.kind == "robots"
        await fetcher.check_policy("https://example.com/public")
    assert calls == ["https://example.com/robots.txt"]  # cached robots; page never fetched

    private_transport, private_calls = make_transport({})
    async with SafeFetcher(
        _settings(), resolver=private_resolver, transport=private_transport
    ) as fetcher:
        with pytest.raises(FetchBlocked) as excinfo:
            await fetcher.check_policy("https://internal.example/secret")
        assert excinfo.value.kind == "policy"
    assert private_calls == []


async def test_robots_disallow_blocks_without_fetching_page(public_resolver) -> None:
    routes = {
        "https://example.com/robots.txt": (200, "text/plain", "User-agent: *\nDisallow: /private\n"),
        "https://example.com/private/page": (200, "text/html", HTML),
    }
    transport, calls = make_transport(routes)
    async with SafeFetcher(_settings(), resolver=public_resolver, transport=transport) as fetcher:
        with pytest.raises(FetchBlocked) as excinfo:
            await fetcher.fetch_page("https://example.com/private/page")
    assert excinfo.value.kind == "robots"
    assert calls == ["https://example.com/robots.txt"]


@pytest.mark.parametrize("robots_status", [401, 403, 500])
async def test_robots_error_status_disallows(public_resolver, robots_status: int) -> None:
    routes = {
        "https://example.com/robots.txt": (robots_status, "text/plain", ""),
        "https://example.com/page": (200, "text/html", HTML),
    }
    transport, calls = make_transport(routes)
    async with SafeFetcher(_settings(), resolver=public_resolver, transport=transport) as fetcher:
        with pytest.raises(FetchBlocked) as excinfo:
            await fetcher.fetch_page("https://example.com/page")
    assert excinfo.value.kind == "robots"
    assert "https://example.com/page" not in calls


async def test_redirect_to_private_address_is_blocked(public_resolver) -> None:
    routes = {
        "https://example.com/start": (
            302,
            "text/html",
            "",
            {"location": "http://127.0.0.1/secret"},
        ),
        "http://127.0.0.1/secret": (200, "text/html", HTML),
    }
    transport, calls = make_transport(routes)
    async with SafeFetcher(_settings(), resolver=public_resolver, transport=transport) as fetcher:
        with pytest.raises(FetchBlocked) as excinfo:
            await fetcher.fetch_page("https://example.com/start")
    assert excinfo.value.kind == "policy"
    assert "http://127.0.0.1/secret" not in calls


async def test_public_redirect_is_followed(public_resolver) -> None:
    routes = {
        "https://example.com/start": (
            302,
            "text/html",
            "",
            {"location": "https://other.example/final"},
        ),
        "https://other.example/final": (200, "text/html", HTML),
    }
    transport, calls = make_transport(routes)
    async with SafeFetcher(_settings(), resolver=public_resolver, transport=transport) as fetcher:
        response = await fetcher.fetch_page("https://example.com/start")
    assert response.final_url == "https://other.example/final"
    assert "https://other.example/final" in calls
    assert calls.count("https://other.example/robots.txt") == 1


async def test_too_many_redirects(public_resolver) -> None:
    routes = {
        "https://example.com/start": (
            302,
            "text/html",
            "",
            {"location": "https://example.com/again"},
        ),
        "https://example.com/again": (
            302,
            "text/html",
            "",
            {"location": "https://example.com/again"},
        ),
    }
    transport, _calls = make_transport(routes)
    async with SafeFetcher(_settings(max_redirects=1), resolver=public_resolver, transport=transport) as fetcher:
        with pytest.raises(FetchFailed) as excinfo:
            await fetcher.fetch_page("https://example.com/start")
    assert "redirect" in str(excinfo.value).lower()


async def test_dns_resolution_failure_is_fetch_failed_not_policy_blocked() -> None:
    def failing_resolver(host: str, port: int):
        raise socket.gaierror("name or service not known")

    transport, calls = make_transport({})
    async with SafeFetcher(
        _settings(), resolver=failing_resolver, transport=transport
    ) as fetcher:
        with pytest.raises(FetchFailed):
            await fetcher.fetch_page("https://does-not-exist.invalid/")
        with pytest.raises(FetchFailed):
            await fetcher.check_policy("https://does-not-exist.invalid/")
    assert calls == []


async def test_private_resolution_blocks_before_any_request(private_resolver) -> None:
    routes = {"https://internal.example/": (200, "text/html", HTML)}
    transport, calls = make_transport(routes)
    async with SafeFetcher(_settings(), resolver=private_resolver, transport=transport) as fetcher:
        with pytest.raises(FetchBlocked) as excinfo:
            await fetcher.fetch_page("https://internal.example/")
    assert excinfo.value.kind == "policy"
    assert calls == []


async def test_unsupported_content_type(public_resolver) -> None:
    routes = {"https://example.com/doc.pdf": (200, "application/pdf", b"%PDF-1.4")}
    transport, _calls = make_transport(routes)
    async with SafeFetcher(_settings(), resolver=public_resolver, transport=transport) as fetcher:
        with pytest.raises(FetchUnsupported):
            await fetcher.fetch_page("https://example.com/doc.pdf")


async def test_response_size_limit(public_resolver) -> None:
    routes = {"https://example.com/big": (200, "text/html", "x" * 3000)}
    transport, _calls = make_transport(routes)
    settings = _settings(max_response_bytes=1024)
    async with SafeFetcher(settings, resolver=public_resolver, transport=transport) as fetcher:
        with pytest.raises(FetchBlocked) as excinfo:
            await fetcher.fetch_page("https://example.com/big")
    assert excinfo.value.kind == "limit"


async def test_http_error_status(public_resolver) -> None:
    routes = {"https://example.com/missing": (404, "text/plain", "nope")}
    transport, _calls = make_transport(routes)
    async with SafeFetcher(_settings(), resolver=public_resolver, transport=transport) as fetcher:
        with pytest.raises(FetchFailed) as excinfo:
            await fetcher.fetch_page("https://example.com/missing")
    assert excinfo.value.status_code == 404


async def test_timeout_maps_to_fetch_failed(public_resolver) -> None:
    def page_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("slow page", request=request)

    routes = {"https://example.com/slow": page_handler}
    transport, _calls = make_transport(routes)
    async with SafeFetcher(_settings(), resolver=public_resolver, transport=transport) as fetcher:
        with pytest.raises(FetchFailed):
            await fetcher.fetch_page("https://example.com/slow")


async def test_unsafe_url_is_blocked(public_resolver) -> None:
    transport, calls = make_transport({})
    async with SafeFetcher(_settings(), resolver=public_resolver, transport=transport) as fetcher:
        with pytest.raises(FetchBlocked):
            await fetcher.fetch_page("file:///etc/passwd")
        with pytest.raises(FetchBlocked):
            await fetcher.fetch_page("http://localhost:8000/")
    assert calls == []


async def test_respect_robots_override_skips_robots(public_resolver) -> None:
    routes = {"https://example.com/page": (200, "text/html", HTML)}
    transport, calls = make_transport(routes)
    async with SafeFetcher(
        _settings(), resolver=public_resolver, transport=transport, respect_robots=False
    ) as fetcher:
        await fetcher.fetch_page("https://example.com/page")
    assert calls == ["https://example.com/page"]


def test_decode_body_charset_and_fallback() -> None:
    data = "café".encode("latin-1")
    assert decode_body(data, "text/html; charset=iso-8859-1") == "café"
    assert decode_body(data, "text/html; charset=not-a-real-charset") == data.decode(
        "utf-8", errors="replace"
    )
    assert decode_body(b"plain", "") == "plain"
