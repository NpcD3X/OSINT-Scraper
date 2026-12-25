# SPDX-License-Identifier: AGPL-3.0-only
from __future__ import annotations

import socket

import pytest

from osint_scraper.security.netguard import (
    HostResolutionError,
    URLSafetyError,
    default_resolver,
    ensure_public_addresses,
    is_public_ip,
    resolve_and_validate,
    validate_url,
)


@pytest.mark.parametrize(
    "url",
    [
        "",
        "ftp://example.com/file",
        "file:///etc/passwd",
        "javascript:alert(1)",
        "https://user:pass@example.com/",
        "http://localhost/",
        "http://app.localhost/",
        "http://printer.local/",
        "http:///nohost",
        "https://example.com/bad path",
        "https://example.com:99999/",
    ],
)
def test_validate_url_rejects_unsafe_inputs(url: str) -> None:
    with pytest.raises(URLSafetyError):
        validate_url(url)


def test_validate_url_accepts_public_http_urls() -> None:
    safe = validate_url("HTTPS://Example.com./path?x=1")
    assert safe.scheme == "https"
    assert safe.host == "example.com"
    assert safe.port == 443
    safe_http = validate_url("http://example.org:8080/a")
    assert safe_http.port == 8080


@pytest.mark.parametrize(
    ("address", "expected"),
    [
        ("8.8.8.8", True),
        ("93.184.216.34", True),
        ("2606:4700:4700::1111", True),
        ("127.0.0.1", False),
        ("10.0.0.1", False),
        ("172.16.0.1", False),
        ("192.168.1.10", False),
        ("169.254.169.254", False),
        ("100.64.0.1", False),
        ("0.0.0.0", False),
        ("::1", False),
        ("fc00::1", False),
        ("fe80::1", False),
        ("::ffff:127.0.0.1", False),
        ("not-an-ip", False),
    ],
)
def test_is_public_ip(address: str, expected: bool) -> None:
    assert is_public_ip(address) is expected


def test_ensure_public_addresses() -> None:
    ensure_public_addresses(["8.8.8.8", "2606:4700:4700::1111"])
    with pytest.raises(URLSafetyError):
        ensure_public_addresses(["8.8.8.8", "10.0.0.1"])
    with pytest.raises(URLSafetyError):
        ensure_public_addresses([])


async def test_resolve_and_validate_public(public_resolver, private_resolver) -> None:
    safe = validate_url("https://example.com/a")
    addresses = await resolve_and_validate(safe, resolver=public_resolver)
    assert addresses == ("93.184.216.34",)
    with pytest.raises(URLSafetyError):
        await resolve_and_validate(safe, resolver=private_resolver)


async def test_resolve_and_validate_literal_ip() -> None:
    public_literal = validate_url("https://8.8.8.8/")
    assert await resolve_and_validate(public_literal, resolver=lambda h, p: []) == ("8.8.8.8",)
    private_literal = validate_url("https://127.0.0.1/")
    with pytest.raises(URLSafetyError):
        await resolve_and_validate(private_literal, resolver=lambda h, p: [])


async def test_resolve_and_validate_resolution_failure() -> None:
    def failing(host: str, port: int):
        raise socket.gaierror("no such host")

    with pytest.raises(HostResolutionError):
        await resolve_and_validate(validate_url("https://nope.example/"), resolver=failing)
    # Still a URLSafetyError subtype for callers that treat resolution failures broadly.
    assert issubclass(HostResolutionError, URLSafetyError)
    with pytest.raises(HostResolutionError):
        await resolve_and_validate(validate_url("https://nope.example/"), resolver=lambda h, p: [])


def test_default_resolver_is_callable() -> None:
    assert callable(default_resolver)
