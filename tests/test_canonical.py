# SPDX-License-Identifier: AGPL-3.0-only
from __future__ import annotations

import pytest

from osint_scraper.content.canonical import canonicalize_url, hostname, registered_domain


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("HTTPS://Example.COM:443/Path?b=2&a=1#frag", "https://example.com/Path?a=1&b=2"),
        ("http://example.com:80", "http://example.com/"),
        ("http://example.com:8080/a", "http://example.com:8080/a"),
        (
            "https://example.com/page?utm_source=x&utm_medium=y&id=7&fbclid=z",
            "https://example.com/page?id=7",
        ),
        ("https://example.com/page?b=&a=1", "https://example.com/page?a=1&b="),
        ("  https://example.com/x  ", "https://example.com/x"),
    ],
)
def test_canonicalize_url(raw: str, expected: str) -> None:
    assert canonicalize_url(raw) == expected


def test_canonicalize_malformed_returns_stripped() -> None:
    assert canonicalize_url("  not a url  ") == "not a url"
    assert canonicalize_url("https://example.com:bad") == "https://example.com:bad"


def test_hostname_and_registered_domain() -> None:
    assert hostname("https://Sub.Example.co.uk/path") == "sub.example.co.uk"
    assert hostname("not a url") == ""
    assert registered_domain("https://blog.example.com/post") == "example.com"
    assert registered_domain("https://news.bbc.co.uk/") == "bbc.co.uk"
    assert registered_domain("not a url") == ""
