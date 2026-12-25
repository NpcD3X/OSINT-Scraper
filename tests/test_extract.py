# SPDX-License-Identifier: AGPL-3.0-only
from __future__ import annotations

import pytest

from osint_scraper.content.extract import ExtractionError, extract_page

HTML = """<!doctype html>
<html>
<head>
  <title>Test Page Title</title>
  <meta name="author" content="Jane Doe">
  <meta name="description" content="A page about Jane and her research.">
  <meta property="og:site_name" content="Example Site">
  <meta property="article:published_time" content="2024-05-01T10:00:00Z">
</head>
<body>
  <article>
    <h1>Hello</h1>
    <p>This is a useful article about Jane Doe and her work at Example Corp.</p>
    <p>Contact jane@example.com for more details about the project.</p>
  </article>
</body>
</html>
"""


def test_extract_page_metadata_and_text() -> None:
    page = extract_page(HTML, "https://example.com/a")
    assert page.title in {"Hello", "Test Page Title"}
    assert page.author == "Jane Doe"
    assert page.site_name == "Example Site"
    assert page.description == "A page about Jane and her research."
    assert page.published_at == "2024-05-01"
    assert "useful article about Jane Doe" in page.text
    assert "jane@example.com" in page.text


def test_extract_page_body_fallback_for_minimal_html() -> None:
    page = extract_page("<html><body><p>Short text.</p></body></html>", "https://example.com/")
    assert "Short text." in page.text


def test_extract_page_plain_text() -> None:
    page = extract_page("  hello\n\n\n\nworld  ", "https://example.com/a.txt", content_type="text/plain")
    assert page.text == "hello\nworld"
    assert page.title is None


def test_extract_page_empty_raises() -> None:
    with pytest.raises(ExtractionError):
        extract_page("<html><body>   </body></html>", "https://example.com/")
    with pytest.raises(ExtractionError):
        extract_page("   ", "https://example.com/a", content_type="text/plain")
