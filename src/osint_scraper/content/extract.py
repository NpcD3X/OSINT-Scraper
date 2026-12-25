# SPDX-License-Identifier: AGPL-3.0-only
"""Readable content and metadata extraction from HTML."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

# Heavy HTML/readability dependencies are imported lazily inside extract_page so
# CLI commands that never extract pages (config, providers, doctor, ...) start
# faster. They are process-cached after the first use.

_WHITESPACE_RE = re.compile(r"[ \t\r\f\v]+")
_MULTI_NEWLINE_RE = re.compile(r"\n{3,}")


class ExtractionError(ValueError):
    """No usable content could be extracted from a page."""


@dataclass(frozen=True)
class ExtractedPage:
    title: str | None
    text: str
    author: str | None
    published_at: str | None
    site_name: str | None
    description: str | None


def _clean(value: str | None, *, max_len: int | None = None) -> str | None:
    if value is None:
        return None
    cleaned = " ".join(value.split())
    if not cleaned:
        return None
    if max_len is not None and len(cleaned) > max_len:
        cleaned = cleaned[:max_len].rstrip()
    return cleaned


def _meta_content(parser: Any, selector: str) -> str | None:
    node = parser.css_first(selector)
    if node is None:
        return None
    return _clean(node.attributes.get("content"))


def _clean_body_text(text: str) -> str:
    lines = [_WHITESPACE_RE.sub(" ", line).strip() for line in text.splitlines()]
    joined = "\n".join(line for line in lines if line)
    return _MULTI_NEWLINE_RE.sub("\n\n", joined).strip()


def extract_page(
    content: str,
    url: str,
    *,
    content_type: str | None = None,
) -> ExtractedPage:
    """Extract title, metadata and readable text from an HTML or plain-text page."""
    ctype = (content_type or "").split(";", 1)[0].strip().lower()
    if ctype == "text/plain":
        text = _clean_body_text(content)
        if not text:
            raise ExtractionError("Page contained no text.")
        return ExtractedPage(
            title=None,
            text=text,
            author=None,
            published_at=None,
            site_name=None,
            description=None,
        )

    import trafilatura
    from selectolax.lexbor import LexborHTMLParser

    parser = LexborHTMLParser(content)
    metadata = trafilatura.extract_metadata(content, default_url=url)

    extracted = trafilatura.extract(
        content,
        url=url,
        include_comments=False,
        include_tables=True,
        include_links=False,
        output_format="txt",
    )
    text = _clean_body_text(extracted or "")
    if not text:
        body = parser.body
        if body is not None:
            text = _clean_body_text(body.text(separator="\n") or "")
    if not text:
        raise ExtractionError("Page contained no readable text.")

    title = _clean(getattr(metadata, "title", None) if metadata else None)
    if not title:
        title_node = parser.css_first("title")
        title = _clean(title_node.text()) if title_node is not None else None
    if not title:
        title = _meta_content(parser, 'meta[property="og:title"]')

    author = _clean(getattr(metadata, "author", None) if metadata else None)
    if not author:
        author = _meta_content(parser, 'meta[name="author"]')

    published_at = _clean(
        getattr(metadata, "date", None) if metadata else None, max_len=64
    )
    if not published_at:
        published_at = _clean(
            _meta_content(parser, 'meta[property="article:published_time"]'), max_len=64
        )

    site_name = _clean(getattr(metadata, "sitename", None) if metadata else None)
    if not site_name:
        site_name = _meta_content(parser, 'meta[property="og:site_name"]')

    description = _clean(getattr(metadata, "description", None) if metadata else None)
    if not description:
        description = _meta_content(parser, 'meta[name="description"]')

    return ExtractedPage(
        title=title,
        text=text,
        author=author,
        published_at=published_at,
        site_name=site_name,
        description=description,
    )
