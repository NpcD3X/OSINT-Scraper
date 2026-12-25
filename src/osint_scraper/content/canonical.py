# SPDX-License-Identifier: AGPL-3.0-only
"""URL canonicalisation and domain helpers."""

from __future__ import annotations

from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import tldextract

_TRACKING_PARAMS = {
    "fbclid",
    "gclid",
    "dclid",
    "gbraid",
    "wbraid",
    "mc_cid",
    "mc_eid",
    "msclkid",
    "igshid",
    "yclid",
    "_hsenc",
    "_hsmi",
    "mkt_tok",
    "ref_src",
    "ref_url",
}
_TRACKING_PREFIXES = ("utm_",)
_TLD_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)


def _is_tracking_param(name: str) -> bool:
    lowered = name.lower()
    return lowered in _TRACKING_PARAMS or lowered.startswith(_TRACKING_PREFIXES)


def canonicalize_url(url: str) -> str:
    """Return a stable URL key for deduplication.

    Lower-cases scheme/host, drops default ports, fragments and known tracking
    parameters, and sorts remaining query parameters. Never raises on
    malformed input; such URLs are returned stripped so the policy gate can
    reject them later.
    """
    cleaned = url.strip()
    try:
        parts = urlsplit(cleaned)
        scheme = parts.scheme.lower()
        host = (parts.hostname or "").lower()
        if not scheme or not host:
            return cleaned
        if not host.isascii():
            host = host.encode("idna").decode("ascii")
        port = parts.port
        default_port = 443 if scheme == "https" else 80
        if port is not None and port != default_port:
            netloc_host = f"[{host}]" if ":" in host else host
            netloc = f"{netloc_host}:{port}"
        else:
            netloc = f"[{host}]" if ":" in host else host
        path = parts.path or "/"
        query_pairs = [
            (key, value)
            for key, value in parse_qsl(parts.query, keep_blank_values=True)
            if not _is_tracking_param(key)
        ]
        query = urlencode(sorted(query_pairs), doseq=True)
        return urlunsplit((scheme, netloc, path, query, ""))
    except ValueError:
        return cleaned


def hostname(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def registered_domain(url: str) -> str:
    """Return the registrable domain for grouping sources, falling back to host."""
    host = hostname(url)
    if not host:
        return ""
    extracted = _TLD_EXTRACTOR(host)
    return extracted.top_domain_under_public_suffix or host
