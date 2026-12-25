# SPDX-License-Identifier: AGPL-3.0-only
"""Policy-bound HTTP fetching.

All page requests go through :class:`SafeFetcher`, which enforces:

* http/https only, no embedded credentials;
* DNS resolution + block on non-public addresses (SSRF guard);
* re-validation and robots.txt checks on every redirect hop;
* robots.txt rules -> disallow (or 401/403/5xx) blocks the fetch;
* per-origin politeness delay;
* content-type allowlist and response-size limits;
* timeouts and bounded redirects.

Anything blocked is raised as a typed error so the caller can record it in the
report instead of silently dropping it.
"""

from __future__ import annotations

import asyncio
import codecs
import re
import time
from dataclasses import dataclass
from urllib.parse import urljoin

import httpx
from protego import Protego

from osint_scraper.config.settings import HttpSettings
from osint_scraper.security.netguard import (
    HostResolutionError,
    Resolver,
    SafeURL,
    URLSafetyError,
    default_resolver,
    resolve_and_validate,
    validate_url,
)

ROBOTS_AGENT = "OSINT-Scraper"
ALLOWED_CONTENT_TYPES = frozenset({"text/html", "application/xhtml+xml", "text/plain"})
_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
_CHARSET_RE = re.compile(r"charset=['\"]?([A-Za-z0-9._-]+)", re.IGNORECASE)
_ROBOTS_MAX_BYTES = 200_000


class FetchError(Exception):
    """Base class for fetch failures."""


class FetchBlocked(FetchError):
    """The request was blocked by policy (robots, SSRF guard, size cap)."""

    def __init__(self, message: str, *, kind: str = "policy") -> None:
        super().__init__(message)
        self.kind = kind


class FetchFailed(FetchError):
    """The request failed (network, timeout, HTTP error status)."""

    def __init__(self, message: str, *, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


class FetchUnsupported(FetchError):
    """The response content type is not supported for extraction."""


@dataclass(frozen=True)
class RawResponse:
    requested_url: str
    final_url: str
    status_code: int
    headers: httpx.Headers
    content: bytes
    content_type: str
    elapsed_ms: int


@dataclass(frozen=True)
class FetchResponse:
    url: str
    final_url: str
    status_code: int
    content_type: str
    text: str
    bytes_read: int
    elapsed_ms: int


def _origin(safe: SafeURL) -> str:
    return f"{safe.scheme}://{safe.host}:{safe.port}"


def _robots_url(safe: SafeURL) -> str:
    default_port = 443 if safe.scheme == "https" else 80
    host = f"[{safe.host}]" if ":" in safe.host else safe.host
    port = "" if safe.port == default_port else f":{safe.port}"
    return f"{safe.scheme}://{host}{port}/robots.txt"


def _parse_content_type(header: str) -> str:
    return header.split(";", 1)[0].strip().lower()


def decode_body(content: bytes, content_type: str) -> str:
    """Decode bytes using the declared charset, falling back to UTF-8."""
    encoding = "utf-8"
    match = _CHARSET_RE.search(content_type or "")
    if match:
        candidate = match.group(1)
        try:
            codecs.lookup(candidate)
            encoding = candidate
        except LookupError:
            pass
    return content.decode(encoding, errors="replace")


class SafeFetcher:
    """Async HTTP fetcher with strict, non-bypassable policy controls."""

    def __init__(
        self,
        settings: HttpSettings,
        *,
        resolver: Resolver | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        respect_robots: bool | None = None,
    ) -> None:
        self._settings = settings
        self._resolver: Resolver = resolver or default_resolver
        self._respect_robots = (
            settings.respect_robots if respect_robots is None else respect_robots
        )
        self._client = httpx.AsyncClient(
            transport=transport,
            timeout=httpx.Timeout(settings.timeout_seconds),
            headers={
                "User-Agent": settings.user_agent,
                "Accept": "text/html,application/xhtml+xml,text/plain;q=0.9,*/*;q=0.1",
                "Accept-Language": "en;q=0.9,*;q=0.5",
            },
            follow_redirects=False,
        )
        self._robots_cache: dict[str, Protego | bool] = {}
        self._robots_delay: dict[str, float] = {}
        self._host_locks: dict[str, asyncio.Lock] = {}
        self._last_request: dict[str, float] = {}

    async def __aenter__(self) -> SafeFetcher:
        return self

    async def __aexit__(self, *exc_info: object) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        await self._client.aclose()

    async def _throttle(self, origin: str, delay: float) -> None:
        if delay <= 0:
            return
        lock = self._host_locks.setdefault(origin, asyncio.Lock())
        async with lock:
            now = time.monotonic()
            last = self._last_request.get(origin)
            if last is not None:
                wait = delay - (now - last)
                if wait > 0:
                    await asyncio.sleep(wait)
            self._last_request[origin] = time.monotonic()

    async def _allowed_by_robots(self, safe: SafeURL) -> bool:
        if not self._respect_robots:
            return True
        origin = _origin(safe)
        if origin not in self._robots_cache:
            rules: Protego | bool
            try:
                raw = await self._get_raw(
                    _robots_url(safe),
                    max_bytes=_ROBOTS_MAX_BYTES,
                    accept_types=None,
                    check_robots=False,
                )
                if 200 <= raw.status_code < 300:
                    rules = Protego.parse(decode_body(raw.content, raw.content_type))
                    try:
                        crawl_delay = rules.crawl_delay(ROBOTS_AGENT)
                        if crawl_delay:
                            self._robots_delay[origin] = float(crawl_delay)
                    except Exception:
                        pass
                elif raw.status_code in (401, 403) or raw.status_code >= 500:
                    rules = False
                else:
                    # 3xx without Location, 404, 410 and other 4xx: no restrictions
                    rules = True
            except (FetchError, URLSafetyError):
                rules = False
            self._robots_cache[origin] = rules

        cached = self._robots_cache[origin]
        if isinstance(cached, bool):
            return cached
        return bool(cached.can_fetch(safe.url, ROBOTS_AGENT))

    async def _get_raw(
        self,
        url: str,
        *,
        max_bytes: int,
        accept_types: frozenset[str] | None,
        check_robots: bool,
    ) -> RawResponse:
        current = url
        for hop in range(self._settings.max_redirects + 1):
            try:
                safe = validate_url(current)
            except URLSafetyError as exc:
                raise FetchBlocked(str(exc), kind="policy") from exc
            try:
                await resolve_and_validate(safe, self._resolver)
            except HostResolutionError as exc:
                raise FetchFailed(str(exc)) from exc
            except URLSafetyError as exc:
                raise FetchBlocked(str(exc), kind="policy") from exc
            if check_robots and not await self._allowed_by_robots(safe):
                raise FetchBlocked(f"Blocked by robots.txt: {safe.url}", kind="robots")

            origin = _origin(safe)
            delay = max(
                self._settings.per_host_delay_seconds,
                self._robots_delay.get(origin, 0.0),
            )
            await self._throttle(origin, delay)
            started = time.monotonic()
            try:
                async with self._client.stream(
                    "GET", safe.url, follow_redirects=False
                ) as response:
                    status = response.status_code
                    headers = httpx.Headers(response.headers)
                    final_url = str(response.url)
                    if status in _REDIRECT_STATUSES:
                        location = headers.get("location")
                        if not location:
                            raise FetchFailed(
                                f"Redirect without Location (HTTP {status})",
                                status_code=status,
                            )
                        if hop >= self._settings.max_redirects:
                            raise FetchFailed("Too many redirects")
                        current = urljoin(final_url, location)
                        continue

                    content_type = headers.get("content-type", "")
                    main_type = _parse_content_type(content_type)
                    if status < 400:
                        if accept_types is not None and main_type not in accept_types:
                            raise FetchUnsupported(
                                f"Unsupported content type: {main_type or 'unknown'}"
                            )
                        length_header = headers.get("content-length", "")
                        if length_header.isdigit() and int(length_header) > max_bytes:
                            raise FetchBlocked(
                                f"Response exceeds {max_bytes} byte limit.", kind="limit"
                            )
                        buffer = bytearray()
                        async for chunk in response.aiter_bytes():
                            buffer.extend(chunk)
                            if len(buffer) > max_bytes:
                                raise FetchBlocked(
                                    f"Response exceeds {max_bytes} byte limit.",
                                    kind="limit",
                                )
                        content = bytes(buffer)
                    else:
                        content = b""
                    elapsed_ms = int((time.monotonic() - started) * 1000)
                    return RawResponse(
                        requested_url=url,
                        final_url=final_url,
                        status_code=status,
                        headers=headers,
                        content=content,
                        content_type=content_type,
                        elapsed_ms=elapsed_ms,
                    )
            except (httpx.TimeoutException, httpx.HTTPError) as exc:
                raise FetchFailed(f"Request failed: {exc}") from exc

        raise FetchFailed("Too many redirects")  # pragma: no cover - loop guard

    async def check_policy(self, url: str) -> None:
        """Validate a URL against the same public-IP and robots policy without fetching it.

        Used before handing a URL to an optional third-party extraction
        fallback so policy-blocked URLs are never sent to that provider.
        Raises :class:`FetchBlocked` when the URL is not permitted.
        """
        try:
            safe = validate_url(url)
        except URLSafetyError as exc:
            raise FetchBlocked(str(exc), kind="policy") from exc
        try:
            await resolve_and_validate(safe, self._resolver)
        except HostResolutionError as exc:
            raise FetchFailed(str(exc)) from exc
        except URLSafetyError as exc:
            raise FetchBlocked(str(exc), kind="policy") from exc
        if not await self._allowed_by_robots(safe):
            raise FetchBlocked(f"Blocked by robots.txt: {safe.url}", kind="robots")

    async def fetch_page(self, url: str) -> FetchResponse:
        """Fetch an allowed public page and return decoded text."""
        try:
            raw = await self._get_raw(
                url,
                max_bytes=self._settings.max_response_bytes,
                accept_types=ALLOWED_CONTENT_TYPES,
                check_robots=True,
            )
        except URLSafetyError as exc:
            raise FetchBlocked(str(exc), kind="policy") from exc
        if raw.status_code >= 400:
            raise FetchFailed(f"HTTP {raw.status_code}", status_code=raw.status_code)
        text = decode_body(raw.content, raw.content_type)
        return FetchResponse(
            url=url,
            final_url=raw.final_url,
            status_code=raw.status_code,
            content_type=raw.content_type,
            text=text,
            bytes_read=len(raw.content),
            elapsed_ms=raw.elapsed_ms,
        )
