# SPDX-License-Identifier: AGPL-3.0-only
"""Network safety: URL validation and SSRF protection.

Every outbound fetch must pass through these helpers. The fetch layer resolves
the hostname, rejects non-public addresses (loopback, private, link-local,
metadata, multicast, reserved) and re-validates each redirect target.
"""

from __future__ import annotations

import asyncio
import ipaddress
import socket
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

MAX_URL_LENGTH = 4096

Resolver = Callable[[str, int], Sequence[tuple[Any, ...]]]


class URLSafetyError(ValueError):
    """A URL or resolved address is unsafe or not permitted."""


class HostResolutionError(URLSafetyError):
    """The hostname could not be resolved (operational failure, not a policy block)."""


@dataclass(frozen=True)
class SafeURL:
    url: str
    scheme: str
    host: str
    port: int


def _is_public_ip(address: str) -> bool:
    try:
        ip = ipaddress.ip_address(address.split("%")[0])
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return bool(ip.is_global)


def is_public_ip(address: str) -> bool:
    """Public helper for tests and guards."""
    return _is_public_ip(address)


def validate_url(url: str) -> SafeURL:
    """Validate scheme, credentials and host syntax of an outbound URL."""
    if not isinstance(url, str):
        raise URLSafetyError("URL must be a string.")
    cleaned = url.strip()
    if not cleaned or len(cleaned) > MAX_URL_LENGTH:
        raise URLSafetyError("URL is empty or too long.")
    if any(ord(ch) < 32 or ch.isspace() for ch in cleaned):
        raise URLSafetyError("URL contains whitespace or control characters.")
    try:
        parts = urlsplit(cleaned)
        port = parts.port
    except ValueError as exc:
        raise URLSafetyError(f"Malformed URL: {exc}") from exc
    if parts.scheme.lower() not in {"http", "https"}:
        raise URLSafetyError(f"Unsupported URL scheme: {parts.scheme!r}")
    if parts.username or parts.password:
        raise URLSafetyError("URLs containing credentials are not allowed.")
    host = (parts.hostname or "").rstrip(".").lower()
    if not host:
        raise URLSafetyError("URL has no hostname.")
    if host == "localhost" or host.endswith(".localhost") or host.endswith(".local"):
        raise URLSafetyError("Local hostnames are not allowed.")
    if not host.isascii():
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError as exc:
            raise URLSafetyError("Invalid internationalised hostname.") from exc
    effective_port = port if port is not None else (443 if parts.scheme.lower() == "https" else 80)
    if not 1 <= effective_port <= 65535:
        raise URLSafetyError("Invalid port.")
    return SafeURL(
        url=cleaned,
        scheme=parts.scheme.lower(),
        host=host,
        port=effective_port,
    )


def default_resolver(host: str, port: int) -> Sequence[tuple[Any, ...]]:
    return socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)


def _extract_addresses(infos: Sequence[tuple[Any, ...]]) -> tuple[str, ...]:
    addresses: list[str] = []
    for info in infos:
        try:
            sockaddr = info[4]
            address = str(sockaddr[0])
        except (IndexError, TypeError):
            continue
        addresses.append(address)
    return tuple(addresses)


def ensure_public_addresses(addresses: Sequence[str]) -> None:
    """Raise if any resolved address is non-public."""
    if not addresses:
        raise URLSafetyError("Host did not resolve to any address.")
    for address in addresses:
        if not _is_public_ip(address):
            raise URLSafetyError(f"Blocked non-public address: {address}")


async def resolve_and_validate(
    safe_url: SafeURL,
    resolver: Resolver = default_resolver,
) -> tuple[str, ...]:
    """Resolve the host and ensure every address is public."""
    try:
        literal = ipaddress.ip_address(safe_url.host)
    except ValueError:
        literal = None
    if literal is not None:
        ensure_public_addresses([str(literal)])
        return (str(literal),)

    try:
        infos = await asyncio.to_thread(resolver, safe_url.host, safe_url.port)
    except OSError as exc:
        raise HostResolutionError(
            f"Could not resolve host {safe_url.host!r}: {exc}"
        ) from exc
    addresses = _extract_addresses(infos)
    if not addresses:
        raise HostResolutionError(
            f"Could not resolve host {safe_url.host!r}: no addresses returned"
        )
    ensure_public_addresses(addresses)
    return addresses
