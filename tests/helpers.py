# SPDX-License-Identifier: AGPL-3.0-only
"""Shared test helpers: a fake public resolver and httpx mock transports."""

from __future__ import annotations

import socket
from collections.abc import Callable, Mapping
from typing import Any

import httpx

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
