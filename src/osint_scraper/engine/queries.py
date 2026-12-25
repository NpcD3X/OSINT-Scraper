# SPDX-License-Identifier: AGPL-3.0-only
"""Deterministic query-family generation.

No LLM is required and none is called here. Extra queries aimed at personal
contact data are only generated when the session has full sensitive scope.
"""

from __future__ import annotations

from dataclasses import dataclass

from osint_scraper.domain.enums import Depth, SensitiveScope, TargetKind
from osint_scraper.domain.models import Target


@dataclass(frozen=True)
class PlannedQuery:
    text: str
    family: str


def _quote(value: str) -> str:
    cleaned = " ".join(value.replace('"', " ").split())
    return f'"{cleaned}"'


def _dedupe(queries: list[PlannedQuery]) -> list[PlannedQuery]:
    seen: set[str] = set()
    result: list[PlannedQuery] = []
    for query in queries:
        key = " ".join(query.text.lower().split())
        if key in seen:
            continue
        seen.add(key)
        result.append(query)
    return result


def _person_queries(target: Target, scope: SensitiveScope) -> list[PlannedQuery]:
    name = target.normalized
    quoted = _quote(name)
    context = target.context.strip() if target.context else ""
    tier1: list[PlannedQuery] = [
        PlannedQuery(quoted, "identity"),
        PlannedQuery(f"{quoted} linkedin", "professional"),
        PlannedQuery(f"{quoted} filetype:pdf", "documents"),
    ]
    if context:
        tier1.insert(1, PlannedQuery(f"{quoted} {_quote(context)}", "identity"))

    tier2: list[PlannedQuery] = [
        PlannedQuery(f"{quoted} github", "social"),
        PlannedQuery(f"{quoted} facebook", "social"),
        PlannedQuery(f"{quoted} instagram", "social"),
        PlannedQuery(f"{quoted} x.com", "social"),
        PlannedQuery(f"{quoted} news", "news"),
        PlannedQuery(f"{quoted} cv filetype:pdf", "documents"),
    ]
    tier3: list[PlannedQuery] = [
        PlannedQuery(f"{quoted} resume", "documents"),
        PlannedQuery(f"{quoted} publications", "publications"),
        PlannedQuery(f"{quoted} interview", "media"),
    ]
    if scope is SensitiveScope.FULL:
        tier2.extend(
            [
                PlannedQuery(f"{quoted} email", "contact"),
                PlannedQuery(f"{quoted} phone", "contact"),
            ]
        )
        tier3.extend(
            [
                PlannedQuery(f"{quoted} address", "contact"),
                PlannedQuery(f"{quoted} contact", "contact"),
            ]
        )
    return tier1 + tier2 + tier3


def _company_queries(target: Target) -> list[PlannedQuery]:
    name = _quote(target.normalized)
    context = target.context.strip() if target.context else ""
    tier1 = [
        PlannedQuery(name, "identity"),
        PlannedQuery(f"{name} official website", "business"),
        PlannedQuery(f"{name} directors", "corporate_registry"),
    ]
    if context:
        tier1.append(PlannedQuery(f"{name} {_quote(context)}", "identity"))
    tier2 = [
        PlannedQuery(f"{name} registration", "corporate_registry"),
        PlannedQuery(f"{name} news", "news"),
        PlannedQuery(f"{name} contact", "business"),
        PlannedQuery(f"{name} linkedin", "professional"),
    ]
    tier3 = [
        PlannedQuery(f"{name} subsidiaries", "corporate_registry"),
        PlannedQuery(f"{name} annual report filetype:pdf", "documents"),
        PlannedQuery(f"{name} regulatory", "regulatory"),
        PlannedQuery(f"{name} products services", "business"),
    ]
    return tier1 + tier2 + tier3


def _username_queries(target: Target) -> list[PlannedQuery]:
    username = _quote(target.normalized)
    return [
        PlannedQuery(username, "identity"),
        PlannedQuery(f"{username} github", "social"),
        PlannedQuery(f"{username} profile", "social"),
        PlannedQuery(f"{username} site:reddit.com", "social"),
        PlannedQuery(f"{username} site:x.com", "social"),
        PlannedQuery(f"{username} site:instagram.com", "social"),
        PlannedQuery(f"{username} forum", "social"),
        PlannedQuery(f"{username} site:gitlab.com", "social"),
    ]


def _email_queries(target: Target) -> list[PlannedQuery]:
    email = _quote(target.normalized)
    return [
        PlannedQuery(email, "identity"),
        PlannedQuery(f"{email} profile", "social"),
        PlannedQuery(f"{email} github", "social"),
        PlannedQuery(f"{email} filetype:pdf", "documents"),
    ]


def _phone_queries(target: Target) -> list[PlannedQuery]:
    phone = _quote(target.normalized)
    return [
        PlannedQuery(phone, "identity"),
        PlannedQuery(f"{phone} contact", "contact"),
        PlannedQuery(f"{phone} whatsapp", "contact"),
    ]


def _domain_queries(target: Target) -> list[PlannedQuery]:
    domain = target.normalized.lower()
    quoted = _quote(domain)
    return [
        PlannedQuery(quoted, "identity"),
        PlannedQuery(f"site:{domain}", "business"),
        PlannedQuery(f"{quoted} about", "business"),
        PlannedQuery(f"{quoted} contact", "business"),
        PlannedQuery(f"{quoted} filetype:pdf", "documents"),
        PlannedQuery(f"{quoted} reviews", "media"),
        PlannedQuery(f"{quoted} news", "news"),
        PlannedQuery(f"{quoted} linkedin", "professional"),
    ]


def _address_queries(target: Target) -> list[PlannedQuery]:
    address = _quote(target.normalized)
    return [
        PlannedQuery(address, "identity"),
        PlannedQuery(f"{address} property", "business"),
        PlannedQuery(f"{address} company", "business"),
        PlannedQuery(f"{address} news", "news"),
    ]


def generate_queries(
    target: Target,
    depth: Depth,
    *,
    sensitive_scope: SensitiveScope = SensitiveScope.NONE,
    max_queries: int | None = None,
) -> list[PlannedQuery]:
    """Return an ordered, deduplicated list of planned search queries."""
    if target.kind is TargetKind.PERSON:
        all_queries = _person_queries(target, sensitive_scope)
    elif target.kind is TargetKind.COMPANY:
        all_queries = _company_queries(target)
    elif target.kind is TargetKind.USERNAME:
        all_queries = _username_queries(target)
    elif target.kind is TargetKind.EMAIL:
        all_queries = _email_queries(target)
    elif target.kind is TargetKind.PHONE:
        all_queries = _phone_queries(target)
    elif target.kind is TargetKind.DOMAIN:
        all_queries = _domain_queries(target)
    elif target.kind is TargetKind.ADDRESS:
        all_queries = _address_queries(target)
    else:  # pragma: no cover - exhaustive enum
        all_queries = [PlannedQuery(_quote(target.normalized), "identity")]

    if depth is Depth.QUICK:
        limit = 4
    elif depth is Depth.STANDARD:
        limit = 8
    else:
        limit = len(all_queries)

    queries = _dedupe(all_queries)[:limit]
    if max_queries is not None:
        queries = queries[: max(0, max_queries)]
    return queries
