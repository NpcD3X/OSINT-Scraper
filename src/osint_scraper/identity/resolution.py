# SPDX-License-Identifier: AGPL-3.0-only
"""Deterministic identity-link proposals and user-confirmed clusters.

Two extracted sources get a *proposed* link when transparent signals reach at
least the weak threshold. Name-only mentions are never enough: the title
mention signal is deliberately tiny, and below-threshold pairs produce no
link. Proposals are stored with ``status = "proposed"`` and are **never**
auto-confirmed. Clusters are derived only from links a human explicitly
confirmed via the review queue.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Sequence
from dataclasses import dataclass
from urllib.parse import urlsplit

from osint_scraper.config.settings import IdentitySettings
from osint_scraper.domain.enums import (
    IdentityLinkStatus,
    MatchLevel,
    SourceStatus,
    TargetKind,
)
from osint_scraper.domain.models import Target, normalize_domain
from osint_scraper.storage.models import IdentityLinkRow, SourceRow

_CONTEXT_STOPWORDS = frozenset(
    {
        "the",
        "and",
        "for",
        "with",
        "from",
        "that",
        "this",
        "their",
        "have",
        "has",
        "are",
        "was",
        "were",
        "into",
        "about",
    }
)


def normalize_text(value: str | None) -> str:
    """Casefold, strip accents/punctuation and collapse whitespace."""
    if not value:
        return ""
    folded = (
        unicodedata.normalize("NFKD", value)
        .encode("ascii", "ignore")
        .decode("ascii")
        .casefold()
    )
    return " ".join(re.findall(r"[a-z0-9]+", folded))


def _compact(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "", normalize_text(value))


def _contains_phrase(haystack_normalized: str, needle_normalized: str) -> bool:
    if not haystack_normalized or not needle_normalized:
        return False
    return f" {needle_normalized} " in f" {haystack_normalized} "


def _context_tokens(context: str | None) -> list[str]:
    if not context:
        return []
    return [
        token
        for token in normalize_text(context).split()
        if len(token) >= 3 and token not in _CONTEXT_STOPWORDS
    ]


def _target_domain(target: Target) -> str | None:
    if target.kind is TargetKind.DOMAIN:
        return normalize_domain(target.normalized)
    if target.kind is TargetKind.EMAIL and "@" in target.normalized:
        return normalize_domain(target.normalized.rsplit("@", 1)[1])
    return None


@dataclass(frozen=True)
class SourceCandidate:
    source_id: str
    url: str
    domain: str
    title: str
    author: str | None
    site_name: str | None

    @classmethod
    def from_source(cls, source: SourceRow) -> SourceCandidate:
        return cls(
            source_id=source.id,
            url=source.url,
            domain=source.domain or "",
            title=source.title or "",
            author=source.author,
            site_name=source.site_name,
        )


@dataclass(frozen=True)
class IdentitySignal:
    name: str
    weight: float
    detail: str

    def as_dict(self) -> dict[str, object]:
        return {"name": self.name, "weight": self.weight, "detail": self.detail}


@dataclass(frozen=True)
class IdentityAssessment:
    score: float
    level: MatchLevel
    signals: tuple[IdentitySignal, ...]


@dataclass(frozen=True)
class ProposedIdentityLink:
    left_source_id: str
    right_source_id: str
    score: float
    level: MatchLevel
    signals: tuple[IdentitySignal, ...]


@dataclass(frozen=True)
class IdentityCluster:
    member_source_ids: tuple[str, ...]


def assess_pair(
    left: SourceCandidate,
    right: SourceCandidate,
    target: Target,
    settings: IdentitySettings,
) -> IdentityAssessment:
    """Compute transparent weighted signals between two source candidates."""
    signals: list[IdentitySignal] = []

    def add(name: str, weight: float, detail: str) -> None:
        if weight > 0:
            signals.append(IdentitySignal(name=name, weight=round(weight, 4), detail=detail))

    target_norm = normalize_text(target.value)

    # Same publisher domain: a weak contextual hint, not an identity proof.
    left_domain = normalize_domain(left.domain) if left.domain else ""
    right_domain = normalize_domain(right.domain) if right.domain else ""
    if left_domain and left_domain == right_domain:
        add(
            "same_domain",
            settings.weight_same_domain,
            f"same publisher domain ({left_domain})",
        )

    # Byline comparison.
    left_author = normalize_text(left.author)
    right_author = normalize_text(right.author)
    if left_author and left_author == right_author:
        if target_norm and (
            left_author == target_norm
            or _contains_phrase(left_author, target_norm)
        ):
            add(
                "author_matches_target",
                settings.weight_author_is_target,
                "both pages carry a byline matching the target",
            )
        else:
            add(
                "same_author",
                settings.weight_same_author,
                "matching byline across both sources",
            )

    # Target name appearing in both titles is weak by itself.
    if target_norm:
        left_title = normalize_text(left.title)
        right_title = normalize_text(right.title)
        if _contains_phrase(left_title, target_norm) and _contains_phrase(
            right_title, target_norm
        ):
            add(
                "title_mention",
                settings.weight_title_mention,
                "target name appears in both page titles",
            )

    # Shared disambiguating context (employer, city, industry, ...).
    context_tokens = _context_tokens(target.context)
    if context_tokens:
        left_blob = normalize_text(
            " ".join(
                part
                for part in (left.title, left.site_name, left.author, left.url)
                if part
            )
        )
        right_blob = normalize_text(
            " ".join(
                part
                for part in (right.title, right.site_name, right.author, right.url)
                if part
            )
        )
        matched = [
            token
            for token in context_tokens
            if _contains_phrase(left_blob, token)
            and _contains_phrase(right_blob, token)
        ]
        if matched:
            add(
                "context_match",
                settings.weight_context_match,
                "shared context terms: " + ", ".join(sorted(set(matched))),
            )

    # Domain targets: both sources on the target's domain.
    target_domain = _target_domain(target)
    if target_domain and left_domain == target_domain and right_domain == target_domain:
        add(
            "target_domain_anchor",
            settings.weight_target_domain_anchor,
            f"both sources are on the target domain ({target_domain})",
        )

    # Username targets: the handle appears in both URL paths.
    if target.kind is TargetKind.USERNAME:
        handle = _compact(target.normalized)
        if handle:
            left_path = _compact(urlsplit(left.url).path)
            right_path = _compact(urlsplit(right.url).path)
            if handle in left_path and handle in right_path:
                add(
                    "handle_in_urls",
                    settings.weight_handle_in_urls,
                    "target handle appears in both URL paths",
                )

    score = round(min(1.0, sum(signal.weight for signal in signals)), 4)
    if score >= settings.strong_threshold:
        level = MatchLevel.STRONG_POSSIBLE
    elif score >= settings.weak_threshold:
        level = MatchLevel.WEAK_POSSIBLE
    else:
        level = MatchLevel.INSUFFICIENT
    return IdentityAssessment(score=score, level=level, signals=tuple(signals))


# Signals that are too generic to justify identity review on their own:
# pages on the same publisher domain that merely both mention the target name
# are not separate candidate identities. A link needs at least one signal
# beyond these two.
_NON_ANCHOR_SIGNALS = frozenset({"same_domain", "title_mention"})


def propose_identity_links(
    sources: Sequence[SourceRow],
    target: Target,
    settings: IdentitySettings,
) -> list[ProposedIdentityLink]:
    """Evaluate all extracted source pairs and return useful proposals.

    Name-only, below-threshold and same-domain/title-only pairs produce no
    link. Proposals are never confirmed here; the caller persists them as
    ``proposed`` for review.
    """
    candidates = [
        SourceCandidate.from_source(source)
        for source in sources
        if source.status == SourceStatus.EXTRACTED.value
    ]
    proposals: list[ProposedIdentityLink] = []
    for index, left in enumerate(candidates):
        for right in candidates[index + 1 :]:
            assessment = assess_pair(left, right, target, settings)
            if assessment.level not in {
                MatchLevel.STRONG_POSSIBLE,
                MatchLevel.WEAK_POSSIBLE,
            }:
                continue
            if not any(
                signal.name not in _NON_ANCHOR_SIGNALS
                for signal in assessment.signals
            ):
                continue
            first, second = sorted(
                (left.source_id, right.source_id)
            )
            proposals.append(
                ProposedIdentityLink(
                    left_source_id=first,
                    right_source_id=second,
                    score=assessment.score,
                    level=assessment.level,
                    signals=assessment.signals,
                )
            )
    return proposals


def confirmed_clusters(
    sources: Sequence[SourceRow],
    links: Sequence[IdentityLinkRow],
) -> list[IdentityCluster]:
    """Build clusters from **confirmed** links only (never auto-merged)."""
    source_ids = [source.id for source in sources]
    parent: dict[str, str] = {source_id: source_id for source_id in source_ids}

    def find(item: str) -> str:
        while parent[item] != item:
            parent[item] = parent[parent[item]]
            item = parent[item]
        return item

    def union(first: str, second: str) -> None:
        root_a, root_b = find(first), find(second)
        if root_a != root_b:
            parent[root_b] = root_a

    for link in links:
        if link.status != IdentityLinkStatus.CONFIRMED.value:
            continue
        if (
            link.left_source_id in parent
            and link.right_source_id in parent
        ):
            union(link.left_source_id, link.right_source_id)

    grouped: dict[str, list[str]] = {}
    for source_id in source_ids:
        grouped.setdefault(find(source_id), []).append(source_id)
    clusters = [
        IdentityCluster(member_source_ids=tuple(members))
        for members in grouped.values()
        if len(members) >= 2
    ]
    order = {source_id: index for index, source_id in enumerate(source_ids)}
    clusters.sort(key=lambda cluster: order[cluster.member_source_ids[0]])
    return clusters
