# SPDX-License-Identifier: AGPL-3.0-only
"""Transparent, deliberately modest verification assessments.

Two separate things live here:

* **Source reliability tiers** are heuristics based on the registrable domain
  and target kind. They are not an authority ranking; unrecognised domains are
  explicitly ``unclassified`` rather than being assigned a made-up score.
* **Claim corroboration / contradiction** compares verified claim findings
  across independent registrable domains. Same-claim agreement across at least
  two domains becomes ``corroborated``; differing objects for the same
  normalised subject+predicate become ``conflicting``; everything else is
  ``single_source``. Sensitive detector findings keep ``directly_supported``.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass

from osint_scraper.domain.enums import TargetKind, VerificationStatus
from osint_scraper.domain.models import Target, normalize_domain
from osint_scraper.identity.resolution import normalize_text
from osint_scraper.storage.models import FindingRow, SourceRow

_CLAIM_METHODS = frozenset({"llm", "deterministic"})
# Actions/events/offers are not single-valued fact slots: two sources reporting
# different announcements, publications, acquisitions, roles or offerings are
# not contradicting each other. Conflicting different objects is only meaningful
# for functional predicates (e.g. founded in, headquartered in, a role title).
_MULTI_VALUED_PREDICATES = frozenset(
    {
        "announced",
        "launched",
        "released",
        "published",
        "acquired",
        "bought",
        "joined",
        "works at",
        "worked at",
        "graduated from",
        "studied at",
        "provides",
        "offers",
        "develops",
        "sells",
        "builds",
        "manufactures",
        "holds role",
    }
)
_GOV_DOMAIN_RE = re.compile(r"(^|\.)(gov|mil|europa|gouv|gc)(\.[a-z]{2,3})?$")
_SOCIAL_OR_DIRECTORY = frozenset(
    {
        "linkedin.com",
        "facebook.com",
        "x.com",
        "twitter.com",
        "instagram.com",
        "github.com",
        "reddit.com",
        "youtube.com",
        "tiktok.com",
        "pinterest.com",
        "medium.com",
        "about.me",
        "linktr.ee",
        "crunchbase.com",
        "glassdoor.com",
        "indeed.com",
        "wikipedia.org",
    }
)


@dataclass(frozen=True)
class SourceReliability:
    tier: str  # primary | official | social_or_directory | unclassified
    rationale: str

    def as_dict(self) -> dict[str, str]:
        return {"tier": self.tier, "rationale": self.rationale}


@dataclass(frozen=True)
class Contradiction:
    subject: str
    predicate: str
    objects: tuple[str, ...]
    finding_ids: tuple[str, ...]
    source_ids: tuple[str, ...]

    def as_dict(self) -> dict[str, object]:
        return {
            "subject": self.subject,
            "predicate": self.predicate,
            "objects": list(self.objects),
            "finding_ids": list(self.finding_ids),
            "source_ids": list(self.source_ids),
        }


def _target_domain(target: Target) -> str | None:
    if target.kind is TargetKind.DOMAIN:
        return normalize_domain(target.normalized)
    if target.kind is TargetKind.EMAIL and "@" in target.normalized:
        return normalize_domain(target.normalized.rsplit("@", 1)[1])
    return None


def assess_source_reliability(source: SourceRow, target: Target) -> SourceReliability:
    """Heuristic reliability tier and human-readable rationale for a source."""
    domain = normalize_domain(source.domain) if source.domain else ""
    target_domain = _target_domain(target)
    if target_domain and domain == target_domain:
        return SourceReliability(
            tier="primary",
            rationale=f"source is on the target's own domain ({domain})",
        )
    if domain and _GOV_DOMAIN_RE.search(domain):
        return SourceReliability(
            tier="official",
            rationale=f"government/registry-style domain ({domain})",
        )
    if domain in _SOCIAL_OR_DIRECTORY:
        return SourceReliability(
            tier="social_or_directory",
            rationale=f"known social/directory platform ({domain})",
        )
    return SourceReliability(
        tier="unclassified",
        rationale="no reliability classification matched (heuristic only)",
    )


def is_claim_finding(finding: FindingRow) -> bool:
    return (
        finding.extraction_method in _CLAIM_METHODS
        and bool(finding.claim_subject)
        and bool(finding.claim_predicate)
        and bool(finding.claim_object)
    )


def _group_key(finding: FindingRow) -> tuple[str, str]:
    return (
        normalize_text(finding.claim_subject),
        normalize_text(finding.claim_predicate),
    )


def _object_key(finding: FindingRow) -> str:
    return normalize_text(finding.claim_object)


def _source_domains(sources: Sequence[SourceRow]) -> dict[str, str]:
    return {
        source.id: (normalize_domain(source.domain) if source.domain else "")
        for source in sources
    }


def _agreement_status(items: Sequence[FindingRow], domains: dict[str, str]) -> str:
    independent_domains = {
        domains.get(item.source_id or "", "") for item in items if item.source_id
    }
    independent_domains.discard("")
    if len(independent_domains) >= 2:
        return VerificationStatus.CORROBORATED.value
    return VerificationStatus.SINGLE_SOURCE.value


def assess_claim_statuses(
    findings: Sequence[FindingRow], sources: Sequence[SourceRow]
) -> dict[str, str]:
    """Map claim finding IDs to single_source / corroborated / conflicting.

    Only functional (single-valued) predicates can conflict. Multi-valued
    event/action predicates are assessed per distinct object instead.
    """
    domains = _source_domains(sources)
    groups: dict[tuple[str, str], list[FindingRow]] = {}
    for finding in findings:
        if is_claim_finding(finding):
            groups.setdefault(_group_key(finding), []).append(finding)

    statuses: dict[str, str] = {}
    for (_, predicate_norm), items in groups.items():
        object_keys = {_object_key(item) for item in items}
        if predicate_norm in _MULTI_VALUED_PREDICATES:
            by_object: dict[str, list[FindingRow]] = {}
            for item in items:
                by_object.setdefault(_object_key(item), []).append(item)
            for sub_items in by_object.values():
                status = _agreement_status(sub_items, domains)
                for item in sub_items:
                    statuses[item.id] = status
            continue
        if len(object_keys) > 1:
            for item in items:
                statuses[item.id] = VerificationStatus.CONFLICTING.value
            continue
        status = _agreement_status(items, domains)
        for item in items:
            statuses[item.id] = status
    return statuses


def find_contradictions(
    findings: Sequence[FindingRow], sources: Sequence[SourceRow]
) -> list[Contradiction]:
    """List functional claim groups whose normalised subject+predicate has multiple objects."""
    groups: dict[tuple[str, str], list[FindingRow]] = {}
    for finding in findings:
        if is_claim_finding(finding):
            groups.setdefault(_group_key(finding), []).append(finding)
    contradictions: list[Contradiction] = []
    for (_, predicate_norm), items in groups.items():
        if predicate_norm in _MULTI_VALUED_PREDICATES:
            continue
        object_keys = {_object_key(item) for item in items}
        if len(object_keys) <= 1:
            continue
        seen_objects: set[str] = set()
        objects: list[str] = []
        for item in items:
            key = _object_key(item)
            if key not in seen_objects:
                seen_objects.add(key)
                objects.append(item.claim_object or "")
        source_ids = sorted(
            {item.source_id for item in items if item.source_id is not None}
        )
        contradictions.append(
            Contradiction(
                subject=items[0].claim_subject or "",
                predicate=items[0].claim_predicate or "",
                objects=tuple(objects),
                finding_ids=tuple(item.id for item in items),
                source_ids=tuple(source_ids),
            )
        )
    contradictions.sort(key=lambda item: (item.subject.casefold(), item.predicate.casefold()))
    return contradictions
