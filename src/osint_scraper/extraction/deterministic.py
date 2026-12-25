# SPDX-License-Identifier: AGPL-3.0-only
"""Rule-based deterministic claim extraction for no-LLM runs.

Patterns are intentionally conservative and high precision: they only emit
claims for explicit sentence patterns that mention the research target and
capture an object from the same sentence. The full sentence is stored as the
evidence quote, with exact offsets computed from the stored text. Sentences
containing redaction markers are rejected so no claim can quote a removed
sensitive value.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass

from osint_scraper.domain.enums import FindingCategory, TargetKind
from osint_scraper.domain.models import Target
from osint_scraper.extraction.claims import (
    MAX_QUOTE_CHARS,
    REDACTED_MARKER,
    ClaimExtractionResult,
    VerifiedClaim,
)

DEFAULT_CONFIDENCE = 0.7

_SENTENCE_RE = re.compile(r"[^.!?\n]+(?:[.!?]+|$)")
# A capitalised multi-word organisation-like object, allowing lower-case
# connectors such as "of", "and", "&".
_ORG = r"[A-Z][\w&'-]*(?:\s+(?:[A-Z][\w&'-]*|of|and|&)){0,8}"
_FREE_OBJECT = r"[^.;\n]{3,120}"
_ROLE = (
    r"CEO|CTO|CFO|COO|co-founder|founder|director|president|"
    r"chair(?:man|woman|person)?|head|lead|manager|researcher|professor|"
    r"engineer|scientist|author|journalist"
)


@dataclass(frozen=True)
class _Pattern:
    template: str
    predicate: str
    category: FindingCategory
    # When true, a named "predicate" group in the regex overrides ``predicate``.
    use_group_predicate: bool = False


_COMMON_PATTERNS: tuple[_Pattern, ...] = (
    _Pattern(
        r"{target}\s+(?:is|was)\s+founded\s+in\s+(?P<object>(?:18|19|20)\d{2})",
        "founded in",
        FindingCategory.CORPORATE_REGISTRY,
    ),
    _Pattern(
        rf"{{target}}\s+(?:is|was)\s+(?:headquartered|based)\s+in\s+(?P<object>{_ORG})",
        "headquartered in",
        FindingCategory.BUSINESS,
    ),
    _Pattern(
        r"{target}\s+(?P<predicate>provides|offers|develops|sells|builds|manufactures)\s+"
        rf"(?P<object>{_FREE_OBJECT})",
        "",
        FindingCategory.BUSINESS,
        use_group_predicate=True,
    ),
)

_PERSON_PATTERNS: tuple[_Pattern, ...] = (
    _Pattern(
        rf"{{target}}\s+works?\s+(?:at|for)\s+(?P<object>{_ORG})",
        "works at",
        FindingCategory.EMPLOYMENT,
    ),
    _Pattern(
        rf"{{target}}\s+joined\s+(?P<object>{_ORG})(?:\s+in\s+(?:18|19|20)\d{{2}})?",
        "joined",
        FindingCategory.EMPLOYMENT,
    ),
    _Pattern(
        rf"{{target}}\s+(?:is|was)\s+(?:the\s+|a\s+|an\s+)?(?P<role>{_ROLE})\s+"
        rf"(?:of|at)\s+(?P<object>{_ORG})",
        "is",
        FindingCategory.EMPLOYMENT,
    ),
    _Pattern(
        rf"{{target}}\s+(?:graduated|studied)\s+(?:from|at)\s+(?P<object>{_ORG})",
        "graduated from",
        FindingCategory.AFFILIATION,
    ),
    _Pattern(
        rf"{{target}}\s+published\s+(?P<object>{_FREE_OBJECT})",
        "published",
        FindingCategory.PUBLICATION,
    ),
)

_CORPORATE_PATTERNS: tuple[_Pattern, ...] = (
    _Pattern(
        rf"{{target}}\s+(?:acquired|bought)\s+(?P<object>{_ORG})",
        "acquired",
        FindingCategory.BUSINESS,
    ),
    _Pattern(
        r"{target}\s+(?P<predicate>announced|launched|released)\s+"
        rf"(?P<object>{_FREE_OBJECT})",
        "",
        FindingCategory.MEDIA,
        use_group_predicate=True,
    ),
)


def _patterns_for(kind: TargetKind) -> tuple[_Pattern, ...]:
    if kind is TargetKind.PERSON:
        return _COMMON_PATTERNS + _PERSON_PATTERNS
    if kind in {
        TargetKind.COMPANY,
        TargetKind.DOMAIN,
        TargetKind.USERNAME,
        TargetKind.EMAIL,
    }:
        return _COMMON_PATTERNS + _CORPORATE_PATTERNS
    # Phone/address seeds: only the common patterns (if the target explicitly
    # appears in a sentence like "<target> provides ...").
    return _COMMON_PATTERNS


def _iter_sentences(text: str) -> Iterator[tuple[int, int, str]]:
    for match in _SENTENCE_RE.finditer(text):
        raw = match.group(0)
        lead = len(raw) - len(raw.lstrip())
        quote = raw.strip()
        if not quote:
            continue
        start = match.start() + lead
        yield start, start + len(quote), quote


class DeterministicClaimExtractor:
    """Extract conservative claims using explicit sentence patterns."""

    def __init__(self, *, max_claims: int = 25) -> None:
        self._max_claims = max_claims

    def extract(self, text: str, target: Target) -> ClaimExtractionResult:
        if not text.strip():
            return ClaimExtractionResult()
        # Only the target mention is case-insensitive. Keywords are matched in
        # their normal lower-case prose form, while organisation-name tokens
        # keep their capitalisation requirement.
        target_re = rf"(?i:(?<!\w){re.escape(target.normalized)}(?!\w))"
        compiled: list[tuple[re.Pattern[str], _Pattern]] = [
            (re.compile(spec.template.replace("{target}", target_re)), spec)
            for spec in _patterns_for(target.kind)
        ]

        claims: list[VerifiedClaim] = []
        rejected = 0
        seen: set[tuple[str, str, str, str]] = set()
        for start, end, quote in _iter_sentences(text):
            if REDACTED_MARKER in quote:
                continue
            if len(quote) < 3 or len(quote) > MAX_QUOTE_CHARS:
                continue
            for pattern, spec in compiled:
                match = pattern.search(quote)
                if match is None:
                    continue
                groups = match.groupdict()
                raw_object = (groups.get("object") or "").strip(" \t,;:-")
                if not raw_object:
                    continue
                object_text = " ".join(raw_object.split())
                if not object_text:
                    continue
                predicate = spec.predicate
                if spec.use_group_predicate and groups.get("predicate"):
                    predicate = groups["predicate"].casefold()
                role = (groups.get("role") or "").strip()
                if role:
                    object_text = f"{role} at {object_text}"
                key = (
                    target.value.casefold(),
                    predicate.casefold(),
                    object_text.casefold(),
                    quote,
                )
                if key in seen:
                    continue
                if len(claims) >= self._max_claims:
                    rejected += 1
                    continue
                seen.add(key)
                claims.append(
                    VerifiedClaim(
                        subject=target.value,
                        predicate=predicate,
                        object=object_text,
                        category=spec.category.value,
                        quote=quote,
                        span_start=start,
                        span_end=end,
                        confidence=DEFAULT_CONFIDENCE,
                    )
                )
        return ClaimExtractionResult(claims=claims, rejected_count=rejected)
