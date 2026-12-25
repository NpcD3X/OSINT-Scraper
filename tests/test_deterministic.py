# SPDX-License-Identifier: AGPL-3.0-only
from __future__ import annotations

from osint_scraper.domain.enums import TargetKind
from osint_scraper.domain.models import Target
from osint_scraper.extraction.deterministic import DeterministicClaimExtractor


def _extract(text: str, kind: TargetKind = TargetKind.PERSON, value: str = "Alice Example"):
    return DeterministicClaimExtractor(max_claims=25).extract(
        text, Target(kind=kind, value=value)
    )


def test_person_patterns_and_spans() -> None:
    text = (
        "Alice Example works at Example Corp as a research lead. "
        "Alice Example joined Example Corp in 2021. "
        "Alice Example is the CEO of Example Corp. "
        "Alice Example graduated from MIT in 2015. "
        "Alice Example published a paper on privacy."
    )
    result = _extract(text)
    assert result.error is None
    assert result.rejected_count == 0
    claims = result.claims
    assert len(claims) == 5
    by_predicate = {c.predicate: c for c in claims}
    assert by_predicate["works at"].object == "Example Corp"
    assert by_predicate["works at"].category == "employment"
    assert by_predicate["joined"].object == "Example Corp"
    assert by_predicate["is"].object == "CEO at Example Corp"
    assert by_predicate["graduated from"].object == "MIT"
    assert by_predicate["graduated from"].category == "affiliation"
    assert by_predicate["published"].object == "a paper on privacy"
    assert by_predicate["published"].category == "publication"
    for claim in claims:
        assert text[claim.span_start : claim.span_end] == claim.quote
        assert "Alice Example" in claim.quote
        assert claim.subject == "Alice Example"
        assert claim.confidence == 0.7


def test_company_patterns() -> None:
    text = (
        "Example Corp was founded in 2010. "
        "Example Corp is headquartered in Berlin. "
        "Example Corp provides cloud software. "
        "Example Corp acquired Beta Ltd. "
        "Example Corp announced a new product."
    )
    result = _extract(text, TargetKind.COMPANY, "Example Corp")
    claims = result.claims
    assert len(claims) == 5
    by_predicate = {c.predicate: c for c in claims}
    assert by_predicate["founded in"].object == "2010"
    assert by_predicate["founded in"].category == "corporate_registry"
    assert by_predicate["headquartered in"].object == "Berlin"
    assert by_predicate["headquartered in"].category == "business"
    assert by_predicate["provides"].object == "cloud software"
    assert by_predicate["acquired"].object == "Beta Ltd"
    assert by_predicate["announced"].object == "a new product"
    assert by_predicate["announced"].category == "media"
    for claim in claims:
        assert text[claim.span_start : claim.span_end] == claim.quote


def test_no_claim_without_explicit_pattern_or_target() -> None:
    assert _extract("Alice Example is mentioned in this article.").claims == []
    assert _extract("Example Corp was founded in 2010.", TargetKind.PERSON, "Alice Example").claims == []
    assert _extract("").claims == []


def test_case_insensitive_target_match() -> None:
    result = _extract("alice example works at Example Corp.")
    assert len(result.claims) == 1
    assert result.claims[0].subject == "Alice Example"
    assert result.claims[0].quote == "alice example works at Example Corp."


def test_sentence_with_redaction_marker_is_rejected() -> None:
    text = "Alice Example works at [REDACTED:org] since 2020. Alice Example works at Example Corp."
    result = _extract(text)
    assert len(result.claims) == 1
    assert result.claims[0].quote == "Alice Example works at Example Corp."
    assert "[REDACTED:" not in result.claims[0].quote


def test_max_claims_cap_and_duplicate_sentences() -> None:
    text = (
        "Example Corp was founded in 2010. Example Corp was founded in 2010. "
        "Example Corp provides cloud software. Example Corp is headquartered in Berlin."
    )
    extractor = DeterministicClaimExtractor(max_claims=2)
    result = extractor.extract(text, Target(kind=TargetKind.COMPANY, value="Example Corp"))
    assert len(result.claims) == 2
    assert result.rejected_count == 1  # duplicate skipped, third unique claim over cap
    assert result.claims[0].quote == "Example Corp was founded in 2010."


def test_overlong_sentence_is_ignored() -> None:
    long_tail = " " + "word " * 200
    result = _extract("Example Corp provides cloud software" + long_tail + ".")
    assert result.claims == []
