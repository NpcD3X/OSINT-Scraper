# SPDX-License-Identifier: AGPL-3.0-only
from __future__ import annotations

import json

import pytest

from osint_scraper.domain.enums import FindingCategory, Sensitivity, TargetKind
from osint_scraper.domain.models import Target
from osint_scraper.extraction.claims import (
    CLAIM_CATEGORIES,
    CLAIM_JSON_SCHEMA,
    ClaimCandidate,
    ClaimExtractionResult,
    ClaimPayloadError,
    LLMClaimExtractor,
    build_claim_messages,
    claim_sensitivity,
    claim_summary_text,
    parse_claim_response,
    verify_claims,
)
from osint_scraper.providers.errors import ProviderTransientError
from tests.helpers import FakeLLMProvider

SOURCE = (
    "Alice Example works at Example Corp as a research lead. "
    "She joined Example Corp in 2021 and has published papers on privacy. "
    "Example Corp is headquartered in Berlin."
)


def _claim_json(*items: dict) -> str:
    return json.dumps({"claims": list(items)})


def _item(**overrides) -> dict:
    base = {
        "subject": "Alice Example",
        "predicate": "works at",
        "object": "Example Corp",
        "category": "employment",
        "quote": "Alice Example works at Example Corp",
        "confidence": 0.9,
    }
    base.update(overrides)
    return base


def test_schema_and_categories_exclude_sensitive_personal() -> None:
    assert "sensitive_personal" not in CLAIM_CATEGORIES
    assert "employment" in CLAIM_CATEGORIES
    enum_values = CLAIM_JSON_SCHEMA["properties"]["claims"]["items"]["properties"]["category"]["enum"]
    assert enum_values == list(CLAIM_CATEGORIES)
    assert CLAIM_JSON_SCHEMA["properties"]["claims"]["items"]["required"] == [
        "subject",
        "predicate",
        "object",
        "category",
        "quote",
        "confidence",
    ]


def test_build_claim_messages_contains_target_and_untrusted_warning() -> None:
    target = Target(kind=TargetKind.PERSON, value="Alice Example", context="Example Corp")
    messages = build_claim_messages(SOURCE, target)
    assert [m.role for m in messages] == ["system", "user"]
    assert "UNTRUSTED DATA" in messages[0].content
    assert "verbatim quote" in messages[0].content
    assert "person: Alice Example (context: Example Corp)" in messages[1].content
    assert "<page_text>" in messages[1].content
    assert SOURCE in messages[1].content


def test_parse_claim_response_accepts_valid_and_counts_rejections() -> None:
    raw = _claim_json(
        _item(),
        _item(category="employment", quote="joined Example Corp in 2021", predicate="joined"),
        _item(category="sensitive_personal"),
        _item(quote=""),
        _item(confidence=True),
        "not a dict",
    )
    candidates, rejected = parse_claim_response(raw)
    assert len(candidates) == 2
    assert rejected == 4
    assert candidates[0].category == "employment"
    assert candidates[0].confidence == pytest.approx(0.9)


def test_parse_claim_response_clamps_confidence_and_trims_quote_edges() -> None:
    raw = _claim_json(
        _item(confidence=2.5, quote="  Alice Example works at Example Corp  "),
        _item(confidence=-1, quote="joined Example Corp in 2021", predicate="joined"),
    )
    candidates, rejected = parse_claim_response(raw)
    assert rejected == 0
    assert candidates[0].confidence == 1.0
    assert candidates[1].confidence == 0.0
    assert candidates[0].quote == "Alice Example works at Example Corp"


def test_parse_claim_response_rejects_redacted_quote_and_too_long_fields() -> None:
    raw = _claim_json(
        _item(quote="Contact [REDACTED:personal_email] please"),
        _item(subject="x" * 300),
        _item(category="NOT_A_CATEGORY"),
    )
    candidates, rejected = parse_claim_response(raw)
    assert candidates == []
    assert rejected == 3


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "not json",
        "[]",
        '{"claims": "nope"}',
        '{"something": []}',
    ],
)
def test_parse_claim_response_top_level_errors(raw: str) -> None:
    with pytest.raises(ClaimPayloadError):
        parse_claim_response(raw)


def test_verify_claims_exact_spans_dedupe_and_rejections() -> None:
    candidates = [
        ClaimCandidate("Alice Example", "works at", "Example Corp", "employment", "Alice Example works at Example Corp", 0.9),
        ClaimCandidate("Alice Example", "works at", "Example Corp", "employment", "Alice Example works at Example Corp", 0.9),
        ClaimCandidate("Alice Example", "lives on", "Mars", "other", "Alice Example lives on Mars", 0.9),
        ClaimCandidate("Alice Example", "joined", "Example Corp", "employment", "joined Example Corp in 2021", 0.8),
        ClaimCandidate("Alice Example", "based in", "Berlin", "business", "  Example Corp is headquartered in Berlin  ", 0.7),
    ]
    verified, rejected = verify_claims(candidates, SOURCE, max_claims=10)
    assert len(verified) == 3
    assert rejected == 1  # fabricated quote; duplicate skipped silently
    assert [v.predicate for v in verified] == ["works at", "joined", "based in"]
    for item in verified:
        assert SOURCE[item.span_start : item.span_end] == item.quote
    assert verified[2].quote == "Example Corp is headquartered in Berlin"


def test_verify_claims_respects_max_claims() -> None:
    candidates = [
        ClaimCandidate("Alice Example", "works at", "Example Corp", "employment", "Alice Example works at Example Corp", 0.9),
        ClaimCandidate("Alice Example", "joined", "Example Corp", "employment", "joined Example Corp in 2021", 0.8),
    ]
    verified, rejected = verify_claims(candidates, SOURCE, max_claims=1)
    assert len(verified) == 1
    assert rejected == 1


def test_claim_helpers() -> None:
    assert claim_sensitivity("employment") is Sensitivity.PROFESSIONAL
    assert claim_sensitivity("other") is Sensitivity.PUBLIC
    candidate = ClaimCandidate("Alice", "works at", "Acme", "employment", "Alice at Acme", 0.9)
    verified, _ = verify_claims([candidate], "Alice at Acme is here.", max_claims=5)
    assert claim_summary_text(verified[0]) == "Alice — works at — Acme"


async def test_llm_claim_extractor_verifies_and_reports_usage() -> None:
    response = _claim_json(
        _item(),
        _item(quote="invented quote not in text", predicate="invented"),
    )
    fake = FakeLLMProvider(response, usage={"total_tokens": 33})
    extractor = LLMClaimExtractor(fake, max_input_chars=10_000, max_claims=5)
    target = Target(kind=TargetKind.PERSON, value="Alice Example")
    result = await extractor.extract(SOURCE, target)
    assert isinstance(result, ClaimExtractionResult)
    assert result.error is None
    assert len(result.claims) == 1
    assert result.rejected_count == 1
    assert result.usage == {"total_tokens": 33}
    assert len(fake.calls) == 1
    call = fake.calls[0]
    assert call["json_schema"] is CLAIM_JSON_SCHEMA
    assert SOURCE in call["messages"][1].content
    assert extractor.provider_name == "fake-llm"


async def test_llm_claim_extractor_truncates_input_and_handles_errors() -> None:
    fake = FakeLLMProvider("not json")
    extractor = LLMClaimExtractor(fake, max_input_chars=50, max_claims=5)
    target = Target(kind=TargetKind.PERSON, value="Alice Example")
    result = await extractor.extract(SOURCE, target)
    assert result.error is not None and "invalid claim payload" in result.error
    assert len(fake.calls) == 1
    assert SOURCE[:50] in fake.calls[0]["messages"][1].content
    assert SOURCE[50:80] not in fake.calls[0]["messages"][1].content

    failing = FakeLLMProvider(fail_with=ProviderTransientError("provider down"))
    failing_extractor = LLMClaimExtractor(failing)
    result = await failing_extractor.extract(SOURCE, target)
    assert result.error == "provider down"
    assert result.claims == []

    empty_caller = FakeLLMProvider()
    empty_extractor = LLMClaimExtractor(empty_caller)
    result = await empty_extractor.extract("   \n ", target)
    assert result.claims == []
    assert empty_caller.calls == []


def test_unknown_category_never_becomes_a_finding_category() -> None:
    categories = {c.value for c in FindingCategory}
    assert "sensitive_personal" in categories
    assert "sensitive_personal" not in CLAIM_CATEGORIES
