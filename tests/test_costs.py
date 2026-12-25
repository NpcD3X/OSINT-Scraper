# SPDX-License-Identifier: AGPL-3.0-only
from __future__ import annotations

import pytest

from osint_scraper.config.settings import ProviderPricing
from osint_scraper.costs import compute_call_cost, pricing_configured
from osint_scraper.domain.enums import ProviderKind


def test_search_cost_components() -> None:
    assert compute_call_cost(ProviderPricing(), ProviderKind.SEARCH, units=3) is None
    assert (
        compute_call_cost(
            ProviderPricing(per_call_usd=0.01), ProviderKind.SEARCH, units=5
        )
        == 0.01
    )
    assert (
        compute_call_cost(
            ProviderPricing(per_unit_usd=0.1), ProviderKind.SEARCH, units=3
        )
        == pytest.approx(0.3)
    )
    assert (
        compute_call_cost(
            ProviderPricing(per_call_usd=0.5, per_unit_usd=0.1),
            ProviderKind.SEARCH,
            units=3,
        )
        == pytest.approx(0.8)
    )
    # per-unit pricing with unknown units cannot be estimated
    assert (
        compute_call_cost(ProviderPricing(per_unit_usd=0.1), ProviderKind.SEARCH, units=None)
        is None
    )
    # zero per-unit is still known pricing
    assert (
        compute_call_cost(
            ProviderPricing(per_call_usd=0.25, per_unit_usd=0.0),
            ProviderKind.SEARCH,
            units=0,
        )
        == 0.25
    )


def test_llm_token_cost() -> None:
    pricing = ProviderPricing(input_per_million_usd=1.0, output_per_million_usd=2.0)
    usage = {"prompt_tokens": 1_000_000, "completion_tokens": 500_000, "total_tokens": 1_500_000}
    assert compute_call_cost(pricing, ProviderKind.LLM, usage=usage) == pytest.approx(2.0)
    with_call = pricing.model_copy(update={"per_call_usd": 0.5})
    assert compute_call_cost(with_call, ProviderKind.LLM, usage=usage) == pytest.approx(2.5)
    # Input/output rates with missing token counts are unknown unless per-call is set.
    partial = {"total_tokens": 100}
    assert compute_call_cost(pricing, ProviderKind.LLM, usage=partial) is None
    assert compute_call_cost(with_call, ProviderKind.LLM, usage=partial) == pytest.approx(0.5)


def test_llm_per_unit_and_per_call_fallbacks() -> None:
    per_unit = ProviderPricing(per_unit_usd=0.000001)
    assert compute_call_cost(per_unit, ProviderKind.LLM, usage={"total_tokens": 1000}) == pytest.approx(
        0.001
    )
    assert compute_call_cost(per_unit, ProviderKind.LLM, units=2000.0) == pytest.approx(0.002)
    usage_split = {"prompt_tokens": 100, "completion_tokens": 50}
    assert compute_call_cost(per_unit, ProviderKind.LLM, usage=usage_split) == pytest.approx(
        0.00015
    )
    assert compute_call_cost(per_unit, ProviderKind.LLM, usage={}) is None
    per_call = ProviderPricing(per_call_usd=0.02)
    assert compute_call_cost(per_call, ProviderKind.LLM, usage={}) == pytest.approx(0.02)
    both = ProviderPricing(per_call_usd=0.01, per_unit_usd=0.000001)
    assert compute_call_cost(both, ProviderKind.LLM, usage={"total_tokens": 1000}) == pytest.approx(
        0.011
    )


def test_extraction_pricing_matches_search_per_call_units() -> None:
    pricing = ProviderPricing(per_call_usd=1.0)
    assert compute_call_cost(pricing, ProviderKind.EXTRACTION, units=1.0) == 1.0
    assert compute_call_cost(ProviderPricing(), ProviderKind.EXTRACTION, units=1.0) is None
    assert (
        compute_call_cost(
            ProviderPricing(per_call_usd=0.1, per_unit_usd=0.2),
            ProviderKind.EXTRACTION,
            units=2.0,
        )
        == pytest.approx(0.5)
    )
    assert pricing_configured(ProviderPricing(), ProviderKind.SEARCH) is False
    assert pricing_configured(ProviderPricing(), ProviderKind.LLM) is False
    assert pricing_configured(ProviderPricing(), ProviderKind.EXTRACTION) is False
    assert pricing_configured(ProviderPricing(per_call_usd=0.0), ProviderKind.EXTRACTION) is True
    assert pricing_configured(ProviderPricing(per_unit_usd=0.0), ProviderKind.EXTRACTION) is True


def test_pricing_configured_matrix() -> None:
    assert pricing_configured(ProviderPricing(per_call_usd=0.0), ProviderKind.SEARCH) is True
    assert pricing_configured(ProviderPricing(per_unit_usd=0.0), ProviderKind.SEARCH) is True
    assert pricing_configured(ProviderPricing(per_call_usd=0.0), ProviderKind.LLM) is True
    assert pricing_configured(ProviderPricing(per_unit_usd=0.0), ProviderKind.LLM) is True
    assert (
        pricing_configured(
            ProviderPricing(input_per_million_usd=1.0, output_per_million_usd=2.0),
            ProviderKind.LLM,
        )
        is True
    )
    assert (
        pricing_configured(ProviderPricing(input_per_million_usd=1.0), ProviderKind.LLM)
        is False
    )
    assert (
        pricing_configured(ProviderPricing(output_per_million_usd=2.0), ProviderKind.LLM)
        is False
    )


def test_provider_pricing_rejects_negative_rates() -> None:
    with pytest.raises(ValueError):
        ProviderPricing(per_call_usd=-0.01)
    with pytest.raises(ValueError):
        ProviderPricing(input_per_million_usd=-1.0)
