# SPDX-License-Identifier: AGPL-3.0-only
"""Local cost estimation from user-configured provider pricing.

No vendor prices are hardcoded. When no applicable rate is configured the
cost is unknown and callers record ``None`` (and increment an unknown-cost
counter) rather than silently assuming zero.
"""

from __future__ import annotations

from collections.abc import Mapping

from osint_scraper.config.settings import ProviderPricing
from osint_scraper.domain.enums import ProviderKind


def pricing_configured(pricing: ProviderPricing, kind: ProviderKind) -> bool:
    """Whether enough pricing is configured to estimate a call of this kind."""
    if kind in {ProviderKind.SEARCH, ProviderKind.EXTRACTION}:
        return pricing.per_call_usd is not None or pricing.per_unit_usd is not None
    if kind is ProviderKind.LLM:
        if pricing.per_call_usd is not None or pricing.per_unit_usd is not None:
            return True
        return (
            pricing.input_per_million_usd is not None
            and pricing.output_per_million_usd is not None
        )
    return False


def compute_call_cost(
    pricing: ProviderPricing,
    kind: ProviderKind,
    *,
    units: float | None = None,
    usage: Mapping[str, int] | None = None,
) -> float | None:
    """Return estimated USD cost for one successful call, or None if unknown.

    * Search/Extraction: ``per_call_usd + per_unit_usd * units`` (units = returned
      hits for search, 1 per extracted URL for extraction fallback).
    * LLM: input/output per-million token rates are used when both are set and
      prompt/completion token counts are present; otherwise ``per_unit_usd``
      applies to total tokens (units or usage["total_tokens"]); ``per_call_usd``
      is always added when set. A provider with no applicable rate is unknown.
    """
    per_call = pricing.per_call_usd
    if kind in {ProviderKind.SEARCH, ProviderKind.EXTRACTION}:
        per_unit = pricing.per_unit_usd
        if per_call is None and per_unit is None:
            return None
        total = per_call or 0.0
        if per_unit is not None:
            if units is None:
                return None
            total += per_unit * max(0.0, float(units))
        return round(total, 8)

    if kind is ProviderKind.LLM:
        usage = usage or {}
        in_rate = pricing.input_per_million_usd
        out_rate = pricing.output_per_million_usd
        prompt_tokens = usage.get("prompt_tokens")
        completion_tokens = usage.get("completion_tokens")
        if (
            in_rate is not None
            and out_rate is not None
            and isinstance(prompt_tokens, int)
            and isinstance(completion_tokens, int)
        ):
            total = (per_call or 0.0) + (
                prompt_tokens / 1_000_000 * in_rate
                + completion_tokens / 1_000_000 * out_rate
            )
            return round(total, 8)

        per_unit = pricing.per_unit_usd
        total = per_call or 0.0
        if per_unit is None:
            if per_call is not None:
                return round(total, 8)
            return None
        token_units: float | None = None
        if units is not None:
            token_units = float(units)
        elif isinstance(usage.get("total_tokens"), int):
            token_units = float(usage["total_tokens"])
        elif isinstance(usage.get("prompt_tokens"), int) and isinstance(
            usage.get("completion_tokens"), int
        ):
            token_units = float(usage["prompt_tokens"] + usage["completion_tokens"])
        if token_units is None:
            return None
        total += per_unit * max(0.0, token_units)
        return round(total, 8)

    return None
