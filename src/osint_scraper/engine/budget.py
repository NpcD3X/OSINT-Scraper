# SPDX-License-Identifier: AGPL-3.0-only
"""Per-run resource budgets: queries, pages, elapsed time and cost cap."""

from __future__ import annotations

import time
from dataclasses import dataclass, field

from osint_scraper.config.settings import DepthSettings


class BudgetExceeded(Exception):
    """A hard per-run limit was reached."""


@dataclass
class RunBudget:
    max_queries: int
    max_pages: int
    max_seconds: float
    max_expansion_rounds: int
    max_results_per_query: int
    max_cost_usd: float | None = None
    started_at: float = field(default_factory=time.monotonic)
    queries_used: int = 0
    pages_used: int = 0
    spent_usd: float = 0.0
    cost_unknown_calls: int = 0

    @classmethod
    def from_preset(
        cls, preset: DepthSettings, *, max_cost_usd: float | None = None
    ) -> RunBudget:
        return cls(
            max_queries=preset.max_queries,
            max_pages=preset.max_pages,
            max_seconds=float(preset.max_seconds),
            max_expansion_rounds=preset.max_expansion_rounds,
            max_results_per_query=preset.max_results_per_query,
            max_cost_usd=max_cost_usd,
        )

    def elapsed(self) -> float:
        return max(0.0, time.monotonic() - self.started_at)

    def remaining_seconds(self) -> float:
        return max(0.0, self.max_seconds - self.elapsed())

    def can_query(self) -> bool:
        return self.queries_used < self.max_queries and self.elapsed() < self.max_seconds

    def consume_query(self) -> None:
        if not self.can_query():
            raise BudgetExceeded("query/time budget exhausted")
        self.queries_used += 1

    def can_fetch_page(self) -> bool:
        return self.pages_used < self.max_pages and self.elapsed() < self.max_seconds

    def consume_page(self) -> None:
        if not self.can_fetch_page():
            raise BudgetExceeded("page/time budget exhausted")
        self.pages_used += 1

    @property
    def cost_cap_reached(self) -> bool:
        """True when a cost cap exists and recorded known spend has reached it."""
        return self.max_cost_usd is not None and self.spent_usd >= self.max_cost_usd

    def record_cost(self, cost_usd: float | None) -> None:
        """Record a completed call's estimated cost (or that it was unknown)."""
        if cost_usd is None:
            self.cost_unknown_calls += 1
            return
        if cost_usd > 0:
            self.spent_usd = round(self.spent_usd + cost_usd, 8)

    def snapshot(self) -> dict[str, int | float | None]:
        return {
            "max_queries": self.max_queries,
            "max_pages": self.max_pages,
            "max_seconds": self.max_seconds,
            "max_expansion_rounds": self.max_expansion_rounds,
            "max_results_per_query": self.max_results_per_query,
            "queries_used": self.queries_used,
            "pages_used": self.pages_used,
            "elapsed_seconds": round(self.elapsed(), 2),
            "max_cost_usd": self.max_cost_usd,
            "spent_usd": self.spent_usd,
            "cost_unknown_calls": self.cost_unknown_calls,
        }
