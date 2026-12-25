# SPDX-License-Identifier: AGPL-3.0-only
"""Per-run resource budgets: queries, pages and elapsed time."""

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
    started_at: float = field(default_factory=time.monotonic)
    queries_used: int = 0
    pages_used: int = 0

    @classmethod
    def from_preset(cls, preset: DepthSettings) -> RunBudget:
        return cls(
            max_queries=preset.max_queries,
            max_pages=preset.max_pages,
            max_seconds=float(preset.max_seconds),
            max_expansion_rounds=preset.max_expansion_rounds,
            max_results_per_query=preset.max_results_per_query,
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

    def snapshot(self) -> dict[str, int | float]:
        return {
            "max_queries": self.max_queries,
            "max_pages": self.max_pages,
            "max_seconds": self.max_seconds,
            "max_expansion_rounds": self.max_expansion_rounds,
            "max_results_per_query": self.max_results_per_query,
            "queries_used": self.queries_used,
            "pages_used": self.pages_used,
            "elapsed_seconds": round(self.elapsed(), 2),
        }
