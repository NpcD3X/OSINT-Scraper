# SPDX-License-Identifier: AGPL-3.0-only
from __future__ import annotations

import pytest

from osint_scraper.config.settings import DepthSettings
from osint_scraper.engine.budget import BudgetExceeded, RunBudget


def test_budget_consumes_until_limit() -> None:
    budget = RunBudget.from_preset(
        DepthSettings(max_queries=2, max_pages=1, max_seconds=60, max_results_per_query=3)
    )
    assert budget.can_query() is True
    budget.consume_query()
    budget.consume_query()
    assert budget.can_query() is False
    with pytest.raises(BudgetExceeded):
        budget.consume_query()

    assert budget.can_fetch_page() is True
    budget.consume_page()
    assert budget.can_fetch_page() is False
    with pytest.raises(BudgetExceeded):
        budget.consume_page()

    snapshot = budget.snapshot()
    assert snapshot["queries_used"] == 2
    assert snapshot["pages_used"] == 1
    assert snapshot["max_queries"] == 2
    assert snapshot["max_results_per_query"] == 3


def test_budget_timeout() -> None:
    budget = RunBudget(
        max_queries=10, max_pages=10, max_seconds=0, max_expansion_rounds=0, max_results_per_query=5
    )
    assert budget.can_query() is False
    assert budget.can_fetch_page() is False
    assert budget.remaining_seconds() == 0
