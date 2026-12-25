# SPDX-License-Identifier: AGPL-3.0-only
from __future__ import annotations

from datetime import UTC, datetime, timedelta
from email.utils import format_datetime

import pytest

from osint_scraper.config.settings import RetrySettings
from osint_scraper.providers.resilience import (
    CircuitBreaker,
    compute_backoff_delay,
    parse_retry_after,
)


def test_exponential_backoff_without_jitter() -> None:
    policy = RetrySettings(
        max_attempts=5, base_delay_seconds=1.0, max_delay_seconds=30.0, jitter=0.0
    )
    assert compute_backoff_delay(1, policy) == 1.0
    assert compute_backoff_delay(2, policy) == 2.0
    assert compute_backoff_delay(3, policy) == 4.0
    assert compute_backoff_delay(4, policy) == 8.0
    assert compute_backoff_delay(10, policy) == 30.0


def test_backoff_jitter_bounds() -> None:
    policy = RetrySettings(
        max_attempts=5, base_delay_seconds=2.0, max_delay_seconds=30.0, jitter=0.5
    )
    assert compute_backoff_delay(1, policy, rand=lambda: 0.0) == pytest.approx(1.0)
    assert compute_backoff_delay(1, policy, rand=lambda: 0.5) == pytest.approx(2.0)
    assert compute_backoff_delay(1, policy, rand=lambda: 1.0) == pytest.approx(3.0)
    # Out-of-range rng values are clamped.
    assert compute_backoff_delay(1, policy, rand=lambda: -5.0) == pytest.approx(1.0)
    assert compute_backoff_delay(1, policy, rand=lambda: 5.0) == pytest.approx(3.0)


def test_backoff_respects_retry_after_and_cap() -> None:
    policy = RetrySettings(
        max_attempts=5, base_delay_seconds=1.0, max_delay_seconds=10.0, jitter=0.0
    )
    assert compute_backoff_delay(1, policy, retry_after=5.0) == 5.0
    assert compute_backoff_delay(1, policy, retry_after=0.2) == 1.0
    assert compute_backoff_delay(2, policy, retry_after=2.5) == 2.5
    assert compute_backoff_delay(1, policy, retry_after=500.0) == 10.0
    assert compute_backoff_delay(0, policy) == 1.0  # attempt clamps to 1


@pytest.mark.parametrize(
    ("header", "expected"),
    [
        (None, None),
        ("", None),
        ("   ", None),
        ("2", 2.0),
        ("1.5", 1.5),
        (" 3 ", 3.0),
        ("-4", 0.0),
        ("garbage", None),
    ],
)
def test_parse_retry_after_numeric(header: str | None, expected: float | None) -> None:
    assert parse_retry_after(header) == expected


def test_parse_retry_after_http_date() -> None:
    future = datetime.now(UTC) + timedelta(seconds=10)
    parsed = parse_retry_after(format_datetime(future, usegmt=True))
    assert parsed is not None
    assert 0.0 <= parsed <= 15.0
    past = datetime.now(UTC) - timedelta(seconds=10)
    assert parse_retry_after(format_datetime(past, usegmt=True)) == 0.0


def test_circuit_breaker_opens_and_half_opens_then_closes() -> None:
    now = [100.0]
    breaker = CircuitBreaker(
        failure_threshold=2, cooldown_seconds=30.0, clock=lambda: now[0]
    )
    assert breaker.allow_request() is True
    breaker.record_failure()
    assert breaker.failures == 1
    assert breaker.is_open is False
    assert breaker.allow_request() is True
    breaker.record_failure()
    assert breaker.is_open is True
    assert breaker.allow_request() is False
    now[0] += 29.0
    assert breaker.allow_request() is False
    now[0] += 1.0
    assert breaker.allow_request() is True
    assert breaker.is_half_open is True
    # A successful trial closes the breaker.
    breaker.record_success()
    assert breaker.is_open is False
    assert breaker.is_half_open is False
    assert breaker.failures == 0
    assert breaker.allow_request() is True


def test_circuit_breaker_half_open_failure_reopens() -> None:
    now = [0.0]
    breaker = CircuitBreaker(
        failure_threshold=1, cooldown_seconds=10.0, clock=lambda: now[0]
    )
    breaker.record_failure()
    assert breaker.is_open is True
    now[0] = 10.0
    assert breaker.allow_request() is True
    assert breaker.is_half_open is True
    breaker.record_failure()
    assert breaker.is_open is True
    assert breaker.is_half_open is False
    assert breaker.allow_request() is False
    now[0] = 19.9
    assert breaker.allow_request() is False
    now[0] = 20.0
    assert breaker.allow_request() is True


def test_circuit_breaker_success_resets_failure_count() -> None:
    now = [0.0]
    breaker = CircuitBreaker(
        failure_threshold=3, cooldown_seconds=10.0, clock=lambda: now[0]
    )
    breaker.record_failure()
    breaker.record_failure()
    assert breaker.failures == 2
    breaker.record_success()
    assert breaker.failures == 0
    breaker.record_failure()
    breaker.record_failure()
    assert breaker.is_open is False
    breaker.record_failure()
    assert breaker.is_open is True


def test_circuit_breaker_rejects_invalid_threshold() -> None:
    with pytest.raises(ValueError):
        CircuitBreaker(failure_threshold=0, cooldown_seconds=10.0)
