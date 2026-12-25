# SPDX-License-Identifier: AGPL-3.0-only
"""Retry/backoff helpers and an in-memory circuit breaker.

The runner logs every failed provider attempt and re-raises the final error;
this module holds the reusable, clock-injectable pieces so they can be tested
without real sleeping.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime

from osint_scraper.config.settings import RetrySettings

Clock = Callable[[], float]
RandomFn = Callable[[], float]


def parse_retry_after(value: str | None) -> float | None:
    """Parse an HTTP Retry-After header (delta-seconds or HTTP-date)."""
    if not value:
        return None
    cleaned = value.strip()
    if not cleaned:
        return None
    try:
        seconds = float(cleaned)
    except ValueError:
        try:
            when = parsedate_to_datetime(cleaned)
        except (TypeError, ValueError, IndexError, OverflowError):
            return None
        if when.tzinfo is None:
            when = when.replace(tzinfo=UTC)
        seconds = (when - datetime.now(UTC)).total_seconds()
    if seconds < 0:
        return 0.0
    return seconds


def compute_backoff_delay(
    failed_attempt: int,
    policy: RetrySettings,
    *,
    rand: RandomFn | None = None,
    retry_after: float | None = None,
) -> float:
    """Return seconds to wait before the next attempt.

    ``failed_attempt`` is 1-based (after the first failure). Exponential base
    delay is multiplied by a jitter factor in ``[1 - jitter, 1 + jitter]``.
    If the provider supplied ``Retry-After``, the larger of the two is used.
    The result is capped at ``policy.max_delay_seconds``.
    """
    attempt = max(1, failed_attempt)
    base = policy.base_delay_seconds * (2 ** (attempt - 1))
    if policy.jitter > 0:
        r = rand() if rand is not None else 0.5
        r = max(0.0, min(1.0, r))
        base *= 1.0 + policy.jitter * (2.0 * r - 1.0)
    delay = max(0.0, base)
    if retry_after is not None:
        delay = max(delay, max(0.0, retry_after))
    return min(delay, policy.max_delay_seconds)


class CircuitBreaker:
    """Simple three-state breaker: closed -> open -> half-open -> closed/open.

    Only retryable failures should call ``record_failure``. One trial request
    is allowed after the cooldown (half-open); success closes the breaker and
    failure immediately opens it again.
    """

    def __init__(
        self,
        *,
        failure_threshold: int,
        cooldown_seconds: float,
        clock: Clock = time.monotonic,
    ) -> None:
        if failure_threshold < 1:
            raise ValueError("failure_threshold must be at least 1")
        self._threshold = failure_threshold
        self._cooldown = max(0.0, cooldown_seconds)
        self._clock = clock
        self._failures = 0
        self._opened_at: float | None = None
        self._half_open = False

    @property
    def failures(self) -> int:
        return self._failures

    @property
    def is_open(self) -> bool:
        return self._opened_at is not None and not self._half_open

    @property
    def is_half_open(self) -> bool:
        return self._half_open

    def allow_request(self) -> bool:
        """Return True if a request may proceed now."""
        if self._opened_at is None:
            return True
        if self._half_open:
            return True
        if self._clock() - self._opened_at >= self._cooldown:
            self._half_open = True
            return True
        return False

    def record_success(self) -> None:
        self._failures = 0
        self._opened_at = None
        self._half_open = False

    def record_failure(self) -> None:
        if self._half_open:
            # Trial request failed: reopen immediately for another cooldown.
            self._half_open = False
            self._opened_at = self._clock()
            return
        self._failures += 1
        if self._failures >= self._threshold:
            self._opened_at = self._clock()
            self._half_open = False
