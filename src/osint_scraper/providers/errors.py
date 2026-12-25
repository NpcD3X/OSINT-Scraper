# SPDX-License-Identifier: AGPL-3.0-only
"""Typed provider errors.

Only ``ProviderTransientError`` and ``ProviderRateLimitedError`` are retried
by the runner. Authentication, quota, bad-response, circuit-open and
policy/configuration errors are terminal for the current call.
"""

from __future__ import annotations


class ProviderError(Exception):
    """Base class for provider failures."""


class ProviderNotConfiguredError(ProviderError):
    """The provider is missing a key, model or other required setting."""


class ProviderAuthError(ProviderError):
    """The provider rejected our credentials."""


class ProviderQuotaError(ProviderError):
    """The account quota or budget has been exhausted."""


class ProviderRateLimitedError(ProviderError):
    """The provider asked us to slow down."""

    def __init__(self, message: str, *, retry_after: float | None = None) -> None:
        super().__init__(message)
        self.retry_after = retry_after


class ProviderTransientError(ProviderError):
    """A retryable network or server-side failure."""

    def __init__(self, message: str, *, retry_after: float | None = None) -> None:
        super().__init__(message)
        self.retry_after = retry_after


class ProviderCircuitOpenError(ProviderError):
    """The local circuit breaker is open for this provider."""


class ProviderBadResponseError(ProviderError):
    """The provider returned an unexpected or malformed response."""


class ProviderUnsupportedError(ProviderError):
    """The requested capability is not supported by this provider."""
