# SPDX-License-Identifier: AGPL-3.0-only
"""Typed provider errors.

Only ``TransientError`` and ``RateLimitedError`` are retryable. Policy blocks
and authentication failures are terminal for the current call.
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


class ProviderTransientError(ProviderError):
    """A retryable network or server-side failure."""


class ProviderBadResponseError(ProviderError):
    """The provider returned an unexpected or malformed response."""


class ProviderUnsupportedError(ProviderError):
    """The requested capability is not supported by this provider."""
