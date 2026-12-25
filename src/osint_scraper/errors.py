# SPDX-License-Identifier: AGPL-3.0-only
"""Top-level application exceptions."""


class OsintScraperError(Exception):
    """Base class for expected, user-facing application errors."""


class ConfigError(OsintScraperError):
    """Configuration could not be read, validated or written."""


class SecretStoreError(OsintScraperError):
    """A secret could not be stored or retrieved."""


class StorageError(OsintScraperError):
    """A storage operation failed."""


class PolicyError(OsintScraperError):
    """An outbound request or data-handling action was blocked by policy."""


class ReportError(OsintScraperError):
    """A report could not be built or rendered."""


class ArchiveError(OsintScraperError):
    """An evidence archive could not be built or verified."""
