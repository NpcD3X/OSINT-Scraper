# SPDX-License-Identifier: AGPL-3.0-only
"""Local file logging with secret redaction. No telemetry, ever."""

from __future__ import annotations

import contextlib
import logging
import os
from logging.handlers import RotatingFileHandler

from osint_scraper.config.paths import AppPaths
from osint_scraper.security.redaction import RedactingFilter, SecretRedactor

LOGGER_NAME = "osint_scraper"
_LOG_FORMAT = "%(asctime)s %(levelname)s %(name)s %(message)s"


def setup_logging(
    paths: AppPaths,
    redactor: SecretRedactor | None = None,
    *,
    level: int = logging.INFO,
) -> logging.Logger:
    """Configure the application logger to write to a private local file."""
    paths.ensure_dirs()
    logger = logging.getLogger(LOGGER_NAME)
    logger.setLevel(level)
    logger.propagate = False
    for handler in list(logger.handlers):
        logger.removeHandler(handler)
        with contextlib.suppress(Exception):  # pragma: no cover
            handler.close()

    log_file = paths.log_file
    if not log_file.exists():
        fd = os.open(log_file, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        os.close(fd)
    with contextlib.suppress(OSError):  # pragma: no cover
        log_file.chmod(0o600)

    handler = RotatingFileHandler(
        log_file, maxBytes=2_000_000, backupCount=3, encoding="utf-8"
    )
    handler.setFormatter(logging.Formatter(_LOG_FORMAT))
    handler.addFilter(RedactingFilter(redactor or SecretRedactor()))
    logger.addHandler(handler)
    return logger
