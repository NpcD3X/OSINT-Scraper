# SPDX-License-Identifier: AGPL-3.0-only
"""Filesystem paths with XDG defaults and restrictive permissions."""

from __future__ import annotations

import contextlib
import os
from dataclasses import dataclass
from pathlib import Path

from platformdirs import user_config_dir, user_data_dir

APP_NAME = "osint-scraper"
HOME_ENV_VAR = "OSINT_SCRAPER_HOME"


@dataclass(frozen=True)
class AppPaths:
    """Resolved config/data locations for the current user."""

    config_dir: Path
    data_dir: Path
    root: Path | None = None

    @classmethod
    def resolve(cls, home: Path | str | None = None) -> AppPaths:
        """Resolve paths.

        ``OSINT_SCRAPER_HOME`` (or an explicit ``home`` argument) places both
        config and data under one directory, which is handy for tests and
        portable setups. Otherwise XDG/platformdirs defaults are used.
        """
        override = home if home is not None else os.environ.get(HOME_ENV_VAR)
        if override:
            root = Path(override).expanduser().resolve()
            return cls(
                config_dir=root / "config",
                data_dir=root / "data",
                root=root,
            )
        return cls(
            config_dir=Path(user_config_dir(APP_NAME)),
            data_dir=Path(user_data_dir(APP_NAME)),
        )

    @property
    def config_file(self) -> Path:
        return self.config_dir / "config.toml"

    @property
    def database_file(self) -> Path:
        return self.data_dir / "osint.sqlite3"

    @property
    def blobs_dir(self) -> Path:
        return self.data_dir / "blobs"

    @property
    def logs_dir(self) -> Path:
        return self.data_dir / "logs"

    @property
    def log_file(self) -> Path:
        return self.logs_dir / "osint-scraper.log"

    @property
    def exports_dir(self) -> Path:
        return self.data_dir / "exports"

    def ensure_dirs(self) -> None:
        """Create config/data directories with user-only permissions."""
        for directory in (self.config_dir, self.data_dir, self.blobs_dir, self.logs_dir):
            directory.mkdir(parents=True, exist_ok=True)
            with contextlib.suppress(OSError):  # best effort on unusual filesystems
                directory.chmod(0o700)
