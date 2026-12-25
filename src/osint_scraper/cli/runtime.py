# SPDX-License-Identifier: AGPL-3.0-only
"""Wiring for CLI commands: paths, config, secrets, logging and storage."""

from __future__ import annotations

from dataclasses import dataclass

from osint_scraper.config.paths import AppPaths
from osint_scraper.config.settings import AppConfig, load_config
from osint_scraper.security.logging import setup_logging
from osint_scraper.security.redaction import SecretRedactor
from osint_scraper.security.secrets import SecretStore
from osint_scraper.storage.blobs import BlobStore
from osint_scraper.storage.database import Database
from osint_scraper.storage.repository import Storage

_SECRET_PROVIDERS = ("tavily", "tinyfish", "openrouter")


@dataclass
class Runtime:
    paths: AppPaths
    config: AppConfig
    secrets: SecretStore
    redactor: SecretRedactor
    database: Database
    storage: Storage
    blobs: BlobStore

    def close(self) -> None:
        self.database.close()


def build_runtime(paths: AppPaths | None = None) -> Runtime:
    resolved = paths or AppPaths.resolve()
    resolved.ensure_dirs()
    config = load_config(resolved)
    secrets = SecretStore()
    redactor = SecretRedactor()
    for provider in _SECRET_PROVIDERS:
        redactor.add(secrets.get_env(provider))
    setup_logging(resolved, redactor)
    database = Database(resolved.database_file)
    return Runtime(
        paths=resolved,
        config=config,
        secrets=secrets,
        redactor=redactor,
        database=database,
        storage=Storage(database),
        blobs=BlobStore(resolved.blobs_dir),
    )
