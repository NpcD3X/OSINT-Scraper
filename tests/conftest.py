# SPDX-License-Identifier: AGPL-3.0-only
from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest

from osint_scraper.config.paths import AppPaths
from osint_scraper.config.settings import AppConfig
from osint_scraper.storage.blobs import BlobStore
from osint_scraper.storage.database import Database
from osint_scraper.storage.repository import Storage
from tests.helpers import PUBLIC_IP, resolver_for


@pytest.fixture
def paths(tmp_path: Path) -> AppPaths:
    resolved = AppPaths.resolve(home=tmp_path / "home")
    resolved.ensure_dirs()
    return resolved


@pytest.fixture
def default_config() -> AppConfig:
    return AppConfig()


@pytest.fixture
def storage(tmp_path: Path) -> Iterator[Storage]:
    database = Database(tmp_path / "test.sqlite3")
    try:
        yield Storage(database)
    finally:
        database.close()


@pytest.fixture
def blobs(tmp_path: Path) -> BlobStore:
    return BlobStore(tmp_path / "blobs")


@pytest.fixture
def public_resolver():
    return resolver_for(PUBLIC_IP)


@pytest.fixture
def private_resolver():
    return resolver_for("10.0.0.5")
