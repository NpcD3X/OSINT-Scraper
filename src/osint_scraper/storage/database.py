# SPDX-License-Identifier: AGPL-3.0-only
"""SQLite engine setup and schema migrations.

A small ``PRAGMA user_version`` migration runner keeps v0.1 dependency-light.
Each entry in ``MIGRATIONS`` upgrades the schema by exactly one version.
"""

from __future__ import annotations

import contextlib
import os
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path

from sqlalchemy import Connection, create_engine, event
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker

from osint_scraper.storage.models import Base


def _enable_sqlite_pragmas(dbapi_connection: object, _connection_record: object) -> None:
    cursor = dbapi_connection.cursor()  # type: ignore[attr-defined]
    try:
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.execute("PRAGMA busy_timeout=5000")
        cursor.execute("PRAGMA journal_mode=WAL")
    finally:
        cursor.close()


def _migration_001(connection: Connection) -> None:
    Base.metadata.create_all(connection)


def _existing_columns(connection: Connection, table: str) -> set[str]:
    rows = connection.exec_driver_sql(f"PRAGMA table_info({table})").fetchall()
    return {str(row[1]) for row in rows}


def _migration_002(connection: Connection) -> None:
    """Add evidence/claim columns to findings (idempotent for fresh databases)."""
    columns = _existing_columns(connection, "findings")
    additions = {
        "evidence_quote": "TEXT",
        "extraction_method": "VARCHAR(32) NOT NULL DEFAULT 'sensitive_detector'",
        "claim_subject": "VARCHAR(255)",
        "claim_predicate": "VARCHAR(128)",
        "claim_object": "TEXT",
    }
    for name, ddl in additions.items():
        if name not in columns:
            connection.exec_driver_sql(f"ALTER TABLE findings ADD COLUMN {name} {ddl}")


MIGRATIONS: list[Callable[[Connection], None]] = [_migration_001, _migration_002]
SCHEMA_VERSION = len(MIGRATIONS)


def run_migrations(engine: Engine) -> int:
    """Apply pending migrations and return the resulting schema version."""
    with engine.begin() as connection:
        current = int(connection.exec_driver_sql("PRAGMA user_version").scalar_one())
        if current > SCHEMA_VERSION:
            raise RuntimeError(
                f"Database schema version {current} is newer than this build supports "
                f"({SCHEMA_VERSION}). Upgrade OSINT-Scraper."
            )
        for version, migration in enumerate(MIGRATIONS, start=1):
            if version > current:
                migration(connection)
                connection.exec_driver_sql(f"PRAGMA user_version = {version}")
        return SCHEMA_VERSION


class Database:
    """Thin owning wrapper around the SQLAlchemy engine and sessions."""

    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with contextlib.suppress(OSError):  # pragma: no cover
            self.path.parent.chmod(0o700)
        self.engine = create_engine(
            f"sqlite:///{self.path}",
            connect_args={"check_same_thread": False},
            future=True,
        )
        event.listen(self.engine, "connect", _enable_sqlite_pragmas)
        run_migrations(self.engine)
        if self.path.exists():
            with contextlib.suppress(OSError):  # pragma: no cover
                os.chmod(self.path, 0o600)
        self._sessionmaker = sessionmaker(
            bind=self.engine, expire_on_commit=False, class_=Session
        )

    @contextmanager
    def session(self) -> Iterator[Session]:
        session = self._sessionmaker()
        try:
            yield session
            session.commit()
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    def close(self) -> None:
        self.engine.dispose()
