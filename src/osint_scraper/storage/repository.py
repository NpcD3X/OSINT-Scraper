# SPDX-License-Identifier: AGPL-3.0-only
"""High-level persistence operations used by the engine and CLI."""

from __future__ import annotations

from typing import Any

from sqlalchemy import select

from osint_scraper.storage.database import Database
from osint_scraper.storage.models import (
    AuditEventRow,
    ConsentRow,
    FindingRow,
    LeadRow,
    ProviderCallRow,
    QueryRow,
    SessionRow,
    SourceRow,
)


class Storage:
    """Repository facade over the local database."""

    def __init__(self, database: Database) -> None:
        self.database = database

    # -- sessions ---------------------------------------------------------
    def add_session(self, row: SessionRow) -> None:
        with self.database.session() as session:
            session.add(row)

    def get_session(self, session_id: str) -> SessionRow | None:
        with self.database.session() as session:
            return session.get(SessionRow, session_id)

    def list_sessions(self, limit: int = 100) -> list[SessionRow]:
        with self.database.session() as session:
            stmt = select(SessionRow).order_by(SessionRow.created_at.desc()).limit(limit)
            return list(session.scalars(stmt))

    def update_session(self, session_id: str, **fields: Any) -> None:
        with self.database.session() as session:
            row = session.get(SessionRow, session_id)
            if row is None:
                raise KeyError(f"Unknown session: {session_id}")
            for key, value in fields.items():
                if not hasattr(row, key):
                    raise AttributeError(f"Unknown session field: {key}")
                setattr(row, key, value)

    def delete_session(self, session_id: str) -> bool:
        with self.database.session() as session:
            row = session.get(SessionRow, session_id)
            if row is None:
                return False
            session.delete(row)
            return True

    # -- consent / audit ----------------------------------------------------
    def add_consent(self, row: ConsentRow) -> None:
        with self.database.session() as session:
            session.add(row)

    def get_consent(self, session_id: str) -> ConsentRow | None:
        with self.database.session() as session:
            stmt = (
                select(ConsentRow)
                .where(ConsentRow.session_id == session_id)
                .order_by(ConsentRow.created_at.desc())
                .limit(1)
            )
            return session.scalars(stmt).first()

    def add_audit_event(
        self, event: str, *, session_id: str | None = None, details: dict[str, Any] | None = None
    ) -> None:
        with self.database.session() as session:
            session.add(
                AuditEventRow(
                    session_id=session_id,
                    event=event,
                    details=details or {},
                )
            )

    def list_audit_events(self, session_id: str) -> list[AuditEventRow]:
        with self.database.session() as session:
            stmt = (
                select(AuditEventRow)
                .where(AuditEventRow.session_id == session_id)
                .order_by(AuditEventRow.id)
            )
            return list(session.scalars(stmt))

    # -- queries ------------------------------------------------------------
    def add_query(self, row: QueryRow) -> None:
        with self.database.session() as session:
            session.add(row)

    def update_query(self, query_id: str, **fields: Any) -> None:
        with self.database.session() as session:
            row = session.get(QueryRow, query_id)
            if row is None:
                raise KeyError(f"Unknown query: {query_id}")
            for key, value in fields.items():
                if not hasattr(row, key):
                    raise AttributeError(f"Unknown query field: {key}")
                setattr(row, key, value)

    def list_queries(self, session_id: str) -> list[QueryRow]:
        with self.database.session() as session:
            stmt = (
                select(QueryRow)
                .where(QueryRow.session_id == session_id)
                .order_by(QueryRow.created_at, QueryRow.id)
            )
            return list(session.scalars(stmt))

    # -- sources / findings / leads ------------------------------------------
    def add_source(self, row: SourceRow) -> None:
        with self.database.session() as session:
            session.add(row)

    def list_sources(self, session_id: str) -> list[SourceRow]:
        with self.database.session() as session:
            stmt = (
                select(SourceRow)
                .where(SourceRow.session_id == session_id)
                .order_by(SourceRow.created_at, SourceRow.id)
            )
            return list(session.scalars(stmt))

    def add_finding(self, row: FindingRow) -> None:
        with self.database.session() as session:
            session.add(row)

    def list_findings(self, session_id: str) -> list[FindingRow]:
        with self.database.session() as session:
            stmt = (
                select(FindingRow)
                .where(FindingRow.session_id == session_id)
                .order_by(FindingRow.created_at, FindingRow.id)
            )
            return list(session.scalars(stmt))

    def add_lead(self, row: LeadRow) -> None:
        with self.database.session() as session:
            session.add(row)

    def list_leads(self, session_id: str) -> list[LeadRow]:
        with self.database.session() as session:
            stmt = (
                select(LeadRow)
                .where(LeadRow.session_id == session_id)
                .order_by(LeadRow.created_at, LeadRow.id)
            )
            return list(session.scalars(stmt))

    # -- provider calls -------------------------------------------------------
    def add_provider_call(self, row: ProviderCallRow) -> None:
        with self.database.session() as session:
            session.add(row)

    def list_provider_calls(self, session_id: str) -> list[ProviderCallRow]:
        with self.database.session() as session:
            stmt = (
                select(ProviderCallRow)
                .where(ProviderCallRow.session_id == session_id)
                .order_by(ProviderCallRow.created_at, ProviderCallRow.id)
            )
            return list(session.scalars(stmt))

    # -- blobs ----------------------------------------------------------------
    def source_hashes(self, session_id: str) -> set[str]:
        """Return all blob digests referenced by sources in a session."""
        with self.database.session() as session:
            stmt = select(SourceRow.text_hash, SourceRow.raw_hash).where(
                SourceRow.session_id == session_id
            )
            hashes: set[str] = set()
            for text_hash, raw_hash in session.execute(stmt):
                if text_hash:
                    hashes.add(text_hash)
                if raw_hash:
                    hashes.add(raw_hash)
            return hashes

    def referenced_hashes(self) -> set[str]:
        """Return every blob digest referenced by any source in the database."""
        with self.database.session() as session:
            stmt = select(SourceRow.text_hash, SourceRow.raw_hash)
            hashes: set[str] = set()
            for text_hash, raw_hash in session.execute(stmt):
                if text_hash:
                    hashes.add(text_hash)
                if raw_hash:
                    hashes.add(raw_hash)
            return hashes
