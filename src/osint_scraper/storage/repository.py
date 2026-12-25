# SPDX-License-Identifier: AGPL-3.0-only
"""High-level persistence operations used by the engine and CLI."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select

from osint_scraper.storage.database import Database
from osint_scraper.storage.models import (
    AuditEventRow,
    ConsentRow,
    FindingRow,
    IdentityLinkRow,
    LeadRow,
    ProviderCallRow,
    QueryRow,
    RemediationRow,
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

    def get_source(self, source_id: str) -> SourceRow | None:
        with self.database.session() as session:
            return session.get(SourceRow, source_id)

    def get_finding(self, finding_id: str) -> FindingRow | None:
        with self.database.session() as session:
            return session.get(FindingRow, finding_id)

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

    def update_finding(self, finding_id: str, **fields: Any) -> None:
        with self.database.session() as session:
            row = session.get(FindingRow, finding_id)
            if row is None:
                raise KeyError(f"Unknown finding: {finding_id}")
            for key, value in fields.items():
                if not hasattr(row, key):
                    raise AttributeError(f"Unknown finding field: {key}")
                setattr(row, key, value)

    def add_lead(self, row: LeadRow) -> None:
        with self.database.session() as session:
            session.add(row)

    def get_lead(self, lead_id: str) -> LeadRow | None:
        with self.database.session() as session:
            return session.get(LeadRow, lead_id)

    def update_lead(self, lead_id: str, **fields: Any) -> None:
        with self.database.session() as session:
            row = session.get(LeadRow, lead_id)
            if row is None:
                raise KeyError(f"Unknown lead: {lead_id}")
            for key, value in fields.items():
                if not hasattr(row, key):
                    raise AttributeError(f"Unknown lead field: {key}")
                setattr(row, key, value)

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

    # -- identity links ---------------------------------------------------------
    def add_identity_link(self, row: IdentityLinkRow) -> None:
        with self.database.session() as session:
            session.add(row)

    def get_identity_link(self, link_id: str) -> IdentityLinkRow | None:
        with self.database.session() as session:
            return session.get(IdentityLinkRow, link_id)

    def list_identity_links(
        self, session_id: str, *, statuses: set[str] | None = None
    ) -> list[IdentityLinkRow]:
        with self.database.session() as session:
            stmt = select(IdentityLinkRow).where(IdentityLinkRow.session_id == session_id)
            if statuses is not None:
                stmt = stmt.where(IdentityLinkRow.status.in_(sorted(statuses)))
            stmt = stmt.order_by(IdentityLinkRow.created_at, IdentityLinkRow.id)
            return list(session.scalars(stmt))

    def update_identity_link(self, link_id: str, **fields: Any) -> None:
        with self.database.session() as session:
            row = session.get(IdentityLinkRow, link_id)
            if row is None:
                raise KeyError(f"Unknown identity link: {link_id}")
            for key, value in fields.items():
                if not hasattr(row, key):
                    raise AttributeError(f"Unknown identity link field: {key}")
                setattr(row, key, value)

    # -- remediation -------------------------------------------------------------
    def add_remediation_item(self, row: RemediationRow) -> None:
        with self.database.session() as session:
            session.add(row)

    def get_remediation_item(self, item_id: str) -> RemediationRow | None:
        with self.database.session() as session:
            return session.get(RemediationRow, item_id)

    def list_remediation_items(self, session_id: str) -> list[RemediationRow]:
        with self.database.session() as session:
            stmt = (
                select(RemediationRow)
                .where(RemediationRow.session_id == session_id)
                .order_by(RemediationRow.created_at, RemediationRow.id)
            )
            return list(session.scalars(stmt))

    def update_remediation_item(self, item_id: str, **fields: Any) -> None:
        with self.database.session() as session:
            row = session.get(RemediationRow, item_id)
            if row is None:
                raise KeyError(f"Unknown remediation item: {item_id}")
            for key, value in fields.items():
                if not hasattr(row, key):
                    raise AttributeError(f"Unknown remediation field: {key}")
                setattr(row, key, value)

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

    def list_sources_with_raw_snapshot(self) -> list[SourceRow]:
        """Return all sources that still reference a raw HTML snapshot blob."""
        with self.database.session() as session:
            stmt = (
                select(SourceRow)
                .where(SourceRow.raw_hash.is_not(None))
                .order_by(SourceRow.created_at, SourceRow.id)
            )
            return list(session.scalars(stmt))

    def clear_raw_hash(self, source_id: str) -> bool:
        """Remove the raw-snapshot reference from a source; True if it changed."""
        with self.database.session() as session:
            row = session.get(SourceRow, source_id)
            if row is None or row.raw_hash is None:
                return False
            row.raw_hash = None
            return True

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

    def monthly_cost_usd(self, now: datetime | None = None) -> float:
        """Sum recorded call costs for the current UTC calendar month."""
        current = now or datetime.now(UTC)
        if current.tzinfo is None:
            current = current.replace(tzinfo=UTC)
        start = current.astimezone(UTC).replace(
            day=1, hour=0, minute=0, second=0, microsecond=0
        )
        if start.month == 12:
            next_start = start.replace(year=start.year + 1, month=1)
        else:
            next_start = start.replace(month=start.month + 1)
        with self.database.session() as session:
            stmt = select(ProviderCallRow.cost_usd, ProviderCallRow.created_at).where(
                ProviderCallRow.cost_usd.is_not(None)
            )
            total = 0.0
            for cost, created_at in session.execute(stmt):
                if cost is None or created_at is None:
                    continue
                if created_at.tzinfo is None:
                    created_at = created_at.replace(tzinfo=UTC)
                moment = created_at.astimezone(UTC)
                if start <= moment < next_start:
                    total += float(cost)
            return round(total, 8)
