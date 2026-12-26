# SPDX-License-Identifier: AGPL-3.0-only
from __future__ import annotations

import stat
from datetime import UTC, datetime
from pathlib import Path

import pytest

from osint_scraper.domain.models import utcnow
from osint_scraper.errors import StorageError
from osint_scraper.storage.blobs import BlobStore
from osint_scraper.storage.database import SCHEMA_VERSION, Database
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
from osint_scraper.storage.repository import Storage


def _session(session_id: str = "ses_test") -> SessionRow:
    return SessionRow(
        id=session_id,
        target_kind="person",
        target_value="Jane Doe",
        purpose="personal_audit",
        relationship="self",
        depth="quick",
        sensitive_consent=False,
        sensitive_scope="none",
        jurisdiction="GDPR",
        status="running",
    )


def test_database_schema_and_permissions(tmp_path: Path) -> None:
    db_path = tmp_path / "data" / "osint.sqlite3"
    database = Database(db_path)
    try:
        with database.engine.connect() as connection:
            version = connection.exec_driver_sql("PRAGMA user_version").scalar_one()
            journal = connection.exec_driver_sql("PRAGMA journal_mode").scalar_one()
            foreign_keys = connection.exec_driver_sql("PRAGMA foreign_keys").scalar_one()
        assert version == SCHEMA_VERSION
        assert str(journal).lower() == "wal"
        assert foreign_keys == 1
        assert stat.S_IMODE(db_path.stat().st_mode) == 0o600
        assert stat.S_IMODE(db_path.parent.stat().st_mode) == 0o700
    finally:
        database.close()


def test_session_crud_and_cascade_delete(storage: Storage) -> None:
    storage.add_session(_session())
    storage.update_session("ses_test", status="completed", summary={"x": 1})
    row = storage.get_session("ses_test")
    assert row is not None
    assert row.status == "completed"
    assert row.summary == {"x": 1}
    assert [s.id for s in storage.list_sessions()] == ["ses_test"]

    storage.add_consent(
        ConsentRow(
            id="con_1",
            session_id="ses_test",
            sensitive_discovery=False,
            scope="none",
            jurisdiction="GDPR",
            policy_profile="strict",
        )
    )
    storage.add_query(
        QueryRow(
            id="qry_1",
            session_id="ses_test",
            query_text='"Jane Doe"',
            family="identity",
            status="pending",
        )
    )
    storage.update_query("qry_1", status="done", result_count=2)
    assert storage.list_queries("ses_test")[0].result_count == 2

    storage.add_source(
        SourceRow(
            id="src_1",
            session_id="ses_test",
            url="https://example.com/a",
            canonical_url="https://example.com/a",
            domain="example.com",
            status="extracted",
            text_hash="a" * 64,
            raw_hash="b" * 64,
        )
    )
    storage.add_finding(
        FindingRow(
            id="fnd_1",
            session_id="ses_test",
            source_id="src_1",
            category="sensitive_personal",
            sensitivity="restricted",
            text="jane@example.com",
            verification_status="directly_supported",
        )
    )
    storage.add_lead(
        LeadRow(
            id="led_1",
            session_id="ses_test",
            source_id="src_1",
            kind="email",
            value_normalized="jane@example.com",
            value_display="jane@example.com",
            status="new",
        )
    )
    storage.add_provider_call(
        ProviderCallRow(id="cal_1", session_id="ses_test", provider="tavily", kind="search", status="ok")
    )
    storage.add_audit_event("test_event", session_id="ses_test", details={"k": "v"})

    assert storage.get_consent("ses_test") is not None
    assert len(storage.list_sources("ses_test")) == 1
    assert len(storage.list_findings("ses_test")) == 1
    assert len(storage.list_leads("ses_test")) == 1
    assert len(storage.list_provider_calls("ses_test")) == 1
    assert len(storage.list_audit_events("ses_test")) == 1
    assert storage.source_hashes("ses_test") == {"a" * 64, "b" * 64}
    assert storage.referenced_hashes() == {"a" * 64, "b" * 64}

    assert storage.delete_session("ses_test") is True
    assert storage.get_session("ses_test") is None
    assert storage.list_queries("ses_test") == []
    assert storage.list_sources("ses_test") == []
    assert storage.list_findings("ses_test") == []
    assert storage.list_leads("ses_test") == []
    assert storage.list_provider_calls("ses_test") == []
    assert storage.list_audit_events("ses_test") == []
    assert storage.get_consent("ses_test") is None
    assert storage.delete_session("ses_test") is False


def test_update_unknown_session_raises(storage: Storage) -> None:
    with pytest.raises(KeyError):
        storage.update_session("missing", status="failed")
    storage.add_session(_session())
    with pytest.raises(AttributeError):
        storage.update_session("ses_test", nonexistent=1)


def test_blob_store_roundtrip_and_permissions(blobs: BlobStore) -> None:
    text = "hello evidence\nline two"
    digest = blobs.put_text(text)
    assert len(digest) == 64
    assert blobs.put_text(text) == digest  # deduplicated
    assert blobs.exists(digest) is True
    assert blobs.get_text(digest) == text
    path = blobs.path_for(digest)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert path.read_bytes()[:2] == b"\x1f\x8b"  # gzip magic
    assert blobs.delete(digest) is True
    assert blobs.exists(digest) is False
    assert blobs.delete(digest) is False


def test_blob_store_integrity_errors(blobs: BlobStore) -> None:
    digest = blobs.put_text("tamper me")
    path = blobs.path_for(digest)
    path.write_bytes(b"not gzip")
    with pytest.raises(StorageError):
        blobs.get_text(digest)
    with pytest.raises(StorageError):
        blobs.get_text("../../etc/passwd")
    with pytest.raises(StorageError):
        blobs.get_text("0" * 64)


def test_monthly_cost_usd_only_counts_current_month(storage: Storage) -> None:
    rows = [
        ("cal_old", 5.0, datetime(2026, 11, 30, 23, 59, tzinfo=UTC)),
        ("cal_start", 2.5, datetime(2026, 12, 1, 0, 0, tzinfo=UTC)),
        ("cal_none", None, datetime(2026, 12, 2, tzinfo=UTC)),
        ("cal_later", 1.0, datetime(2026, 12, 20, tzinfo=UTC)),
    ]
    for call_id, cost, created_at in rows:
        storage.add_provider_call(
            ProviderCallRow(
                id=call_id,
                session_id=None,
                provider="tavily",
                kind="search",
                status="ok",
                cost_usd=cost,
                created_at=created_at,
            )
        )
    assert storage.monthly_cost_usd(now=datetime(2026, 12, 25, tzinfo=UTC)) == pytest.approx(3.5)
    assert storage.monthly_cost_usd(now=datetime(2026, 11, 15, tzinfo=UTC)) == pytest.approx(5.0)


def test_migration_002_upgrades_v1_findings_table(tmp_path: Path) -> None:
    import sqlite3

    db_path = tmp_path / "v1.sqlite3"
    connection = sqlite3.connect(db_path)
    connection.execute(
        "CREATE TABLE findings ("
        "id VARCHAR(32) PRIMARY KEY, session_id VARCHAR(32), source_id VARCHAR(32), "
        "category VARCHAR(40), sensitivity VARCHAR(20), text TEXT, "
        "evidence_span_start INTEGER, evidence_span_end INTEGER, "
        "confidence FLOAT, verification_status VARCHAR(32), created_at DATETIME)"
    )
    connection.execute("PRAGMA user_version = 1")
    connection.commit()
    connection.close()

    database = Database(db_path)
    try:
        with database.engine.connect() as sql:
            columns = {
                str(row[1]) for row in sql.exec_driver_sql("PRAGMA table_info(findings)")
            }
            version = int(sql.exec_driver_sql("PRAGMA user_version").scalar_one())
            identity_table = sql.exec_driver_sql(
                "SELECT name FROM sqlite_master WHERE type='table' AND name='identity_links'"
            ).first()
            remediation_table = sql.exec_driver_sql(
                "SELECT name FROM sqlite_master WHERE type='table' AND name='remediation_items'"
            ).first()
    finally:
        database.close()
    assert version == SCHEMA_VERSION == 5
    assert identity_table is not None
    assert remediation_table is not None
    assert {
        "evidence_quote",
        "extraction_method",
        "claim_subject",
        "claim_predicate",
        "claim_object",
    } <= columns


def test_migration_005_adds_lead_review_columns(tmp_path: Path) -> None:
    import sqlite3

    db_path = tmp_path / "v4leads.sqlite3"
    connection = sqlite3.connect(db_path)
    connection.execute(
        "CREATE TABLE leads ("
        "id VARCHAR(32) PRIMARY KEY, session_id VARCHAR(32), source_id VARCHAR(32), "
        "kind VARCHAR(32), value_normalized TEXT, value_display TEXT, "
        "status VARCHAR(16), created_at DATETIME)"
    )
    connection.execute("PRAGMA user_version = 4")
    connection.commit()
    connection.close()

    database = Database(db_path)
    try:
        with database.engine.connect() as sql:
            columns = {
                str(row[1]) for row in sql.exec_driver_sql("PRAGMA table_info(leads)")
            }
            version = int(sql.exec_driver_sql("PRAGMA user_version").scalar_one())
    finally:
        database.close()
    assert version == SCHEMA_VERSION == 5
    assert {"reason", "reviewed_at"} <= columns

    # Reopening is idempotent.
    reopened = Database(db_path)
    try:
        with reopened.engine.connect() as sql:
            assert int(sql.exec_driver_sql("PRAGMA user_version").scalar_one()) == 5
    finally:
        reopened.close()


def test_database_rejects_future_schema(tmp_path: Path) -> None:
    db_path = tmp_path / "future.sqlite3"
    database = Database(db_path)
    with database.engine.begin() as connection:
        connection.exec_driver_sql("PRAGMA user_version = 99")
    database.close()
    with pytest.raises(RuntimeError):
        Database(db_path)


def test_audit_event_defaults() -> None:
    row = AuditEventRow(event="x")
    assert row.event == "x"
    assert utcnow() is not None
