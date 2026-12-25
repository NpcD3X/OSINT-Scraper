# SPDX-License-Identifier: AGPL-3.0-only
from __future__ import annotations

import io
import json
import zipfile
from datetime import UTC, datetime, timedelta

import pytest

from osint_scraper.domain.enums import (
    Depth,
    FindingCategory,
    ResearchPurpose,
    SensitiveScope,
    Sensitivity,
    SessionStatus,
    SourceStatus,
    SubjectRelationship,
    TargetKind,
    VerificationStatus,
)
from osint_scraper.domain.models import utcnow
from osint_scraper.errors import ArchiveError
from osint_scraper.evidence.archive import (
    ARCHIVE_SCHEMA_VERSION,
    export_session_archive,
    verify_session_archive,
)
from osint_scraper.storage.blobs import BlobStore
from osint_scraper.storage.models import (
    ConsentRow,
    FindingRow,
    SessionRow,
    SourceRow,
)
from osint_scraper.storage.repository import Storage
from osint_scraper.storage.retention import prune_expired_raw_snapshots

EMAIL = "alice@example.com"


def _seed_session(
    storage: Storage,
    blobs: BlobStore,
    *,
    session_id: str = "ses_archive",
    scope: SensitiveScope = SensitiveScope.NONE,
    with_raw: bool = False,
    fetched_at: datetime | None = None,
) -> dict[str, str]:
    storage.add_session(
        SessionRow(
            id=session_id,
            target_kind=TargetKind.PERSON.value,
            target_value="Alice Example",
            purpose=ResearchPurpose.PERSONAL_AUDIT.value,
            relationship=SubjectRelationship.SELF.value,
            depth=Depth.QUICK.value,
            sensitive_consent=scope is SensitiveScope.FULL,
            sensitive_scope=scope.value,
            jurisdiction="GDPR",
            status=SessionStatus.COMPLETED.value,
            summary={"queries_run": 1},
        )
    )
    storage.add_consent(
        ConsentRow(
            id=f"con_{session_id}",
            session_id=session_id,
            sensitive_discovery=scope is SensitiveScope.FULL,
            scope=scope.value,
            external_llm_sensitive=False,
            jurisdiction="GDPR",
            policy_profile="strict",
        )
    )
    raw_text = f"Contact Alice at {EMAIL} for details about the project."
    if scope is SensitiveScope.FULL:
        stored_text = raw_text
    else:
        stored_text = raw_text.replace(EMAIL, "[REDACTED:personal_email]")
    text_hash = blobs.put_text(stored_text)
    raw_hash = (
        blobs.put_text(f"<html><body>raw snapshot for {session_id}</body></html>")
        if with_raw
        else None
    )
    source_id = f"src_{session_id}"
    storage.add_source(
        SourceRow(
            id=source_id,
            session_id=session_id,
            url="https://example.com/alice",
            canonical_url="https://example.com/alice",
            domain="example.com",
            title="Alice Example profile",
            status=SourceStatus.EXTRACTED.value,
            text_hash=text_hash,
            raw_hash=raw_hash,
            fetched_at=fetched_at or utcnow(),
        )
    )
    finding_id = f"fnd_{session_id}"
    storage.add_finding(
        FindingRow(
            id=finding_id,
            session_id=session_id,
            source_id=source_id,
            category=FindingCategory.SENSITIVE_PERSONAL.value,
            sensitivity=Sensitivity.RESTRICTED.value,
            text=EMAIL,
            evidence_quote=EMAIL,
            evidence_span_start=16,
            evidence_span_end=16 + len(EMAIL),
            confidence=1.0,
            verification_status=VerificationStatus.DIRECTLY_SUPPORTED.value,
            extraction_method="sensitive_detector",
        )
    )
    return {
        "session_id": session_id,
        "source_id": source_id,
        "finding_id": finding_id,
        "text_hash": text_hash,
        "raw_hash": raw_hash or "",
        "stored_text": stored_text,
    }


def _names(data: bytes) -> set[str]:
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        return set(archive.namelist())


def _manifest(data: bytes) -> dict:
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        return json.loads(archive.read("manifest.json"))


def _rewrite(
    data: bytes, *, replace: dict[str, bytes] | None = None, add: dict[str, bytes] | None = None,
    remove: set[str] | None = None,
) -> bytes:
    output = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(data)) as source, zipfile.ZipFile(
        output, "w", compression=zipfile.ZIP_DEFLATED
    ) as target:
        for info in source.infolist():
            if remove and info.filename in remove:
                continue
            payload = source.read(info.filename)
            if replace and info.filename in replace:
                payload = replace[info.filename]
            target.writestr(info.filename, payload)
        for name, payload in (add or {}).items():
            target.writestr(name, payload)
    return output.getvalue()


def test_archive_round_trip_includes_manifest_report_and_evidence(
    storage: Storage, blobs: BlobStore
) -> None:
    seeded = _seed_session(storage, blobs, scope=SensitiveScope.NONE)
    generated = datetime(2026, 12, 25, 12, 0, tzinfo=UTC)
    data = export_session_archive(
        storage, blobs, seeded["session_id"], generated_at=generated
    )
    names = _names(data)
    assert names == {
        "manifest.json",
        "report.json",
        "report.md",
        f"evidence/{seeded['text_hash']}.txt.gz",
    }
    manifest = _manifest(data)
    assert manifest["schema_version"] == ARCHIVE_SCHEMA_VERSION
    assert manifest["session_id"] == seeded["session_id"]
    assert manifest["generated_at"] == generated.isoformat()
    assert manifest["include_sensitive"] is False
    assert manifest["evidence_blobs_included"] is True
    assert {entry["path"] for entry in manifest["files"]} == names - {"manifest.json"}

    result = verify_session_archive(data)
    assert result.ok is True
    assert result.errors == []
    assert result.session_id == seeded["session_id"]
    assert result.files_checked == 3

    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        report = json.loads(archive.read("report.json"))
        assert report["findings"][0]["text"] == "[REDACTED:sensitive]"
        assert report["include_sensitive"] is False
        assert archive.read(f"evidence/{seeded['text_hash']}.txt.gz") == blobs.path_for(
            seeded["text_hash"]
        ).read_bytes()
        for info in archive.infolist():
            assert (info.external_attr >> 16) & 0o777 == 0o600


def test_full_scope_archive_omits_raw_evidence_by_default_and_includes_it_on_request(
    storage: Storage, blobs: BlobStore
) -> None:
    seeded = _seed_session(
        storage, blobs, session_id="ses_full", scope=SensitiveScope.FULL, with_raw=True
    )
    default = export_session_archive(storage, blobs, "ses_full")
    manifest = _manifest(default)
    assert manifest["include_sensitive"] is False
    assert manifest["evidence_blobs_included"] is False
    assert "unredacted" in manifest["evidence_omitted_reason"]
    assert _names(default) == {"manifest.json", "report.json", "report.md"}
    assert verify_session_archive(default).ok is True
    with zipfile.ZipFile(io.BytesIO(default)) as archive:
        assert EMAIL not in archive.read("report.json").decode()
        assert EMAIL not in archive.read("report.md").decode()
        assert b"raw snapshot" not in archive.read("report.json")

    included = export_session_archive(storage, blobs, "ses_full", include_sensitive=True)
    manifest_full = _manifest(included)
    assert manifest_full["include_sensitive"] is True
    assert manifest_full["evidence_blobs_included"] is True
    assert _names(included) == {
        "manifest.json",
        "report.json",
        "report.md",
        f"evidence/{seeded['text_hash']}.txt.gz",
        f"evidence/{seeded['raw_hash']}.txt.gz",
    }
    assert verify_session_archive(included).ok is True
    with zipfile.ZipFile(io.BytesIO(included)) as archive:
        report = json.loads(archive.read("report.json"))
        assert report["findings"][0]["text"] == EMAIL
        gz = archive.read(f"evidence/{seeded['text_hash']}.txt.gz")
        assert gz == blobs.path_for(seeded["text_hash"]).read_bytes()


def test_archive_export_fails_when_referenced_blob_is_missing(
    storage: Storage, blobs: BlobStore
) -> None:
    seeded = _seed_session(storage, blobs, session_id="ses_missing")
    blobs.delete(seeded["text_hash"])
    with pytest.raises(ArchiveError, match="missing"):
        export_session_archive(storage, blobs, "ses_missing")
    with pytest.raises(ArchiveError, match="No research session"):
        export_session_archive(storage, blobs, "ses_unknown")


def test_verify_detects_tampered_members_extra_files_and_bad_manifests(
    storage: Storage, blobs: BlobStore
) -> None:
    _seed_session(storage, blobs, session_id="ses_tamper")
    data = export_session_archive(storage, blobs, "ses_tamper")
    assert verify_session_archive(data).ok

    tampered_report = _rewrite(data, replace={"report.md": b"tampered contents"})
    result = verify_session_archive(tampered_report)
    assert result.ok is False
    assert any("Size mismatch for report.md" in error for error in result.errors)
    assert any("SHA-256 mismatch for report.md" in error for error in result.errors)

    same_size_tamper = _rewrite(
        data,
        replace={
            "report.md": b"X" * len(
                zipfile.ZipFile(io.BytesIO(data)).read("report.md")
            )
        },
    )
    result = verify_session_archive(same_size_tamper)
    assert result.ok is False
    assert any("SHA-256 mismatch for report.md" in error for error in result.errors)

    extra = _rewrite(data, add={"evidence/extra.txt": b"surprise"})
    result = verify_session_archive(extra)
    assert result.ok is False
    assert any("not listed in manifest" in error for error in result.errors)

    removed = _rewrite(data, remove={"report.md"})
    result = verify_session_archive(removed)
    assert result.ok is False
    assert any("missing from archive" in error for error in result.errors)

    # A manifest that got out of sync with report.json session id is rejected.
    manifest = _manifest(data)
    manifest["session_id"] = "ses_other"
    mismatched = _rewrite(
        data, replace={"manifest.json": json.dumps(manifest).encode("utf-8")}
    )
    result = verify_session_archive(mismatched)
    assert result.ok is False
    assert any("does not match manifest session_id" in error for error in result.errors)

    assert verify_session_archive(b"not a zip").ok is False
    no_manifest = _rewrite(data, remove={"manifest.json"})
    result = verify_session_archive(no_manifest)
    assert result.ok is False
    assert result.errors == ["Archive is missing manifest.json."]


def test_snapshot_ttl_prunes_only_expired_raw_snapshots(
    storage: Storage, blobs: BlobStore
) -> None:
    now = datetime(2026, 12, 25, 12, 0, tzinfo=UTC)
    old = _seed_session(
        storage,
        blobs,
        session_id="ses_old",
        scope=SensitiveScope.FULL,
        with_raw=True,
        fetched_at=now - timedelta(days=40),
    )
    recent = _seed_session(
        storage,
        blobs,
        session_id="ses_recent",
        scope=SensitiveScope.FULL,
        with_raw=True,
        fetched_at=now - timedelta(days=5),
    )
    assert old["raw_hash"] != recent["raw_hash"]

    dry = prune_expired_raw_snapshots(storage, blobs, 30, now=now, dry_run=True)
    assert dry.dry_run is True
    assert dry.expired_sources == 1
    assert dry.would_remove_blobs == [old["raw_hash"]]
    assert storage.get_source(old["source_id"]).raw_hash == old["raw_hash"]  # type: ignore[union-attr]
    assert blobs.exists(old["raw_hash"])

    result = prune_expired_raw_snapshots(storage, blobs, 30, now=now)
    assert result.expired_sources == 1
    assert result.cleared_sources == 1
    assert result.removed_blobs == 1
    old_source = storage.get_source(old["source_id"])
    recent_source = storage.get_source(recent["source_id"])
    assert old_source is not None and old_source.raw_hash is None
    assert recent_source is not None and recent_source.raw_hash == recent["raw_hash"]
    assert not blobs.exists(old["raw_hash"])
    assert blobs.exists(recent["raw_hash"])
    # Extracted-text evidence is never touched by raw-snapshot retention.
    assert blobs.exists(old["text_hash"])
    assert storage.list_audit_events("ses_old")[-1].event == "raw_snapshots_pruned"

    # Running again is a no-op; disabled TTLs never prune.
    again = prune_expired_raw_snapshots(storage, blobs, 30, now=now)
    assert again.expired_sources == 0 and again.removed_blobs == 0
    disabled = prune_expired_raw_snapshots(storage, blobs, 0, now=now)
    assert disabled.expired_sources == 0
    assert blobs.exists(recent["raw_hash"])


def test_snapshot_ttl_keeps_blob_shared_with_a_recent_source(
    storage: Storage, blobs: BlobStore
) -> None:
    now = datetime(2026, 12, 25, 12, 0, tzinfo=UTC)
    old = _seed_session(
        storage,
        blobs,
        session_id="ses_old",
        scope=SensitiveScope.FULL,
        with_raw=True,
        fetched_at=now - timedelta(days=40),
    )
    # A second source in the same session references the same raw blob and is recent.
    storage.add_source(
        SourceRow(
            id="src_recent_copy",
            session_id="ses_old",
            url="https://example.com/alice-copy",
            canonical_url="https://example.com/alice-copy",
            domain="example.com",
            status=SourceStatus.EXTRACTED.value,
            raw_hash=old["raw_hash"],
            fetched_at=now - timedelta(days=1),
        )
    )
    result = prune_expired_raw_snapshots(storage, blobs, 30, now=now)
    assert result.cleared_sources == 1
    assert result.removed_blobs == 0
    assert blobs.exists(old["raw_hash"])
