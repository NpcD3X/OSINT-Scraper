# SPDX-License-Identifier: AGPL-3.0-only
"""Evidence archive export (ZIP + SHA-256 manifest) and verification.

An archive contains self-contained renditions of one session report plus the
content-addressed evidence blobs that were referenced by its sources, when it
is safe to export them:

* Non-full-scope sessions store only redacted text, so their stored blobs are
  included even in a default (redacted) archive.
* Full-scope sessions store unredacted text. Their evidence blobs (and raw
  HTML snapshots) are included only when the caller explicitly requests
  ``include_sensitive=True``; otherwise the archive carries just the redacted
  report and manifests that evidence was omitted.
* Credential-like spans are redacted before storage in every scope, so blobs
  never contain them.

``manifest.json`` lists every other member with its SHA-256 digest and byte
size. :func:`verify_session_archive` checks membership, sizes and digests
without extracting the archive to disk.
"""

from __future__ import annotations

import hashlib
import io
import json
import zipfile
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from osint_scraper import __version__
from osint_scraper.domain.enums import SensitiveScope
from osint_scraper.errors import ArchiveError
from osint_scraper.reporting.builder import build_report
from osint_scraper.reporting.jsonfmt import render_json
from osint_scraper.reporting.markdown import render_markdown
from osint_scraper.storage.blobs import BlobStore
from osint_scraper.storage.repository import Storage

ARCHIVE_SCHEMA_VERSION = "evidence-archive-v1"
MANIFEST_NAME = "manifest.json"
_FIXED_ZIP_TIME = (1980, 1, 1, 0, 0, 0)


@dataclass(frozen=True)
class ArchiveVerification:
    ok: bool
    session_id: str | None
    files_checked: int
    errors: list[str] = field(default_factory=list)


def _zip_info(path: str) -> zipfile.ZipInfo:
    info = zipfile.ZipInfo(path, date_time=_FIXED_ZIP_TIME)
    info.compress_type = zipfile.ZIP_DEFLATED
    info.create_system = 3
    info.external_attr = (0o100600 << 16)
    return info


def _add_member(
    archive: zipfile.ZipFile, path: str, data: bytes, files: list[dict[str, Any]]
) -> None:
    archive.writestr(_zip_info(path), data)
    files.append(
        {
            "path": path,
            "sha256": hashlib.sha256(data).hexdigest(),
            "size": len(data),
        }
    )


def export_session_archive(
    storage: Storage,
    blobs: BlobStore,
    session_id: str,
    *,
    include_sensitive: bool = False,
    generated_at: datetime | None = None,
) -> bytes:
    """Build a deterministic-content ZIP archive for one session.

    Raises :class:`ArchiveError` if the session or a referenced evidence blob is
    missing. The returned bytes are written by the caller with 0600 permissions.
    """
    session = storage.get_session(session_id)
    if session is None:
        raise ArchiveError(f"No research session with id {session_id!r}.")
    timestamp = generated_at or datetime.now(UTC)
    report = build_report(storage, session_id, include_sensitive=include_sensitive)
    evidence_included = True
    omitted_reason: str | None = None
    if (
        session.sensitive_scope == SensitiveScope.FULL.value
        and not report.include_sensitive
    ):
        evidence_included = False
        omitted_reason = (
            "Full-scope evidence blobs contain unredacted page text and are omitted "
            "unless --include-sensitive is requested."
        )

    files: list[dict[str, Any]] = []
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        _add_member(
            archive,
            "report.json",
            render_json(report).encode("utf-8"),
            files,
        )
        _add_member(
            archive,
            "report.md",
            render_markdown(report).encode("utf-8"),
            files,
        )
        if evidence_included:
            digests: list[str] = []
            for source in storage.list_sources(session_id):
                for digest in (source.text_hash, source.raw_hash):
                    if digest and digest not in digests:
                        digests.append(digest)
            for digest in sorted(digests):
                blob_path = blobs.path_for(digest)
                if not blob_path.is_file():
                    raise ArchiveError(
                        f"Evidence blob {digest} referenced by session {session_id} is "
                        "missing; archive export aborted so the manifest stays truthful."
                    )
                _add_member(
                    archive,
                    f"evidence/{digest}.txt.gz",
                    blob_path.read_bytes(),
                    files,
                )

        manifest = {
            "schema_version": ARCHIVE_SCHEMA_VERSION,
            "tool": {"name": "osint-scraper", "version": __version__},
            "generated_at": timestamp.isoformat(),
            "session_id": session_id,
            "sensitive_scope": session.sensitive_scope,
            "include_sensitive": report.include_sensitive,
            "evidence_blobs_included": evidence_included,
            "evidence_omitted_reason": omitted_reason,
            "files": files,
        }
        archive.writestr(
            _zip_info(MANIFEST_NAME),
            json.dumps(manifest, indent=2, ensure_ascii=False).encode("utf-8"),
        )
    return buffer.getvalue()


def _unsafe_path(path: str) -> bool:
    return (
        not path
        or path.startswith("/")
        or "\\" in path
        or ".." in path.split("/")
    )


def verify_session_archive(data: bytes) -> ArchiveVerification:
    """Verify archive membership, sizes and SHA-256 digests against the manifest."""
    errors: list[str] = []
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except (zipfile.BadZipFile, OSError) as exc:
        return ArchiveVerification(
            ok=False,
            session_id=None,
            files_checked=0,
            errors=[f"Not a readable ZIP archive: {exc}"],
        )
    with archive:
        names = archive.namelist()
        if len(names) != len(set(names)):
            errors.append("Archive contains duplicate member names.")
        if MANIFEST_NAME not in names:
            return ArchiveVerification(
                ok=False,
                session_id=None,
                files_checked=0,
                errors=[f"Archive is missing {MANIFEST_NAME}."],
            )
        try:
            manifest_raw = archive.read(MANIFEST_NAME)
            manifest = json.loads(manifest_raw.decode("utf-8"))
        except (KeyError, UnicodeDecodeError, json.JSONDecodeError, zipfile.BadZipFile) as exc:
            return ArchiveVerification(
                ok=False,
                session_id=None,
                files_checked=0,
                errors=[f"Manifest is unreadable: {exc}"],
            )
        if not isinstance(manifest, dict):
            return ArchiveVerification(
                ok=False,
                session_id=None,
                files_checked=0,
                errors=["Manifest is not a JSON object."],
            )
        session_id = manifest.get("session_id")
        if manifest.get("schema_version") != ARCHIVE_SCHEMA_VERSION:
            errors.append(
                f"Unsupported archive schema_version: {manifest.get('schema_version')!r}."
            )
        entries = manifest.get("files")
        if not isinstance(entries, list):
            errors.append("Manifest files list is missing or malformed.")
            entries = []
        listed: dict[str, dict[str, Any]] = {}
        for entry in entries:
            if not isinstance(entry, dict):
                errors.append("Manifest contains a non-object file entry.")
                continue
            path = entry.get("path")
            digest = entry.get("sha256")
            size = entry.get("size")
            if not isinstance(path, str) or _unsafe_path(path) or path == MANIFEST_NAME:
                errors.append(f"Manifest contains an unsafe or invalid path: {path!r}.")
                continue
            if not isinstance(digest, str) or len(digest) != 64:
                errors.append(f"Manifest entry {path} has an invalid sha256.")
                continue
            if not isinstance(size, int) or isinstance(size, bool) or size < 0:
                errors.append(f"Manifest entry {path} has an invalid size.")
                continue
            if path in listed:
                errors.append(f"Manifest lists {path} more than once.")
                continue
            listed[path] = entry
        actual = set(names) - {MANIFEST_NAME}
        for missing in sorted(set(listed) - actual):
            errors.append(f"File listed in manifest is missing from archive: {missing}.")
        for extra in sorted(actual - set(listed)):
            errors.append(f"Archive contains a file not listed in manifest: {extra}.")
        files_checked = 0
        for path, entry in listed.items():
            if path not in actual:
                continue
            try:
                payload = archive.read(path)
            except (KeyError, zipfile.BadZipFile, OSError) as exc:
                errors.append(f"Could not read {path}: {exc}.")
                continue
            files_checked += 1
            if len(payload) != entry["size"]:
                errors.append(
                    f"Size mismatch for {path}: manifest {entry['size']}, actual {len(payload)}."
                )
            if hashlib.sha256(payload).hexdigest() != entry["sha256"]:
                errors.append(f"SHA-256 mismatch for {path}.")
        if "report.json" in actual:
            try:
                embedded = json.loads(archive.read("report.json").decode("utf-8"))
                embedded_session = embedded.get("session", {}).get("id")
            except (UnicodeDecodeError, json.JSONDecodeError, AttributeError) as exc:
                errors.append(f"report.json is unreadable: {exc}.")
            else:
                if isinstance(session_id, str) and embedded_session != session_id:
                    errors.append(
                        "report.json session id does not match manifest session_id."
                    )
    return ArchiveVerification(
        ok=not errors,
        session_id=session_id if isinstance(session_id, str) else None,
        files_checked=files_checked,
        errors=errors,
    )
