# SPDX-License-Identifier: AGPL-3.0-only
"""Retention cleanup for optional raw HTML snapshots.

Raw HTML snapshots are only stored for full-scope sessions when
``reporting.include_raw_snapshots`` is enabled. ``reporting.snapshot_ttl_days``
bounds how long they are kept: this module removes raw-snapshot references and
blobs older than the TTL while leaving extracted text evidence untouched.
A TTL of 0 (or less) disables pruning.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from osint_scraper.storage.blobs import BlobStore
from osint_scraper.storage.repository import Storage


@dataclass(frozen=True)
class SnapshotPruneResult:
    ttl_days: int
    dry_run: bool
    expired_sources: int = 0
    removed_blobs: int = 0
    cleared_sources: int = 0
    would_remove_blobs: list[str] = field(default_factory=list)


def _as_utc(value: datetime | None, fallback: datetime) -> datetime:
    moment = value or fallback
    if moment.tzinfo is None:
        return moment.replace(tzinfo=UTC)
    return moment.astimezone(UTC)


def prune_expired_raw_snapshots(
    storage: Storage,
    blobs: BlobStore,
    ttl_days: int,
    *,
    now: datetime | None = None,
    dry_run: bool = False,
) -> SnapshotPruneResult:
    """Delete raw-snapshot blobs whose source is older than ``ttl_days``."""
    if ttl_days <= 0:
        return SnapshotPruneResult(ttl_days=ttl_days, dry_run=dry_run)
    current = _as_utc(now, datetime.now(UTC))
    cutoff = current - timedelta(days=ttl_days)
    sources = storage.list_sources_with_raw_snapshot()
    expired = [
        source
        for source in sources
        if _as_utc(source.fetched_at or source.created_at, current) < cutoff
    ]
    if not expired:
        return SnapshotPruneResult(ttl_days=ttl_days, dry_run=dry_run)

    candidate_hashes = sorted({s.raw_hash for s in expired if s.raw_hash})
    if dry_run:
        unreferenced_elsewhere = candidate_hashes  # conservative: show candidates
        return SnapshotPruneResult(
            ttl_days=ttl_days,
            dry_run=True,
            expired_sources=len(expired),
            would_remove_blobs=unreferenced_elsewhere,
        )

    affected_sessions: dict[str, int] = {}
    cleared = 0
    for source in expired:
        if storage.clear_raw_hash(source.id):
            cleared += 1
            affected_sessions[source.session_id] = (
                affected_sessions.get(source.session_id, 0) + 1
            )
    referenced = storage.referenced_hashes()
    removed = 0
    for digest in candidate_hashes:
        if digest not in referenced and blobs.delete(digest):
            removed += 1
    for session_id, count in affected_sessions.items():
        storage.add_audit_event(
            "raw_snapshots_pruned",
            session_id=session_id,
            details={"ttl_days": ttl_days, "sources_cleared": count},
        )
    return SnapshotPruneResult(
        ttl_days=ttl_days,
        dry_run=False,
        expired_sources=len(expired),
        removed_blobs=removed,
        cleared_sources=cleared,
    )
