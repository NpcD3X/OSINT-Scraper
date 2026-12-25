# ADR 0003 — Local SQLite storage with a small migration runner

- **Status:** accepted
- **Date:** 2026-12-25

## Context

The Phase 1 plan proposed SQLAlchemy 2 + Alembic + FTS5 for local storage. The v0.1 slice needs a dependable local schema, foreign-key cascades, WAL concurrency, and a straightforward way to delete sessions and evidence. The schema is compact (nine tables) and entirely local.

## Decision

Use SQLite in WAL mode with SQLAlchemy 2.0 ORM models and a small ordered migration runner keyed on `PRAGMA user_version` (`storage/database.py`). Migration 001 creates the initial schema with `Base.metadata.create_all`. Future schema changes append a migration function and bump the version. Opening a database whose `user_version` is newer than the build supports raises an error rather than guessing.

Evidence content is stored outside the database in a content-addressed, gzip-compressed blob store (`storage/blobs.py`): SHA-256 of UTF-8 text, atomic writes, `0700` shard directories, `0600` files, digest verification on read.

## Consequences

- One fewer dependency than Alembic; migrations are easy to inspect and test.
- No autogeneration/downgrade tooling; if schema churn grows or branching migrations are needed, switch to Alembic (the SQLAlchemy models are compatible).
- WAL mode and `foreign_keys=ON` must be set per connection (the engine event listener handles this).
- Blob deletion is garbage-collected at the application level (`sessions delete` removes unreferenced blobs); SQLite does not manage blob files.
- Full-text search (FTS5) and automatic SQLite VACUUM/DB compaction are planned, not yet implemented. Raw-snapshot blob retention is implemented separately (`reporting.snapshot_ttl_days`, see [ADR 0008](0008-evidence-archives-retention-and-sensitive-expansion.md)); it does not compact the SQLite file.
- The database is not encrypted at rest; at-rest protection relies on OS disk encryption until an optional SQLCipher adapter is evaluated.
