# ADR 0008 — Evidence archives, snapshot retention, near-duplicates and sensitive-data expansion

- **Status:** accepted
- **Date:** 2026-12-25

## Context

The roadmap listed evidence archives with a manifest, raw-snapshot TTL cleanup, near-duplicate detection, broader sensitive-data detectors and richer report summaries. At the same time, three risks needed firmer answers:

- Full-scope stored text and raw HTML snapshots contain unredacted PII by design, so a default "evidence archive" must not silently package them.
- Credential-like material can appear on public pages; storing it even in local evidence would violate the project's "no credentials" stance.
- New PII categories increase remediation/finding volume and detector false positives/negatives, so they must obey the same consent/purpose matrix and be deliberately conservative.

## Decision

### Evidence archive format (`evidence/archive.py`)

- `sessions archive <session-id> [-o FILE] [--include-sensitive]` writes a `0600` ZIP with:
  - `manifest.json`: `schema_version = "evidence-archive-v1"`, tool name/version, `generated_at`, `session_id`, `sensitive_scope`, effective `include_sensitive`, `evidence_blobs_included`, `evidence_omitted_reason`, and a `files[]` list with `path`, `size` and `sha256` for every other member;
  - `report.json` (`report-v1`) and `report.md` rendered through the same redaction policy as normal exports;
  - `evidence/<sha256>.txt.gz` for each unique `text_hash`/`raw_hash` referenced by the session's sources, copied byte-for-byte from the blob store.
- Default redaction:
  - non-full-scope sessions store only redacted text, so their blobs are included;
  - full-scope sessions keep unredacted PII and optional raw HTML; their blobs are **omitted** from `include_sensitive=False` archives with an explanatory manifest field, and included only with explicit `--include-sensitive` (which also unredacts the embedded reports);
  - credential-like spans are redacted before storage in every scope, so blobs never contain detected credentials.
- Zip members use fixed timestamps and `0600` permissions; the archive is deterministic given its inputs/generation time.
- Export aborts with `ArchiveError` if a referenced blob is missing, rather than emitting a manifest that claims completeness.
- `sessions verify-archive <file>` reads in memory (no extraction to disk) and checks: valid ZIP, `manifest.json` present/readable/schema, valid relative non-duplicate paths without `..`/backslashes, listed vs. actual member sets, sizes, SHA-256 digests of every listed member, report/session-ID consistency, and exit code 1 on any error. It does not prove truth of findings or absence of missed PII; the manifest is not signed.

### Raw-snapshot retention (`storage/retention.py`)

- `reporting.snapshot_ttl_days` (default 30, 0 disables) applies only to raw HTML snapshot blobs.
- `prune_expired_raw_snapshots(storage, blobs, ttl_days, now=None, dry_run=False)` finds sources with a non-null `raw_hash` whose `fetched_at` (fallback `created_at`) is older than `now - ttl_days`; clears `raw_hash` for each; deletes each candidate blob only if `referenced_hashes()` no longer references it (so a blob shared with a recent source survives); writes a `raw_snapshots_pruned` audit event per affected session; leaves extracted-text blobs untouched. A TTL of 0 is a no-op.
- The runner calls it at the end of each normal research run (recording `raw_snapshots_pruned` in the summary); `sessions prune-snapshots [--days N] [--dry-run]` exposes it manually. Pruning is not a background timer.

### Near-duplicate pages (`content/similarity.py`)

- SimHash-64 over the token-frequency vector using BLAKE2b per-token hashes (stable across processes). `NearDuplicateIndex` holds `(source_id, fingerprint)` for documents at least `research.near_duplicate_min_chars` (default 200) long.
- Configuration: `research.near_duplicate_threshold` (default 0.92; 0 disables) and `research.near_duplicate_min_chars`.
- The runner serializes check+reserve with an asyncio lock. A page whose similarity to the closest earlier page is at or above the threshold is stored with `sources.status = "duplicate"`, redacted under the normal scope policy, error text naming the original source and similarity, and is skipped for sensitive findings, remediation items, claims, identity proposals and verification. `sources_duplicate` is added to summary and coverage. Short pages are always processed. The first page always claims the fingerprint.
- Heuristic limits are documented (boilerplate-only differences may collapse; rewritten duplicates may be missed); threshold 0 is the disable switch.

### Sensitive-data expansion and credential redaction (`content/detectors/pii.py`)

- New PII categories: `POSTAL_ADDRESS`, `DATE_OF_BIRTH`, `NATIONAL_ID`. Detection is label-gated and conservative:
  - DOB: label (`date of birth`, `birth date`, `DOB`, `born (on)`) immediately followed by a date literal validated as a real calendar date in 1900..current year (either day/month order accepted for numeric formats);
  - address: `Address:`/`Postal address:`/... label followed on the same line by text of 8–160 chars containing a digit and letters; no free-text address guessing;
  - national identifier: explicit label (`national ID`, `identity number`, `ID number`, `SSN`, `social security number`, `passport (number)`, `driver's licence (number)`, `tax ID/identification number`, `TIN`) plus a 6–20 character alphanumeric/hyphen/slash value containing at least four digits.
- All detections carry exact spans, follow the existing scope matrix, become `sensitive_personal`/`restricted` findings only in full scope, are redacted before storage otherwise, and remediation items for them use the generic `personal_data` exposure type.
- Credentials: `detect_credentials(text)` returns `CredentialSpan(kind, start, end)` **without retaining values**, covering private-key blocks, AWS access-key IDs, GitHub/Slack/OpenAI-style tokens, Bearer tokens, JWTs, URL credentials and `password:`/`api_key =`/`secret =` assignments (unquoted values must contain a digit, symbol or mixed case to avoid redacting ordinary prose). Spans are redacted with `[REDACTED:credential]` in **every** scope before the text blob is hashed and from raw HTML before a raw snapshot is stored. PII detections overlapping a credential span are dropped (credential wins). Credentials never become findings or remediation items; the summary gets `credentials_redacted` and the session gets one content-free `credentials_redacted` audit event with `{"spans_redacted": n, "values_stored": false}`. Redaction placeholders are documented markers; the value itself is never logged, stored in the audit row, or exported.
- False positives lose page text from analysis; false negatives remain a documented limitation (threat model L2).

### Reporting summaries (`reporting/builder.py`)

- `ReportData` carries four additional frozen dataclasses computed once in `build_report`:
  - `MethodologyInfo`: policy profile, scope, purpose/relationship, search provider + fallback list (from `session_started` audit event), LLM provider/mode, external-AI sensitive consent, concurrency, retry attempts, extraction fallback threshold, pipeline steps;
  - `CoverageSummary`: planned/run/failed queries, search hits, attempted/extracted/blocked/failed/duplicate sources, distinct extracted domains, per-status counts and human-readable `gaps` (partial/failed status, skipped queries, failed queries, policy blocks, failed sources, skipped LLM egress/budget, LLM errors, session error);
  - `ClaimVerificationSummary`: claim findings counted by verification status plus IDs of unconfirmed (single_source/conflicting/other) and corroborated claims; sensitive detector findings are not claims;
  - `PrivacyExposureSummary`: sensitive findings count, remediation totals by status/exposure type, open vs. verified_removed, whether sensitive values are shown in this report.
- Terminal and Markdown render Methodology, Coverage and gaps, Claim verification summary (with unconfirmed claim table/notice) and Privacy exposure summary. JSON adds `methodology`, `coverage`, `verification.claim_summary` and `privacy_exposure` while keeping existing `report-v1` keys; summary adds `raw_snapshots_pruned`, `credentials_redacted`, `sources_duplicate`. All additions are additive within `report-v1`.

### Lazy imports and CLI startup (`cli/app.py`, `content/extract.py`)

- `main()` short-circuits an exact `--version`; `build_app(only=...)` imports/registers only the requested top-level command/group; tests use the lazy module attribute `app`. `content/extract.py` imports trafilatura/selectolax inside `extract_page`, and `cli/commands/common.py` imports report renderers inside `print_terminal_report`. Measured: `--version` ~0.28 s, `config path` ~1.65 s (was ~2.15 s); commands needing storage/engine still import their dependencies.

### Failed TinyFetch logging and pre-run cost warnings

- `HybridExtractor` accepts an optional `attempt_sink`/`set_attempt_sink` and reports every failed fallback attempt (`FallbackAttempt`: provider, url, attempt, latency_ms, error) for both single-attempt and retry-loop paths; non-retryable provider/fetch errors are also reported. Successful attempts are not reported through the sink (the runner logs them from the returned document to avoid double counting).
- The runner binds a per-run sink that writes failed `provider_calls` rows (`kind="extraction"`, `status="failed"`, `error="attempt N: <type>: <message>"`, `cost_usd=null`) and clears it in a `finally`.
- `_effective_cost_cap` now checks pricing for extraction providers too: a direct `tinyfetch` provider or a `HybridExtractor` whose `fallback_provider_name == "tinyfetch"` triggers a cost warning when a cap is set and `[providers.tinyfetch.pricing]` is unset; the TinyFetch warning includes the free-allowance suggestion `per_call_usd = 0.0`. Pricing remains user-configured; no vendor prices are hardcoded.

### CI hardening

- GitHub Actions updated to `actions/checkout@v7` / `astral-sh/setup-uv@v7`.
- `pip-audit` added to dev dependencies and run in CI on Python 3.12 and 3.13; `scripts/check_licenses.py` scans installed distribution metadata (PEP 639 `License-Expression`, `License`, Trove classifiers) against an allowlist of AGPL-compatible licences and fails on unknown/disallowed entries.
- Hypothesis property tests cover canonicalisation idempotency/tracking removal, redaction spans/stability, credential redaction and budget monotonicity; prompt-injection fixtures cover the claim prompt wrapper and exact-quote rejection.

## Consequences

- Users get tamper-evident, reproducible evidence archives that do not leak full-scope PII by default, and raw snapshots no longer accumulate indefinitely.
- Duplicate pages no longer inflate claims/remediation items, at the cost of a heuristic threshold that can occasionally skip a page; the evidence blob and explicit `duplicate` status remain inspectable.
- Credential-like content has no path into stored findings, drafts, reports or archives through the tool's own detectors, but detector recall is imperfect; treat stored data accordingly.
- New PII detectors will create more full-scope findings/remediation items; label gating trades recall for precision by design.
- `report-v1` remains backward compatible for existing keys; consumers can opt into the new top-level fields.
- Added dev dependency `pip-audit` increases lockfile size; CI now fails on known dependency vulnerabilities, disallowed/unknown licences, or property/prompt-injection regressions.
- Archive verification checks integrity of the ZIP/manifest, not research truth or completeness of redaction.
