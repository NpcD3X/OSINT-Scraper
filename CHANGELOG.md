# Changelog

All notable changes to OSINT-Scraper are documented here. The project follows semantic versioning once releases are tagged; `main` is currently the 0.1.0 alpha line.

## [Unreleased]

### Added — lead review, per-kind discovery caps and expansion budget tests (2026-12-26)

- `research.lead_caps` (`LeadDiscoveryCaps`): per-source discovery caps per kind (`domain` 4, `handle` 4, `organisation` 4, `email` 3, `phone` 3) and total (`max_per_source` 20; sum of defaults so no kind starves the others). Caps are passed to discovery, 0 disables a kind/total, and the total cap spans text leads and claim-organisation leads combined (text kinds first). Config docs/default TOML updated.
- Lead review commands: `sessions leads <session-id> [--status all|new|used|dismissed]` (review time/reason columns, full-scope local view), `sessions dismiss-lead <lead-id> [--reason ...]` (only unused `new`/dismissed leads; used leads rejected; idempotent unchanged dismissal; reason whitespace-collapsed/max 500 chars; stores status `dismissed`, `reason`, `reviewed_at`; `lead_dismissed` audit with lead ID/kind/from_status/reason only), `sessions restore-lead <lead-id>` (dismissed → `new`, clears reason, `lead_restored` audit with previous reason). Dismissed leads are skipped by expansion.
- Storage migration 005 (schema version 5): adds nullable `reason` and `reviewed_at` columns to `leads` idempotently (skips synthetic DBs lacking the table). `LeadView`/JSON/Markdown/terminal include `reason`/`reviewed_at`.
- Regression tests: per-kind/total caps (unit + runner config), page-budget interruption of a DEEP expansion chain (2 pages → stops in round 2, partial, gamma page never fetched), cost-cap blocking the next expansion round (9 paid mock queries reach cap → partial, beta lead stays new), migration 004→005, dismiss/restore lifecycle/audit/idempotency/used-lead rejection, runner selection skipping dismissed/used leads, CLI review filters/dismiss/restore negative paths, and config partial-override/default/validation coverage for `research.lead_caps`. Total suite: 338 tests (was 328).
- Docs: README, architecture (schema v5, review, caps), usage, configuration, threat model (T23/L18), roadmap, ADR 0009 update, CONTRIBUTING, SECURITY.

### Added — lead expansion

- Bounded lead expansion (`engine/leads.py`) using the existing `leads` table and depth `max_expansion_rounds` (QUICK 0, STANDARD 1, DEEP 3):
  - discovery after each round from stored text of newly extracted sources (domains, `@handles`/GitHub-GitLab-X-Instagram-Reddit-LinkedIn profile URL paths, and selected claim-object organisations; email/phone only in full sensitive scope via detector + explicit scope gate; DOB/address/national-ID and credential spans never become leads);
  - new config `research.max_expansion_queries_per_round` (default 5, range 0–50; 0 disables discovery/expansion); leads persist as `new` deduped per session with per-source caps (see 2026-12-26 update below: per-kind limits and total 20), and become `used` only when their query is consumed from the budget;
  - expansion queries `site:<domain> "<target>"`, `"@handle" "<target>"`, `"<email>"`, `"<phone>"`, `"<target>" "<organisation>"` with families `expansion_<kind>`, deduped against all initial/expansion query text;
  - rounds still obey query/page/time/cost budgets; budget blocking a possible next round makes the session `partial`; leads from the final allowed round are recorded but not expanded; each scheduled round writes a count-only `lead_expansion_round` audit event;
  - summary/coverage fields `leads_discovered`, `leads_used`, `expansion_queries_run`, `expansion_rounds_run`; report `Leads` section/table and JSON `leads[]`/`queries[].redacted`; `sessions leads <session-id>` command; email/phone leads and their derived query text are redacted in default exports/full-scope redacted views and shown only in full-scope local views or `--include-sensitive` exports.
- Tests: lead discovery/query-template unit tests and runner expansion regression tests (STANDARD round, per-round cap, QUICK zero rounds, zero cap disable, DEEP 3-round chain, query-budget partial, full-scope sensitive lead redaction, CLI `sessions leads`). Total now 328 (was 315).
- Docs: ADR 0009 plus README, architecture, usage, configuration, threat model and roadmap updates.

### Added — research engine and providers

- Failed TinyFetch fallback attempts are now logged in `provider_calls` (`kind="extraction"`, `status="failed"`, attempt number, latency, error, no cost) via a per-run attempt sink on `HybridExtractor`; successful call logging/costing is unchanged.
- Pre-run cost warnings now cover a ready `tinyfetch` extraction fallback and suggest `[providers.tinyfetch.pricing] per_call_usd = 0.0` for free-allowance users; pricing documentation/examples updated.
- Near-duplicate page detection: 64-bit SimHash (`content/similarity.py`), `research.near_duplicate_threshold` (default 0.92; 0 disables) and `research.near_duplicate_min_chars` (default 200). Duplicate pages are stored as evidence with `sources.status = duplicate` and skipped for sensitive findings, remediation items, claims and identity proposals; `sources_duplicate` is reported.

### Added — evidence, retention and reporting

- Evidence archive export: `sessions archive <session-id> [-o FILE] [--include-sensitive]` writes a `0600` ZIP with `manifest.json` (`evidence-archive-v1`, per-member size + SHA-256), `report.json`, `report.md` and referenced evidence blobs. Full-scope unredacted evidence is omitted unless `--include-sensitive` is passed.
- Archive verification: `sessions verify-archive <file>` checks ZIP/manifest structure, membership, unsafe/duplicate paths, sizes, SHA-256 digests and report/manifest session consistency; exit code 1 on any error.
- Raw HTML snapshot TTL retention: `reporting.snapshot_ttl_days` (default 30; 0 disables) prunes raw snapshots at the end of each run and via `sessions prune-snapshots [--days N] [--dry-run]`; only unreferenced raw blobs are deleted, text evidence is untouched, and affected sessions get a `raw_snapshots_pruned` audit event.
- Report summaries: Methodology, Coverage and gaps, Claim verification summary (unconfirmed claims listed) and Privacy exposure summary in terminal/Markdown; JSON adds `methodology`, `coverage`, `verification.claim_summary` and `privacy_exposure` (additive within `report-v1`). Summary adds `raw_snapshots_pruned`, `credentials_redacted`, `sources_duplicate` and `sources_failed` handling for duplicates is reflected in coverage.

### Added — sensitive data

- Broader conservative PII detectors: labelled dates of birth validated as calendar dates, single-line labelled postal addresses, and labelled national identifiers (national ID/identity number, SSN, passport, driver's licence, tax ID). New categories flow through consent/scope, finding storage, redaction and remediation.
- Credential-like detection (`detect_credentials`, spans only — values never retained): private-key blocks, common token formats, Bearer tokens, JWTs, URL credentials and password/api-key/secret assignments. Credential spans are redacted in **every** scope before text/raw-HTML storage, never become findings, and produce only a content-free `credentials_redacted` summary count and audit event (`spans_redacted`, `values_stored: false`).

### Changed — hardening and developer experience

- Lazy CLI imports: `--version` is short-circuited (~0.28 s), `build_app(only=...)` registers only the requested command group, extraction dependencies load lazily, and report renderers import on demand (`config path` ~1.65 s, down from ~2.15 s).
- CI: `actions/checkout@v7` and `astral-sh/setup-uv@v7`; `pip-audit` added to dev dependencies and run in CI on Python 3.12/3.13; `scripts/check_licenses.py` licence allowlist check added; all tests remain mocked/fast.
- Tests: 338 total (was 285 at the start of this cycle). Added Hypothesis property tests (`tests/test_properties.py`) for URL canonicalisation, redaction, credentials and budgets; prompt-injection fixtures (`tests/test_prompt_injection.py`); archive/retention/near-duplicate/PII/reporting-summary/TinyFetch-failure tests; and lead-expansion unit/runner/CLI tests (`tests/test_leads.py`, `tests/test_lead_expansion.py`) including review and budget-interruption cases.
- Docs: README, `docs/architecture.md`, `docs/usage.md`, `docs/configuration.md`, `docs/providers.md`, `docs/threat-model.md`, `docs/roadmap.md`, `CONTRIBUTING.md`, `SECURITY.md` and ADR 0008 updated.

### Earlier on main (already in 0.1.0 alpha)

- TinySearch/TinyFetch adapters with policy-aware extraction fallback, TinySearch as preferred default search; live-validated 2026-12-25.
- Remediation v1 (register, drafts, statuses, recheck), identity-link proposals with CLI review (never auto-merged), verification v1 (corroboration/contradictions, reliability tiers), deterministic claim extraction, cost ledger with soft caps, retries/backoff/circuit breaker/search fallback, bounded concurrency, sensitive-data consent matrix, reports (terminal/Markdown/JSON), SQLite schema v4 at that point (now v5).

### Known gaps / planned

- Persistent search-result cache, resuming expansion of reviewed `new` leads after a run, optional Playwright extractor and screenshots, site-specific remediation playbooks, scheduled rechecks, tracker export, archive screenshot integration, DNS-pinning SSRF improvement, optional SQLCipher evaluation, audit-log hash chaining, live LLM smoke test.
