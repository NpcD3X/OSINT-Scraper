# Roadmap

Status of the phases from the original brief, adjusted to what actually exists in the repository. Nothing below is claimed as complete until its tests are green in CI.

## Phase 1 — Architecture (done)

- Architecture pack written into [architecture.md](architecture.md), [threat-model.md](threat-model.md), provider and configuration docs, ADRs.
- Licence decision: AGPL-3.0 (see [ADR 0001](adr/0001-agpl-3.0.md)); this deliberately replaces the MIT clause in the original prompt.
- Deviations recorded: small `PRAGMA user_version` migration runner instead of Alembic for v0.1 (see [ADR 0003](adr/0003-local-sqlite-storage.md)).

## Phase 2 — Core foundations (mostly done)

Implemented:
- Package scaffold, `pyproject.toml`, `uv.lock`, CI workflow.
- Typed TOML config with validation and defaults; XDG paths with `OSINT_SCRAPER_HOME`; `0700`/`0600` permissions.
- Secret store (env-first, timeout-guarded keyring), redaction and private rotating logs.
- Domain enums/models, SQLite schema (now v2 with claim/evidence columns), repository, content-addressed gzip blob store.
- Provider Protocols, typed errors, registry/status matrix, factories, mock search provider.
- CLI skeleton: `doctor`, `config show/path`, `providers` commands, `sessions` commands, `research` guided + scripted.
- Test suite: unit, integration, CLI/end-to-end; ruff + mypy clean.

Implemented polish:
- Lazy imports: `--version` is short-circuited in `main()` (~0.3 s), `cli/app.py` registers only the requested top-level command/group through `build_app(only=...)`, `content/extract.py` imports trafilatura/selectolax on first extraction, and `common.py` imports report renderers only when printing a report. `config path` dropped from ~2.15 s to ~1.65 s; commands that need the engine/providers still pay their own import cost.
- `pip-audit` (dev dependency) and `scripts/check_licenses.py` (allowlist over installed package metadata) run in CI on Python 3.12 and 3.13; `uv.lock` updated.
- `CHANGELOG.md` added (Unreleased section).

Remaining for Phase 2 polish:
- Further import trimming inside `cli/runtime.py` / `config path` (e.g., avoid opening SQLite just to print paths).
- Entry-point plugin allowlist if plugins are ever added.

## Phase 3 — Research engine (initial slice done, hardening next)

Implemented:
- Tavily search adapter + direct HTTP extraction adapter with strict policy fetcher.
- Deterministic query families, sensitive-query gating, canonical URL dedupe.
- Per-run budgets (queries, pages, seconds), resumable-ready schema, session/consent/query/source/provider-call/audit persistence.
- Graceful `partial` and `failed` statuses; blocked/failed sources reported.
- **Concurrent fetching** bounded by `research.concurrency` with per-host politeness locks inside `SafeFetcher` (see [ADR 0005](adr/0005-resilience-and-cost-controls.md)).
- **Retry with exponential backoff + jitter** for `transient`/`rate_limited` provider errors, `Retry-After` support (seconds/HTTP-date), and **per-provider circuit breaker** (threshold + cooldown + half-open trial). Failed attempts logged in `provider_calls`.
- **Search provider fallback chain** via `research.search_fallback` (engine + CLI build/close fallbacks; tested with scripted providers). Live search adapters: TinySearch (preferred default when key configured; larger free allowance) and Tavily (explicit or fallback, e.g. `search_fallback = ["tavily"]`).
- **Cost ledger + budget caps:** user-configured `[providers.<name>.pricing]` (no hardcoded vendor prices); estimated `cost_usd` per successful call; `research.budget.per_run_usd` and monthly UTC spend cap enforced softly at call boundaries; unknown-pricing calls counted and warned; token/hit units recorded; summary fields and report cost warnings. See [ADR 0005](adr/0005-resilience-and-cost-controls.md).

Implemented since:
- Failed TinyFetch fallback attempts logged in `provider_calls` (router attempt sink → runner; attempt, latency, error, no cost); successful calls remain logged/costed. Pre-run cost warnings now include a ready `tinyfetch` fallback and suggest `[providers.tinyfetch.pricing] per_call_usd = 0.0` for free-allowance users; pricing docs/examples updated.
- Near-duplicate detection (`content/similarity.py`): 64-bit BLAKE2b SimHash, per-run index with asyncio lock, `research.near_duplicate_threshold` (0.92, 0 disables) and `near_duplicate_min_chars` (200); duplicates stored as evidence with `sources.status = duplicate`, skipped for sensitive findings/remediation/claims/identity; `sources_duplicate` in summary/coverage. See [ADR 0008](adr/0008-evidence-archives-retention-and-sensitive-expansion.md).
- Evidence archive ZIP + manifest (`evidence/archive.py`, `sessions archive` / `sessions verify-archive`): report.json/report.md/evidence blobs, `evidence-archive-v1` manifest with sizes/SHA-256; default omits full-scope unredacted evidence unless `--include-sensitive`; verification checks membership, unsafe paths, sizes, hashes and report/manifest session consistency.
- Raw-snapshot TTL retention (`storage/retention.py`, `reporting.snapshot_ttl_days`, `sessions prune-snapshots [--dry-run]`, automatic prune at run end): clears `raw_hash`, deletes only unreferenced raw blobs, audit event, TTL 0 disables; text evidence untouched.
- **Bounded lead expansion (`engine/leads.py`, [ADR 0009](adr/0009-lead-expansion.md)):** after each round, discovery from stored text + claim objects yields public `domain`/`handle`/`organisation` leads (registrable domains, `@mentions`/social profile URLs, selected org predicates); `email`/`phone` leads only in full sensitive scope (redacted stored text outside full scope makes contacts unavailable, plus an explicit scope gate). New leads persist as `new` (deduped per session) with per-source caps from `[research.lead_caps]` (`domain` 4, `handle` 4, `organisation` 4, `email` 3, `phone` 3, `max_per_source` 20; each 0 disables that kind/bucket); `research.max_expansion_queries_per_round` (default 5; 0 disables) selects up to that many `new` leads per round in creation order (dismissed/used skipped), and `max_expansion_rounds` per preset (QUICK 0, STANDARD 1, DEEP 3) bounds rounds. Expansion queries (`expansion_<kind>`) use `site:<domain> "<target>"`, `"@handle" "<target>"`, `"<email>"`, `"<phone>"` or `"<target>" "<organisation>"`, are deduped against all seen queries and consume query/page/time/cost budgets normally; budget blocking a possible next round => `partial`, unused leads stay `new`; leads from the final allowed round are recorded but not expanded. Each scheduled round writes a count-only `lead_expansion_round` audit event; summary/coverage adds `leads_discovered`, `leads_used`, `expansion_queries_run`, `expansion_rounds_run`. Reports add a Leads section/table + JSON `leads[]` and `queries[].redacted`; email/phone leads and their derived query text are redacted in default exports/full-scope redacted views. **Lead review (2026-12-26):** `sessions leads <session-id> [--status all|new|used|dismissed]` shows status/review time/reason; `sessions dismiss-lead <lead-id> [--reason ...]` dismisses unused (`new`) leads (used leads rejected; idempotent when unchanged; max 500-char reason; `lead_dismissed` audit with lead ID/kind/reason, never the value; stored `reason`/`reviewed_at` via migration 005, schema v5); `sessions restore-lead <lead-id>` returns dismissed leads to `new` (`lead_restored` audit; clears reason). Dismissed leads are skipped by expansion. Leads are search candidates only — never auto-merged, no automated contact.

Next:
- Optional Playwright extra for JS pages (still policy-bound); additional search/extraction adapters beyond Tavily/TinySearch/TinyFetch.
- Performance: profile same-host page-fetch latency (live QUICK took ~197s; per-host 1s delay + serialization); consider configurable scheduling improvements without weakening politeness.
- Persistent search-result caching (cross-session, TTL, opt-out); resuming expansion of reviewed `new` leads after a run (e.g. `sessions expand <session-id>` honoring dismissals and remaining budgets).
- Provider pricing auto-update/import helpers (currently user-configured rates only).

## Phase 4 — Intelligence and verification (in progress)

Implemented:
- Optional LLM claim extraction wired into the research pipeline (OpenRouter or local Ollama, selected per run via `--llm-provider` or the guided LLM menu). The pipeline remains deterministic-only when no LLM is selected.
- Strict JSON-schema prompt with page text marked untrusted and no tool access; page input capped by `llm.max_input_chars`; claims capped by `llm.max_claims_per_page`.
- Exact-quote verification against the shown stored text with computed character spans, dedupe and rejection accounting; verified claims stored as findings with `evidence_quote`, `extraction_method="llm"`, claim subject/predicate/object and clamped confidence; `report-v1` exposes the new fields.
- External-LLM egress gating: outside full scope only redacted stored text can be sent; in full scope external providers receive no page text unless `--external-ai-sensitive-consent` (or the guided answer) grants explicit session consent; local Ollama is not externally gated. `consent_records.external_llm_sensitive` records the resolved decision.
- LLM provider/payload errors are non-fatal, counted in `llm_errors`, and logged to `provider_calls` with latency and token units. See [ADR 0004](adr/0004-llm-claim-verification.md).
- **Deterministic claims for no-LLM runs** (`extraction/deterministic.py`): conservative sentence patterns (`works at`, `joined`, roles, `graduated from`, `published`, `founded in`, `headquartered in`, provides/offers/..., `acquired`, `announced`/`launched`/`released`) with whole-sentence exact quotes/spans, redaction-marker sentences skipped, capped by `llm.max_claims_per_page`, `extraction_method="deterministic"`. Selecting an LLM replaces deterministic extraction for that run.
- **Second live search adapter — TinySearch (TinyFish)** (`providers/search/tinysearch.py`): documented `GET https://api.search.tinyfish.ai` API with `X-API-Key`, option mapping, error mapping, health check; shares the `TINYFISH_API_KEY`/keyring `tinyfish` key; usable as `research.search_fallback = ["tinysearch"]` with the existing retry/circuit-breaker/cost wrapper.
- **TinyFetch (TinyFish) extraction fallback** (`providers/extract/tinyfish.py`, `providers/extract/router.py`): documented `POST https://api.fetch.tinyfish.ai` API (`X-API-Key`, markdown output, per-URL errors); `HybridExtractor` calls TinyFetch only when Direct HTTP was policy-allowed and unsupported/empty/thin (< `research.extraction_fallback_min_chars`, default 200). Policy blocks/HTTP failures never fall back; URL/public-DNS/robots policy is re-checked before fallback. Router retries retryable TinyFish provider errors under `research.retry` with a circuit breaker; successful TinyFetch calls are logged in `provider_calls` (`kind="extraction"`) and costed when `[providers.tinyfetch.pricing]` is configured; fallback no-text failures record `extraction_failed` and per-URL/HTTP failures `fetch_failed`.
- **Live TinyFish validation (2026-12-25):** TinySearch and TinyFetch worked against the live API; a full QUICK research run on `Mozilla Foundation` (`--search-provider tinysearch`, consent no) completed: 20 hits, 18 pages attempted, 15 extracted via Direct HTTP, 1 TinyFetch fallback attempt on a PDF (no readable text), 4 deterministic claims, 0 capped/auto-merged identity clusters, ~197s elapsed. DNS resolution failures now classify as `fetch_failed` rather than `blocked_policy`; `TinySearch` is listed before Tavily as the preferred default search provider.
- **Identity link proposals + CLI review queue** (`identity/resolution.py`, `identity_links` table, schema version 3): weighted signals (`same_domain`, `same_author`, `author_matches_target`, `target_domain_anchor`, `handle_in_urls`, `context_match`, `title_mention`), below-threshold/name-only pairs produce no link, and pairs whose only signals are `same_domain` + `title_mention` are suppressed (fixes same-publisher review-queue noise found in the live run); proposals stored as `proposed` only. `identity list|clusters|confirm|reject` with reasons, `reviewed_at`, audit events, confirmed-only clusters; rejecting splits clusters on recomputation. Never auto-merged.
- **Verification v1** (`verification/assessment.py`): claim findings grouped by normalised subject+predicate -> `conflicting` only for functional predicates with different objects (contradictions listed); multi-valued event/action predicates (`announced`, `launched`, `released`, `published`, `acquired`, `joined`, `works at`, `graduated from`, `provides`/`offers`, etc.) never conflict on different objects and are assessed per object; `corroborated` (same object on >=2 independent registrable domains), otherwise `single_source`; sensitive detector findings stay `directly_supported`. Source reliability heuristic tiers (`primary`, `official`, `social_or_directory`, `unclassified`) with rationale. Reports/JSON expose Contradictions, reliability, identity links/clusters and new summary counters.

Implemented since:
- **Sensitive-data expansion (v0.2 detectors):** label-gated dates of birth (validated calendar dates), single-line labelled postal addresses, labelled national identifiers (national ID/identity number, SSN, passport, driver's licence, tax ID), plus a separate credential detector (private-key blocks, common token formats, bearer/JWT, URL credentials, password/api-key/secret assignments) that keeps spans only and never values. Credentials are redacted in every scope (including raw HTML snapshots before storage), never become findings/remediation items, and produce a content-free `credentials_redacted` count + audit event. New PII categories flow through the consent/purpose matrix, findings, redaction and remediation `personal_data` exposure type. See [ADR 0008](adr/0008-evidence-archives-retention-and-sensitive-expansion.md).
- **Reporting summaries:** methodology, coverage gaps, claim-verification summary (unconfirmed claims listed) and privacy-exposure summary in terminal/Markdown and additive `report-v1` JSON (`methodology`, `coverage`, `verification.claim_summary`, `privacy_exposure`). See [ADR 0008](adr/0008-evidence-archives-retention-and-sensitive-expansion.md).

Next:
- Remaining sensitive-data work: unlabelled/free-text addresses, more national ID formats and jurisdictions, photo URL handling, richer credential formats, false-positive tuning.
- Identity features expansion: email/phone/registration anchors, name variants/initials, affiliation/location/time-overlap signals, LLM-assisted candidate suggestions; richer review UI than the CLI.
- Verification refinements: reliability-weighted corroboration, configurable reliability source lists, claim confidence calibration, contradiction resolution workflow, benchmark fixtures and false-positive tests.
- Content classification refinements within the finding taxonomy.

## Phase 5 — Reporting and remediation (reporting v1 + remediation v1 done)

Implemented:
- Terminal, Markdown and `report-v1` JSON reports; redaction by default; full local terminal view for full scope; `0600` exports; session deletion with blob cleanup.
- **Remediation module v1** (`remediation/templates.py`, `remediation/service.py`, `remediation_items` table, schema version 4): sensitive findings in full-scope sessions auto-generate remediation items with generic removal guidance and placeholder request drafts (no raw PII in drafts, no automated sending). CLI `remediation list|show|status|recheck|generate`. Manual statuses `identified`, `draft_ready`, `submitted` (sets submitted_at), `acknowledged`, `recheck_due`, `still_public`, `cannot_verify` with notes and audit events; `verified_removed` is rejected manually and set only by `remediation recheck`, which refetches the source URL under the strict Direct HTTP policy and checks whether the exposed value is still present (`still_public` / `verified_removed` / `cannot_verify`). Reports include remediation items in terminal/Markdown/JSON.
- Reports also include Contradictions, Identity, source reliability and Remediation views.

Implemented since:
- Richer report sections: Methodology, Coverage and gaps, Claim verification summary (unconfirmed claims), Privacy exposure summary; JSON fields `methodology`, `coverage`, `verification.claim_summary`, `privacy_exposure`; summary keys `raw_snapshots_pruned`, `credentials_redacted`, `sources_duplicate`.
- Evidence archive (ZIP with SHA-256 manifest) and `sessions verify-archive`; default redaction omits full-scope evidence blobs unless `--include-sensitive`.
- Raw-snapshot TTL retention (automatic at run end and `sessions prune-snapshots`).

Next:
- Optional screenshot capture and including screenshots in archives.
- Site-specific remediation playbooks, scheduled rechecks, export of remediation trackers, broader exposure categories.

## Phase 6 — Testing and hardening (ongoing)

- Already: **338 tests** covering policy matrix, config, secrets/redaction (incl. shared TinyFish key aliases), storage/migrations (incl. 004→005 leads columns)/monthly spend/identity_links/remediation_items, netguard (incl. host-resolution classification), fetcher (robots, redirects, SSRF, DNS failure, limits, check_policy), provider adapters (Tavily Bearer auth + quota mapping, TinySearch, TinyFetch, OpenRouter, Ollama incl. Retry-After and per-URL errors), extract router policy/fallback/retry/attempt-sink rules, PII detectors (email, phone, labelled DOB/address/identifier), credential redaction in every scope incl. raw HTML, archive export/verify/tamper detection, snapshot TTL retention (service + CLI), near-duplicate SimHash detection, lead discovery/query templates/org-lead filtering/per-kind & total caps (unit tests) and lead-expansion runner flows (STANDARD round, per-round cap, QUICK zero rounds, zero cap disable, per-kind/total config caps, DEEP three-round chain stopping, page-budget and cost-cap interruption partials, query-budget partial, full-scope sensitive leads + redaction; CLI `sessions leads` review/filters/dismiss/restore incl. negative paths), reporting summaries, claim parsing/verification, deterministic claim patterns, LLM egress gating, retry/backoff/circuit breaker, search fallback, bounded concurrency, cost ledger/caps/warnings (incl. TinyFetch extraction cost, failed-attempt logging and pre-run TinyFetch pricing warning), identity signals/clusters/review CLI (incl. generic-only suppression), source reliability/corroboration/contradictions (functional vs multi-valued predicates), remediation templates/status/recheck/CLI, runner end-to-end, CLI end-to-end including LLM claims, deterministic claims, identity review, remediation flow, archive/verify/prune commands, search fallback and guided flows. Hypothesis property tests cover URL canonicalisation idempotency/tracking-stripping, redaction spans/stability, credential redaction, budget monotonicity; prompt-injection fixtures cover the claim prompt and exact-quote rejection. CI runs ruff, mypy, pytest on 3.12/3.13, `pip-audit` and `scripts/check_licenses.py`; GitHub Actions updated to `actions/checkout@v7` / `astral-sh/setup-uv@v7`.
- Next: more CLI negative paths, optional live smoke tests behind an explicit marker (never in default CI), release checklist/tag, optional SQLCipher at-rest encryption evaluation, DNS-pinning improvement for the SSRF guard, optional audit-log hash chaining, live LLM smoke test when OpenRouter/Ollama is configured, optional git-history scrub (requires explicit user request).
