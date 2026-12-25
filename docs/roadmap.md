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

Remaining for Phase 2 polish:
- Lazy imports to cut CLI startup time (currently ~2 seconds, mostly trafilatura/tldextract).
- `pip-audit` / dependency licence check in CI.
- Optional `CHANGELOG.md`.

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

Next:
- Optional Playwright extra for JS pages (still policy-bound); additional search/extraction adapters beyond Tavily/TinySearch/TinyFetch.
- Log failed TinyFetch attempts in `provider_calls`; extend pre-run cost warnings to TinyFetch; add pricing docs/example defaults for TinyFish free-allowance users (`per_call_usd = 0.0`).
- Performance: profile same-host page-fetch latency (live QUICK took ~197s; per-host 1s delay + serialization); consider configurable scheduling improvements without weakening politeness.
- Near-duplicate detection (simhash/minhash), lead expansion with explicit round/round-budget caps, search-result caching.
- Evidence archive export (ZIP + manifest hashes) and a `verify` command.
- Raw-snapshot TTL cleanup and retention.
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

Next:
- Sensitive-data expansion: broader PII detectors (address, DOB, identifiers), credential-like detection dropped with a content-free note, photo URL handling; respect consent/purpose matrix.
- Identity features expansion: email/phone/registration anchors, name variants/initials, affiliation/location/time-overlap signals, LLM-assisted candidate suggestions; richer review UI than the CLI.
- Verification refinements: reliability-weighted corroboration, configurable reliability source lists, claim confidence calibration, contradiction resolution workflow, benchmark fixtures and false-positive tests.
- Content classification refinements within the finding taxonomy.

## Phase 5 — Reporting and remediation (reporting v1 + remediation v1 done)

Implemented:
- Terminal, Markdown and `report-v1` JSON reports; redaction by default; full local terminal view for full scope; `0600` exports; session deletion with blob cleanup.
- **Remediation module v1** (`remediation/templates.py`, `remediation/service.py`, `remediation_items` table, schema version 4): sensitive findings in full-scope sessions auto-generate remediation items with generic removal guidance and placeholder request drafts (no raw PII in drafts, no automated sending). CLI `remediation list|show|status|recheck|generate`. Manual statuses `identified`, `draft_ready`, `submitted` (sets submitted_at), `acknowledged`, `recheck_due`, `still_public`, `cannot_verify` with notes and audit events; `verified_removed` is rejected manually and set only by `remediation recheck`, which refetches the source URL under the strict Direct HTTP policy and checks whether the exposed value is still present (`still_public` / `verified_removed` / `cannot_verify`). Reports include remediation items in terminal/Markdown/JSON.
- Reports also include Contradictions, Identity, source reliability and Remediation views.

Next:
- Richer report sections (methodology, coverage gaps, unverified claims/privacy exposures summary beyond the item list).
- Evidence archive (ZIP with manifest) and optional screenshot capture.
- Site-specific remediation playbooks, scheduled rechecks, export of remediation trackers, broader exposure categories.

## Phase 6 — Testing and hardening (ongoing)

- Already: 285 tests covering policy matrix, config, secrets/redaction (incl. shared TinyFish key aliases), storage/migrations/monthly spend/identity_links/remediation_items, netguard (incl. host-resolution classification), fetcher (robots, redirects, SSRF, DNS failure, limits, check_policy), provider adapters (Tavily Bearer auth + quota mapping, TinySearch, TinyFetch, OpenRouter, Ollama incl. Retry-After and per-URL errors), extract router policy/fallback/retry rules, PII redaction, claim parsing/verification, deterministic claim patterns, LLM egress gating, retry/backoff/circuit breaker, search fallback, bounded concurrency, cost ledger/caps/warnings (incl. TinyFetch extraction cost), identity signals/clusters/review CLI (incl. generic-only suppression), source reliability/corroboration/contradictions (functional vs multi-valued predicates), remediation templates/status/recheck/CLI, runner end-to-end, CLI end-to-end including LLM claims, deterministic claims, identity review, remediation flow, search fallback and guided flows.
- Next: property-based tests (Hypothesis) for canonicalisation/redaction, prompt-injection fixture tests for LLM extraction, more CLI negative paths, optional live smoke tests behind an explicit marker (never in default CI), `pip-audit`, release checklist, docs for troubleshooting, optional SQLCipher at-rest encryption evaluation, DNS-pinning improvement for the SSRF guard.
