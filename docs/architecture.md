# Architecture

This document describes the design of OSINT-Scraper and the state of each part in v0.1.0. It is the living version of the Phase 1 architecture pack. For what is implemented versus planned, see [roadmap.md](roadmap.md) and the README status table.

## 1. Goals and non-negotiable constraints

- **Open source, local-first, Linux-first terminal tool.** Single-user CLI, single process, SQLite and a content-addressed evidence store. No server, queue daemon, telemetry or cloud dependency.
- **Evidence-first.** Every stored source has a URL, canonical URL, fetch timestamp, content hash and extracted text. The v0.1 pipeline does not fabricate findings; later phases must tie claims to verified spans.
- **Provider independence.** Search, extraction and LLM are three separate Protocols. Swapping Tavily for another search API touches one adapter.
- **Deterministic core.** Query planning, budgets, fetching, extraction, reporting and conservative rule-based claims work without an LLM. LLM claim extraction is optional per run; without it no LLM provider is contacted and deterministic claim patterns are used instead.
- **Strict policy by default.** Public pages only; `robots.txt` honoured; no access-control, login, CAPTCHA or paywall bypass; no breached data; no automated contact. The policy gate has no bypass flag.
- **Explicit, session-specific consent** for sensitive discovery, recorded with purpose, relationship, jurisdiction and policy profile.
- **AGPL-3.0.** Deliberately chosen over the MIT licence suggested in the original brief so downstream redistributions and network services cannot close the source. See [ADR 0001](adr/0001-agpl-3.0.md).

## 2. Shape: modular monolith with ports and adapters

```
┌──────────────────────────── Interface layer ────────────────────────────┐
│ cli/app.py · cli/commands/* · cli/prompts.py · reporting/{terminal,     │
│ markdown,jsonfmt}.py                                                    │
└──────────────────────────────────┬──────────────────────────────────────┘
                                   │ SessionRequest, reports, commands
┌──────────────────────────────────▼──────────────────────────────────────┐
│                            Core domain layer                            │
│ domain/ · engine/{queries,budget,runner}.py · content/{canonical,       │
│ extract,fetcher,detectors/pii}.py · extraction/{claims,deterministic}.py │
│ identity/resolution.py · verification/assessment.py · privacy/policy.py │
│ reporting/builder.py · remediation/ · (planned: browser extractor)      │
└───────────────┬──────────────────────────────────────┬──────────────────┘
                │ Protocols / DTOs                     │ repository calls
┌───────────────▼──────────────────┐    ┌──────────────▼──────────────────┐
│         Provider adapters        │    │        Infrastructure           │
│ providers/search/tavily.py       │    │ storage/database.py (SQLite)    │
│ providers/extract/http.py        │    │ storage/repository.py           │
│ providers/llm/{openrouter,       │    │ storage/blobs.py (SHA-256+gzip) │
│   ollama}.py · registry.py       │    │ security/{secrets,logging,      │
│ providers/errors.py              │    │   redaction,netguard}.py        │
└──────────────────────────────────┘    └─────────────────────────────────┘
```

Wiring happens in `cli/runtime.py` (config, secret store, logging, database, blob store) and in the engine call site (`build_search_provider`, `build_extraction_provider`). Core services receive constructed adapters; they do not read environment variables or open sockets themselves.

Why a modular monolith rather than microservices or a plugin platform: this is a single-user local CLI. One process and SQLite keep install, backup, deletion and testing simple. Provider adapters already sit behind Protocols, so a future multi-user server can replace SQLite and the in-process scheduler without rewriting the core. See [ADR 0002](adr/0002-modular-monolith.md).

## 3. Package layout (v0.1.0)

```
src/osint_scraper/
├── __init__.py              version, warning filter
├── errors.py                user-facing error hierarchy
├── cli/
│   ├── app.py               Typer app, root callback, command registration
│   ├── runtime.py           config + secrets + logging + DB + blobs wiring
│   ├── prompts.py           guided research flow, consent panel, menus
│   ├── io.py                atomic 0600 export writing
│   └── commands/            research, providers, sessions, doctor, config, common
├── config/
│   ├── paths.py             XDG paths + OSINT_SCRAPER_HOME override, 0700 dirs
│   └── settings.py          Pydantic AppConfig, TOML load/save, presets, budgets
├── domain/
│   ├── enums.py             target kinds, purposes, statuses, categories, scopes
│   └── models.py            Target, SessionRequest, ids, timestamps, domains
├── security/
│   ├── secrets.py           env-first SecretStore, timeout-guarded keyring calls
│   ├── redaction.py         SecretRedactor + logging filter
│   ├── logging.py           rotating 0600 local log file
│   └── netguard.py          URL validation, SSRF/IP guard, resolver hook
├── storage/
│   ├── database.py          SQLite engine, WAL, foreign keys, migration runner
│   ├── models.py            SQLAlchemy tables
│   ├── repository.py        Storage facade
│   ├── retention.py         raw-snapshot TTL pruning
│   └── blobs.py             content-addressed gzip blob store
├── content/
│   ├── canonical.py         URL canonicalisation, registrable domain
│   ├── fetcher.py           SafeFetcher: robots, throttling, redirects, limits
│   ├── extract.py           trafilatura + selectolax(lexbor) extraction (lazy imports)
│   ├── similarity.py        SimHash near-duplicate index for extracted pages
│   └── detectors/pii.py     PII detectors (email, phone, labelled DOB/address/ID),
│                            credential-span detection (no values kept), redaction
├── extraction/
│   ├── claims.py            LLM claim prompt/schema, strict parser, exact-quote verifier
│   └── deterministic.py     conservative rule-based claims for no-LLM runs
├── identity/
│   └── resolution.py        signal scoring, link proposals, confirmed-only clusters
├── verification/
│   └── assessment.py        source reliability heuristics, corroboration, contradictions
├── costs.py                 user-priced call cost estimation (search/LLM), pricing checks
├── providers/
│   ├── base.py              Protocols and DTOs
│   ├── errors.py            typed provider errors (incl. retry_after, circuit-open)
│   ├── resilience.py        Retry-After parser, exponential backoff+jitter, circuit breaker
│   ├── registry.py          provider infos, status matrix, factories
│   ├── search/{tavily,tinysearch,mock}.py
│   ├── extract/{http,tinyfish,router}.py   Direct HTTP, TinyFetch fallback, HybridExtractor
│   └── llm/{openrouter,ollama}.py
├── evidence/
│   └── archive.py           evidence ZIP + SHA-256 manifest export and verification
├── privacy/
│   └── policy.py            scope matrix, raw-snapshot rules
├── remediation/
│   ├── templates.py         request-draft + guidance templates (no raw PII)
│   └── service.py           item generation, manual statuses, recheck lifecycle
├── engine/
│   ├── queries.py           deterministic query families per target kind (PlannedQuery)
│   ├── leads.py             lead discovery (domains/handles/orgs + full-scope contacts),
│   │                        per-kind caps, expansion query templates, dedupe keys,
│   │                        dismiss/restore review operations
│   ├── budget.py            RunBudget (queries, pages, seconds, expansion rounds)
│   └── runner.py            ResearchRunner: round loop (search -> fetch -> store -> leads)
└── reporting/
    ├── builder.py           ReportData + redaction decision
    ├── terminal.py          Rich report
    ├── markdown.py          Markdown report
    └── jsonfmt.py           report-v1 JSON
```

Planned modules (optional Playwright browser extraction, screenshot capture, persistent search cache) are described in the [roadmap](roadmap.md) and are not present yet. `scripts/check_licenses.py` is a dev/CI helper, not part of the installed package.

## 4. Data flow (implemented slice)

```
CLI (guided or scripted flags)
 │ target · purpose · relationship · depth · explicit consent · jurisdiction
 ▼
ResearchRunner
 ├─ resolve_sensitive_scope(purpose, relationship, consent)
 ├─ pick depth preset + RunBudget
 ├─ persist SessionRow + ConsentRow + audit event "session_started"
 ▼
query planner (deterministic families; sensitive-query families only in full scope)
 │
 ▼  round loop: round 0 = initial planned queries; while query/page/time/cost budget allows
SearchProvider chain (primary + research.search_fallback)
 ├─ retry transient/rate-limited errors (backoff + jitter, Retry-After), log attempts
 ├─ per-provider circuit breaker; fallback to next search provider on failure
 ├─ provider error → failed query; auth/quota error → FAILED session
 └─ QueryRow persisted, successful ProviderCallRow costed
 ▼
SearchHit list → canonicalise URL → dedupe within session
 ▼  schedule unique hits while page budget allows (bounded by research.concurrency)
ExtractionProvider (Direct HTTP) — per-page tasks
 ├─ SafeFetcher: validate URL → resolve & check public IP → robots.txt →
 │  per-host delay → GET (redirects revalidated and robots-checked) →
 │  content-type allowlist → size limit
 ├─ extract_page: title/meta/readable text
 ├─ optional TinyFetch fallback (policy-allowed pages only; unsupported/empty/thin direct
 │   result + TinyFish key ready; URL/public-DNS/robots re-checked before TinyFetch;
 │   failed fallback attempts logged as failed provider_calls rows)
 └─ failure/block recorded as SourceRow status (blocked_robots, blocked_policy,
    unsupported, fetch_failed, extraction_failed) — never bypassed
 ▼
credential spans detected (values never kept) and ALWAYS redacted
sensitive detection on extracted text (email, phone, labelled DOB/address/identifier)
 ├─ scope FULL: keep PII as-is (credentials still redacted); store FindingRow(s) locally
 └─ otherwise: redact all spans, then store text with [REDACTED:<category>] markers
 ▼
near-duplicate check (SimHash) against earlier extracted sources in this run
 ├─ duplicate → SourceRow status="duplicate" with reason; blob stored under scope rules;
 │   skip sensitive findings, remediation items, claims and identity proposals
 └─ unique → continue
 ▼
BlobStore.put_text(stored_text) → SHA-256 digest; SourceRow text_hash
(raw HTML blob only if include_raw_snapshots AND full scope; credentials redacted first)
 ▼
claim extraction per page:
 ├─ LLM selected: optional LLM claim extraction
 │   ├─ cost cap reached → skip LLM, count llm_skipped_budget
 │   ├─ external provider + full scope + no external-AI consent → skip (llm_pages_skipped_egress)
 │   ├─ retry transient/rate-limited errors via same backoff + breaker policy
 │   ├─ LLMClaimExtractor: strict JSON schema; page text marked untrusted data
 │   ├─ parse claims → require exact quote in shown text → compute spans → dedupe
 │   ├─ store verified claims as FindingRow (extraction_method="llm", quote + spans)
 │   └─ rejected claims counted; provider errors recorded, never abort the run
 └─ no LLM selected: DeterministicClaimExtractor
     ├─ conservative sentence patterns; full sentence quote + exact spans
     ├─ redaction-marker sentences skipped; over-cap/duplicate rejected
     └─ store FindingRow (extraction_method="deterministic")
 ▼
after each round (when max_expansion_rounds > 0 and max_expansion_queries_per_round > 0):
 ├─ discover leads from sources created in that round (stored text + claim objects):
 │   public domains/handles/organisations; email/phone only in full sensitive scope
 ├─ dedupe/persist new leads as LeadRow status="new"; leads from the final allowed round
 │   are recorded as "new" but not expanded
 ├─ choose up to max_expansion_queries_per_round unused leads → expansion queries
 │   (site:, "@handle", email/phone, organisation; deduped against all seen queries)
 └─ next round, still bounded by max_expansion_rounds and query/page/time/cost budgets;
    each consumed lead query marks its lead "used"; budget blocking a possible round → partial
 ▼
after all rounds/pages:
 ├─ identity: propose weighted links between extracted sources → stored as "proposed"
 │   (name-only/below-threshold pairs produce no link; never auto-confirmed)
 ├─ verification: group claims by normalised subject+predicate →
 │   corroborated (same object, ≥2 independent domains) / conflicting (different objects) /
 │   single_source; update finding verification_status; contradictions computed at report time
 ├─ source reliability heuristics computed at report time
 ├─ remediation: full-scope sensitive findings → remediation items (identified, draft, guidance)
 ├─ raw-snapshot retention: prune snapshots past reporting.snapshot_ttl_days
 ├─ content-free audit note if credentials_redacted > 0
 ▼
finish: status completed | partial (query/page/time/cost limit or query errors) | failed; audit event;
summary (claims, llm, verification counts, identity_links_proposed, sources_duplicate,
credentials_redacted, raw_snapshots_pruned, cost metrics) + budget snapshot
 ▼
reports: build_report → terminal (local full view when full scope) /
Markdown & JSON (sensitive redacted unless --include-sensitive on full session);
build_report also computes methodology, coverage gaps, claim-verification and privacy-exposure summaries
```

## 5. Research engine and budgets

- **Query planning** (`engine/queries.py`): deterministic query families per target kind (`identity`, `professional`, `social`, `documents`, `news`, `contact`, `corporate_registry`, `business`, `regulatory`, `media`, `publications`). QUICK returns 4 queries, STANDARD 8, DEEP all generated queries. Contact-hunting additions for a person (`email`, `phone`, `address`, `contact`) are only generated in full sensitive scope.
- **Budgets** (`engine/budget.py`): per-run caps on queries, fetched pages and elapsed seconds, plus `max_results_per_query` and `max_expansion_rounds` from the depth preset. Hitting a cap ends the run gracefully with status `partial` and `hit_limit: true`.
- **Deduplication:** canonical URLs (lower-case scheme/host, default port removal, fragment removal, tracking parameter removal, sorted query parameters) and content-addressed blobs.
- **Near-duplicate detection** (`content/similarity.py`): after extraction, each page's readable text gets a 64-bit BLAKE2b-based SimHash fingerprint (token frequency vector). Before claims/sensitive findings are produced, a per-run `NearDuplicateIndex` (serialized by an asyncio lock) compares the fingerprint with earlier extracted pages in the same run. Pages shorter than `research.near_duplicate_min_chars` (default 200) are always processed. If similarity to the closest earlier page is `>= research.near_duplicate_threshold` (default 0.92; `0` disables), the page is stored as evidence with `status = duplicate`, redacted per scope, error naming the original source and similarity, counted in `sources_duplicate`, and skipped for sensitive findings, remediation items, claims, identity proposals and verification. This avoids duplicate claims/remediation noise from syndicated copies or print views. It is a heuristic: boilerplate-only differences can still score high, and heavily rewritten duplicates can be missed. See [ADR 0008](adr/0008-evidence-archives-retention-and-sensitive-expansion.md).
- **Provider error handling and resilience:** typed errors (`auth`, `quota`, `rate_limited`, `transient`, `bad_response`, `not_configured`, `unsupported`, `circuit_open`). Retryable errors (`rate_limited`, `transient`) are retried up to `research.retry.max_attempts` with exponential backoff + jitter, honouring `Retry-After` (seconds or HTTP-date) up to `max_delay_seconds`; every failed attempt is logged in `provider_calls`. Non-retryable errors are not retried. A per-provider, per-run circuit breaker opens after `circuit_failure_threshold` retryable failures, rejects calls fast while open, allows one half-open trial after `circuit_cooldown_seconds`, and closes on success or reopens on failure. Search calls try `research.search_fallback` providers in order after the primary fails (any `ProviderError`, including auth/quota/circuit-open); the successful provider is recorded on the query. LLM calls are not fallen back to another provider in this version. Auth/quota search failures that exhaust the chain fail the session; other final search errors mark the query failed and the session becomes `partial`. LLM provider/payload errors are counted in `llm_errors` and recorded as failed `provider_calls`, but never abort a run. See [ADR 0005](adr/0005-resilience-and-cost-controls.md).
- **Concurrency:** for each query, its unique hits are scheduled as asyncio tasks bounded by `research.concurrency` (default 4) while fetch + extraction + claim extraction run. Budgets (page count, cost cap checks) are consumed in the main query loop before scheduling; same-host politeness is enforced inside `SafeFetcher` with per-origin locks and delay, so different hosts can fetch in parallel. Results are awaited per query via `asyncio.gather`; an unexpected task exception fails the session.
- **Cost ledger and caps:** before a run, the effective cap is `min(budget.per_run_usd, budget.monthly_usd - spent_this_month_UTC)` (or the single configured cap). Per-call cost is estimated from user-configured `[providers.<name>.pricing]` and stored on each successful `provider_calls` row (`cost_usd` with latency/units/token counts); monthly spend sums current-month `provider_calls.cost_usd`. Once recorded spend reaches the cap, the query loop stops and LLM extraction is skipped for remaining pages (`llm_skipped_budget`); because page tasks can overlap, in-flight calls may overshoot slightly. Calls with missing pricing record `cost_usd=null`, increment `cost_unknown_calls`; if a cap is set, the summary carries `cost_warnings` for active search providers, the selected LLM (if any) and a ready TinyFetch extraction fallback. Failed attempts (search, LLM, TinyFetch fallback) are logged with `status="failed"` and `cost_usd=null`. No vendor prices are hardcoded; `per_call_usd = 0.0` is valid for TinyFish's free allowance.
- **LLM claim extraction** (`extraction/claims.py`): optional per run (`--llm-provider` or guided selection). Per page, up to `llm.max_input_chars` characters of stored text are sent with a strict JSON schema; the page is labelled untrusted data and the model has no tools. Every returned quote must be an exact substring of the shown text; accepted claims store the quote, span, category, subject/predicate/object, clamped confidence (0–1), `extraction_method="llm"` and `verification_status="directly_supported"`. Rejected claims and LLM failures are counted. See [ADR 0004](adr/0004-llm-claim-verification.md).
- **Deterministic claims** (`extraction/deterministic.py`): in no-LLM mode, conservative sentence patterns extract explicit claims (`works at`, `joined`, roles such as `is the CEO of`, `graduated from`, `published`; `founded in`, `headquartered in`, provides/offers/..., `acquired`, `announced`/`launched`/`released`). The whole sentence is the quote with exact stored-text spans; sentences containing `[REDACTED:` are skipped; claims are capped by `llm.max_claims_per_page`; confidence is a fixed 0.7 (pattern-based, not statistical). Patterns trade recall for precision; selecting an LLM replaces deterministic extraction for the run.
- **Extraction fallback (TinyFetch):** the CLI wraps Direct HTTP in `HybridExtractor` when `providers.tinyfetch` is ready (TinyFish key configured + enabled). TinyFetch is called only for policy-allowed URLs where the direct attempt was `FetchUnsupported`/`ExtractionError` or returned text below `research.extraction_fallback_min_chars`; it is never used after `FetchBlocked` (robots/SSRF/policy) or `FetchFailed` (HTTP/network error). URL/public-DNS/robots policy is re-checked before TinyFetch. If direct text was short but usable and TinyFetch fails, the direct document is kept. Router retries retryable TinyFish provider errors using `research.retry` with a circuit breaker; successful TinyFetch calls are logged in `provider_calls` (kind `extraction`, `units=1`) and costed via `[providers.tinyfetch.pricing]`. Every failed fallback attempt is reported by the router through a per-run `AttemptSink` callback and logged by the runner as a failed `provider_calls` row (`kind="extraction"`, attempt number, latency, error; no cost). Router-level failures are also recorded on the source (`extraction_failed` when fallback returns no text, `fetch_failed` for provider/HTTP failures). A DNS resolution failure is classified as `fetch_failed`; only non-public/disallowed addresses and URL-policy violations are `blocked_policy`. `HybridExtractor.fallback_provider_name` lets the runner include TinyFetch in pre-run cost warnings when a cap is set but `[providers.tinyfetch.pricing]` is missing.
- **Evidence archive and retention:** `evidence/archive.py` exports a ZIP (`manifest.json`, `report.json`, `report.md`, optional `evidence/<sha256>.txt.gz`) with member hashes/sizes; verification checks membership, sizes, digests, unsafe/duplicate paths and report/manifest session consistency. Default archives omit full-scope evidence blobs because they contain unredacted text; `--include-sensitive` is required to include them. `storage/retention.py` prunes raw-snapshot blobs past `reporting.snapshot_ttl_days` (clear `raw_hash`; delete blob only if unreferenced; audit event; TTL 0 disables); the runner runs it at the end of each run and `sessions prune-snapshots` runs it on demand/dry-run.
- **Lead expansion** (`engine/leads.py`, [ADR 0009](adr/0009-lead-expansion.md)): after each completed round, the runner discovers leads from sources created in that round and only `status = extracted` (duplicates no). It reads the stored text blob (so limited-scope redaction hides contacts; email/phone discovery is additionally gated to `SensitiveScope.FULL`) and claim objects for selected organisation predicates. Public leads are registrable domains (source host + text mentions, platform/file-like/target domains skipped), handles (`@mentions` + GitHub/GitLab/X/Instagram/Reddit/LinkedIn profile URL paths in final URL or text; reserved paths/words/target handle skipped) and organisations. Per-source discovery caps are configured in `[research.lead_caps]` (`domain` 4, `handle` 4, `organisation` 4, `email` 3, `phone` 3, `max_per_source` 20; each 0 disables that kind/bucket). Text-derived kinds are considered first (domains, handles, full-scope email/phone), then claim-derived organisations; the total per-source cap spans all kinds. DOB/address/national-ID and credential spans are never leads. New leads are stored in `leads` (unique per session `(kind, value_normalized)`, status `new`). `research.max_expansion_queries_per_round` (default 5; 0 disables) selects up to that many `new` leads in creation order (leftovers eligible next round; `used` and `dismissed` leads are skipped) and generates `PlannedQuery` objects (`family="expansion_<kind>"`, `lead_id`, `expansion_round`) with templates `site:<domain> "<target>"`, `"@<handle>" "<target>"`, `"<email>"`, `"<display phone>"`, `"<target>" "<organisation>"`; invalid/redacted leads and queries duplicate to already-seen (case/space-insensitive) query text are skipped. `max_expansion_rounds` per preset (QUICK 0, STANDARD 1, DEEP 3) bounds rounds. A lead becomes `used` when its query is consumed from the query budget; query/page/time/cost caps apply unchanged, and if they block a possible next round the session ends `partial`. Leads from the final allowed round are stored as `new` but not expanded; when expansion is disabled (rounds 0 or per-round cap 0) no lead discovery runs. Each scheduled round writes an audit event `lead_expansion_round` with counts only; summary/coverage adds `leads_discovered`, `leads_used`, `expansion_queries_run`, `expansion_rounds_run`. `queries_planned` remains the initial count and `queries_run` includes expansion queries.
- **Lead review** (`dismiss_lead`/`restore_lead` in `engine/leads.py`, `sessions leads|dismiss-lead|restore-lead`): only unused (`new`) or already-dismissed leads can be dismissed; used leads are rejected so the expansion history stays truthful. Dismissal stores status `dismissed`, optional reason (whitespace-collapsed, max 500 chars), `reviewed_at` and writes `lead_dismissed` audit details `{lead_id, kind, from_status, reason}` (never the lead value); repeating the same dismissal is idempotent. `restore_lead` only accepts dismissed leads, returns them to `new`, clears `reason`, updates `reviewed_at` and writes `lead_restored` with `previous_reason`. `sessions leads <session-id> [--status all|new|used|dismissed]` reviews leads with review time/reason; dismissed leads are skipped by `_next_expansion_queries`. There is no in-run review pause and no "resume expansion from remaining leads" command yet: review happens after the run, so it does not retroactively change queries already executed.
- **Not yet implemented:** LLM query suggestions/identity assistance, resuming expansion of reviewed `new` leads after a run, additional live search adapters beyond Tavily/TinySearch, optional Playwright extraction and screenshots, persistent search-result cache, richer remediation playbooks/automation, scheduled rechecks, export of remediation trackers.

## 6. Provider integration strategy

- Protocols in `providers/base.py`: `SearchProvider.search(query, max_results, options) -> SearchResponse`, `ExtractionProvider.extract(url) -> ExtractedDocument`, `LLMProvider.complete(messages, model, json_schema, temperature) -> LLMResponse`; each with `info` and `health_check()` and `aclose()`.
- `ProviderInfo` declares `kind`, whether an API key is required, environment variable names, default base URL, whether a model is required, and whether data leaves the machine to a third-party API (`external_egress`).
- `providers/registry.py` maps built-ins to status (`ready`, `disabled`, `missing_key`, `missing_model`) and builds adapters from non-secret config plus `SecretStore`.
- All HTTP adapters accept an injected `httpx.AsyncBaseTransport`, which is how tests run without network access.
- **Implemented:** TinySearch and Tavily search (TinySearch listed first/preferred default because of TinyFish's larger allowance; Tavily remains available explicitly or as `research.search_fallback`), direct HTTP extraction, TinyFetch (TinyFish) extraction fallback via policy-aware `HybridExtractor` (fallback provider errors retried with the standard backoff/breaking policy inside the router; successful TinyFetch calls logged in `provider_calls` and costed when pricing is configured; failed attempts logged as failed `provider_calls` rows via the router's attempt sink), OpenRouter chat completions (structured output support), Ollama chat (local) with health/status handling, mock search and in-memory fake LLM for tests. TinySearch and TinyFetch share the TinyFish key (`TINYFISH_API_KEY`/keyring `tinyfish`), are implemented against the documented TinyFish APIs, and were validated live on 2026-12-25. The research runner wraps search and LLM calls with retry/backoff, per-provider circuit breakers and (for search) a fallback chain from `research.search_fallback`; it invokes the selected LLM provider via `LLMClaimExtractor`; selecting none keeps the run deterministic. `cli/app.py` registers only the command module(s) needed for the requested top-level command (`build_app(only=...)`) and short-circuits `--version`, and `content/extract.py` imports trafilatura/selectolax lazily, reducing CLI start-up cost. **Planned:** additional search APIs, Playwright extraction extra, persistent response cache.
- See [providers.md](providers.md) for details and how to add an adapter.

## 7. Sensitive-data handling

- `privacy/policy.py` is the single source of truth for the scope matrix and raw-snapshot rule; `ResearchRunner` and `reporting/builder.py` both call it.
- **Consent record:** `consent_records` stores `sensitive_discovery` (explicit yes/no), resolved `scope` (`none`, `professional_only`, `full`), `external_llm_sensitive` (resolved from `--external-ai-sensitive-consent`/guided answer, only valid in full scope), `jurisdiction`, `policy_profile` (`strict`), timestamp. An audit event records session start and finish (including LLM provider and egress consent).
- **Before storage:** detection always runs. Unless scope is `full`, detected spans are redacted in the text that is hashed and stored. Raw HTML is only stored when scope is `full` and `reporting.include_raw_snapshots` is true (off by default).
- **Detector findings:** in full scope, each detection becomes a `FindingRow` with category `sensitive_personal`, sensitivity `restricted`, exact character span, `evidence_quote`, `extraction_method="sensitive_detector"`, confidence 1.0 and verification `directly_supported`. In limited/no scope no sensitive findings are stored; the redaction count is kept on the source row and summary.
- **External LLM egress:** `privacy/policy.py` decides whether stored text may go to an external LLM. Outside full scope the stored text is already redacted, so the redacted text may be sent. In full scope, **every** page is skipped for external providers unless `external_llm_sensitive` consent was granted for the session (`llm_pages_skipped_egress`), because raw stored text may contain sensitive values the detectors did not catch (credential-like spans are always redacted, but PII detector recall is imperfect). Local Ollama is not blocked by this external rule. The LLM receives the same stored text that is persisted (or a prefix capped by `llm.max_input_chars`).
- **LLM claims:** stored as `FindingRow` with category from the claim taxonomy (never `sensitive_personal`), sensitivity `public`/`professional`, `evidence_quote`, span relative to stored text, `extraction_method="llm"`, `verification_status="directly_supported"`, plus `claim_subject`, `claim_predicate`, `claim_object`, confidence clamped 0–1. Quotes must exist verbatim in the shown text; others are rejected and counted.
- **Reports:** builder forces redaction for every non-full session, even if `include_sensitive=True` is requested. Terminal local view for full scope shows the full values; Markdown/JSON exports redact sensitive rows unless the user explicitly passes `--include-sensitive`. LLM claims are not redacted (their text/quote comes from stored/redacted text).
- **Detectors v0.2** (`content/detectors/pii.py`): personal email regex, international phone numbers validated by `phonenumbers`, dates of birth explicitly introduced by a label (`date of birth`, `birth date`, `DOB`, `born (on)`) and validated as real calendar dates in 1900..current year, single-line postal addresses introduced by an explicit `Address:`/`Postal address:` label containing a digit and letters, and national identifiers introduced by explicit labels (`national ID`, `identity number`, `ID number`, `SSN`, `social security number`, `passport (number)`, `driver's licence (number)`, `tax ID/identification number`, `TIN`) with at least four digits. Label gating and validation keep recall deliberately conservative; free-text addresses, names, photos and many national ID formats are not detected, and date-format ambiguity (DD/MM vs MM/DD) is accepted if either reading is a valid date.
- **Credentials (always dropped):** `detect_credentials` returns `CredentialSpan(kind, start, end)` objects **without retaining values** for private-key blocks, AWS access-key IDs, GitHub/Slack/OpenAI-style tokens, Bearer tokens, JWTs, URL credentials and `password:`/`api_key =`/`secret =`-style assignments (unquoted values must look secret-like to avoid redacting prose). Credential spans are redacted with `[REDACTED:credential]` in **every** scope before the text blob is hashed, and in raw HTML before that snapshot is stored; they never become findings or remediation items, and PII detections overlapping a credential yield to the credential span. When any credential-like span was redacted, the summary carries `credentials_redacted` and one content-free audit event `credentials_redacted` records `{"spans_redacted": n, "values_stored": false}` — never the value. Detector false positives only lose page text from analysis; false negatives remain possible (L2).
- **Limitations:** the extracted-text blob for a full-scope session contains unredacted PII (by design; credentials are still redacted); outside full scope, redaction before external LLM use depends on the detectors above, while full scope avoids that dependence by requiring explicit consent for any external LLM egress; the SQLite database/blobs are not encrypted at rest. See [threat-model.md](threat-model.md).

## 8. Identity and verification (heuristic v1 implemented)

See also [ADR 0006](adr/0006-identity-review-and-verification.md).

**Identity links** (`identity/resolution.py`, schema `identity_links`):

- After extraction, every pair of extracted sources is scored with transparent weighted signals: `same_domain` (0.25), `same_author` (0.15), `author_matches_target` (0.60), `title_mention` (0.10), `context_match` (0.20), `target_domain_anchor` (0.80, domain/email targets) and `handle_in_urls` (0.60, username targets). Weights and thresholds live in `[identity]`; score is capped at 1.0.
- Below `weak_threshold` (0.35) no link is stored. Above it, links are stored as `status="proposed"` with `level` (`weak_possible`/`strong_possible`), `score`, signals JSON and timestamps — except pairs whose only signals are `same_domain` + `title_mention` (two pages on the same publisher site that merely mention the target name), which are suppressed because they are not meaningful identity candidates. Name-only mentions score 0.10 and also never produce a link.
- **Never auto-merge:** clusters are derived at report/CLI time only from links with `status="confirmed"`. A human confirms/rejects through `identity confirm|reject <link-id>`, which records `reason`, `reviewed_at` and an audit event (`identity_link_confirmed`/`identity_link_rejected`). Rejecting a previously confirmed link splits the cluster on recomputation. `identity list` shows proposed links; `identity clusters` shows confirmed clusters plus unmerged extracted sources.
- Limits of v1: signals use metadata only (title, author, domain, URL path, context terms); email/phone anchors, name variants/initials, affiliation/location/time-overlap features, company registration numbers and LLM-assisted candidate suggestions are not part of the scoring yet.

**Verification** (`verification/assessment.py`):

- Claim findings (LLM or deterministic) are grouped by normalised subject+predicate. For **functional** predicates (e.g. founded in, headquartered in, role statements) different objects -> `conflicting` for all claims in the group and a contradiction entry. Multi-valued event/action predicates (`announced`, `launched`, `released`, `published`, `acquired`, `bought`, `joined`, `works at`, `worked at`, `graduated from`, `studied at`, `provides`, `offers`, `develops`, `sells`, `builds`, `manufactures`, `holds role`) never conflict on different objects; each object group is independently assessed for corroboration/single_source. Same object on >=2 independent registrable domains -> `corroborated`; otherwise `single_source`. Duplicates on the same domain do not count as independent corroboration. Sensitive detector findings remain `directly_supported`.
- Contradictions are computed from findings+sources for reports (`verification.contradictions` in JSON, Contradictions table in terminal/Markdown), excluding multi-valued predicates; there is no separate contradictions table.
- Source reliability tiers are heuristics: `primary` (target's own domain for domain/email targets), `official` (government/registry-style domains such as `.gov`, `gov.uk`, `europa.eu`, `gc.ca`, `.mil`), `social_or_directory` (curated platform list), else `unclassified` (explicitly not rated). Tier + rationale are shown per source in reports. This is not an authority score or fact-checking.
- Future verification work: richer reliability sources/catalogues, corroboration weighted by reliability, more identity features and candidate review UI beyond the CLI.

## 9. Storage design

- **Locations:** `~/.config/osint-scraper/config.toml`; `~/.local/share/osint-scraper/{osint.sqlite3,blobs/,logs/,exports/}`. `OSINT_SCRAPER_HOME` overrides both under one directory.
- **SQLite:** WAL journal mode, foreign keys on, busy timeout 5000 ms; SQLAlchemy 2.0 ORM; schema version in `PRAGMA user_version`. v0.1 uses a small ordered migration runner (see [ADR 0003](adr/0003-local-sqlite-storage.md)) rather than Alembic.
- **Tables:**
  - `sessions` — target, purpose, relationship, depth, consent, resolved scope, jurisdiction, providers, status, config/budget snapshots, summary JSON, timestamps, error.
  - `consent_records` — per-session consent as described above.
  - `queries` — planned query text, family, status, result count, error, timestamps.
  - `sources` — URL, canonical URL, domain, title/metadata, status (`extracted`, `duplicate`, blocked/failed statuses), HTTP status, error, extraction provider, content type, text/raw blob hashes, byte size, redaction count, fetched timestamp; unique per `(session_id, canonical_url)`. Duplicate sources keep evidence unchanged and record `Near-duplicate of source <id> (similarity 0.xx)` in `error`.
  - `findings` — category, sensitivity, text, `evidence_quote`, span offsets, confidence, verification status (`directly_supported`/`single_source`/`corroborated`/`conflicting` for claims), `extraction_method` (`sensitive_detector`/`llm`/`deterministic`), `claim_subject`, `claim_predicate`, `claim_object` (added by migration 002).
  - `identity_links` — session, left/right source IDs, score, level, signals JSON, status (`proposed`/`confirmed`/`rejected`), reason, created/reviewed timestamps; unique per session+source pair; cascade-deleted with session/source (migration 003).
  - `remediation_items` — one per sensitive finding (unique session+finding): exposure type (`email`/`phone`/`personal_data`), source/finding IDs, status, notes, request draft, created/updated/submitted/last-checked timestamps; cascade-deleted with session/source/finding (migration 004).
  - `leads` — session, source ID, kind (`domain`/`handle`/`organisation`/`email`/`phone`), normalized value (used for dedupe and query generation), display value, status (`new`/`used`/`dismissed`), review `reason` and `reviewed_at` (migration 005), created timestamp; cascade-deleted with session/source. Populated by bounded lead expansion and reviewed via `sessions leads|dismiss-lead|restore-lead` (see [ADR 0009](adr/0009-lead-expansion.md)).
  - `provider_calls`, `audit_events` — `provider_calls` record each failed/retried attempt and each successful search/LLM call with latency, status, units/token counts, estimated `cost_usd` (when priced) and error; monthly budget sums current-month `cost_usd`. `audit_events` are append-only and include count-only `lead_expansion_round` entries.
- **Migrations:** schema version 5. Migration 001 creates the initial schema; migration 002 adds claim/evidence columns to `findings` idempotently (inspects existing columns); migration 003 creates `identity_links` idempotently (no-op if the table already exists from migration 001 on fresh databases); migration 004 creates `remediation_items` idempotently; migration 005 adds nullable `reason` and `reviewed_at` columns to `leads` idempotently (skipped for synthetic DBs without a `leads` table).
- **Blobs:** SHA-256 of UTF-8 text as the digest, gzip-compressed, written atomically with `0600` in `0700` shard directories; reads verify the digest. Raw HTML snapshots are optional and only under full scope.
- **Deletion and retention:** deleting a session cascades its rows (foreign keys) and removes blobs that are no longer referenced by any source. Raw-snapshot retention (`reporting.snapshot_ttl_days`, default 30, `0` disables) runs automatically at the end of each research run and on demand via `sessions prune-snapshots [--days N] [--dry-run]`: sources whose `fetched_at`/`created_at` is older than the cutoff have `raw_hash` cleared, then candidate raw blobs are deleted only if `referenced_hashes()` no longer references them. Extracted-text blobs are never pruned by TTL, and each affected session gets a `raw_snapshots_pruned` audit event. SQLite WAL checkpoint/VACUUM and exports cleanup remain manual/planned.
- **Permissions:** config, DB, logs, blobs and exports are `0600`; app dirs `0700`.
- **Not encrypted at rest:** rely on full-disk encryption; optional SQLCipher is a later enhancement.

## 10. Reporting design

- `reporting/builder.py` assembles `ReportData` from storage and applies the redaction policy once. `terminal.py`, `markdown.py` and `jsonfmt.py` only render what the builder provides.
- **Terminal:** Rich tables for session metadata, summary metrics (including LLM/claim/cost counters), cost warnings, queries, sources with status/domain/title/URL and redaction counts, and a Findings table with category, sensitivity, claim/text, evidence quote, method and verification (sensitive values shown in full only in permitted local view).
- **Markdown:** session table, summary, queries, sources, Findings table (with a redaction notice where applicable), notes, limitations and any cost warnings; table cells escape `|` and collapse newlines. Notes state that verified quotes prove existence, not truth.
- **JSON:** `schema_version: "report-v1"`, tool version, generated timestamp, `include_sensitive`, session (including summary and budget snapshot), consent, queries, sources with hashes/statuses, findings with redaction flags, `evidence_quote`, `extraction_method`, claim fields, confidence and verification. Stable IDs allow downstream tooling.
- Reports also include source reliability tiers/rationales, a **Contradictions** section, an **Identity** section with confirmed clusters and proposed links (ID/status/level/score/signals), and a **Remediation** section listing tracker items. JSON has `sources[].reliability`, `identity` (links + clusters), `verification.contradictions` and `remediation[]`. Summary metrics include `single_source_claims`, `corroborated_claims`, `conflicting_claims`, `identity_links_proposed`, `remediation_items_created`, `raw_snapshots_pruned`, `credentials_redacted` and `sources_duplicate`.
- **Methodology, coverage, claim and exposure summaries** (built in `reporting/builder.py`): `ReportData` now carries `MethodologyInfo` (policy profile, scope, purpose/relationship, search provider/fallbacks, LLM mode/provider, external-AI egress consent, concurrency, retry attempts, extraction fallback threshold, pipeline steps), `CoverageSummary` (queries planned/run/failed, hits, sources attempted/extracted/blocked/failed/duplicate, distinct extracted domains, per-status counts, human-readable `gaps`), `ClaimVerificationSummary` (counts by verification status, unconfirmed/corroborated/conflicting claim IDs) and `PrivacyExposureSummary` (sensitive findings, remediation totals by status/exposure type, open items, verified removed, whether this report shows sensitive values). Markdown/terminal render them as Methodology, Coverage and gaps, Claim verification summary (unconfirmed claims listed) and Privacy exposure summary; JSON adds `methodology`, `coverage`, `verification.claim_summary` and `privacy_exposure` alongside existing keys (additive within `report-v1`). Summary keys `raw_snapshots_pruned`, `credentials_redacted`, `sources_duplicate` are also rendered.
- **Leads and expansion-query redaction:** `ReportData.queries` is a list of `QueryView` and `ReportData.leads` a list of `LeadView` (including `reason` and `reviewed_at`). `LeadView` replaces email/phone lead values with `[REDACTED:sensitive]` unless `include_sensitive=True` for a full-scope session; `QueryView` applies the same rule to query text in `expansion_email`/`expansion_phone` families (those queries contain the raw identifier). Public lead/query values stay visible. JSON adds top-level `leads[]` (with `reason`, `reviewed_at`, `redacted`) and `queries[].redacted`; coverage adds `expansion_rounds`, `expansion_queries`, `leads_discovered`, `leads_used`; Markdown/terminal add a Leads section/table (including review reason) with a redaction notice when values were hidden; `sessions leads <session-id> [--status ...]` lists/filters leads (full-scope local view shows raw values like `sessions show`). Round audit events carry counts only; review audit events carry lead ID/kind/reason, never the lead value.
- Reports state that coverage is limited to examined sources, list blocked/failed sources, surface gaps explicitly, and do not claim completeness. Evidence archives (`sessions archive`) wrap the redacted report + manifest + optional evidence blobs and are verifiable with `sessions verify-archive`; screenshot capture and archive integration for screenshots remain planned.

## 11. Remediation (implemented v1, Phase 5)

See also [ADR 0007](adr/0007-tinyfish-fallback-and-remediation.md).

- Full-scope sensitive detector findings automatically become `remediation_items` (status `identified`) at the end of a run; `remediation generate <session>` backfills older sessions. Items are created idempotently (unique session+finding). Non-full sessions have no stored sensitive findings, so no items exist.
- `remediation/templates.py` produces a generic removal-request draft with placeholders (source URL, exposure label, law reference based on the session's recorded jurisdiction — GDPR when it mentions GDPR, otherwise "applicable data-protection and privacy law") and generic guidance steps. Drafts never include the raw exposed value; nothing is sent automatically; guidance is not legal advice.
- Manual statuses via `remediation status`: `identified`, `draft_ready`, `submitted` (sets `submitted_at`), `acknowledged`, `recheck_due`, `still_public`, `cannot_verify`; notes optional/preserved; audit event `remediation_status_changed`. `verified_removed` is rejected by manual status changes.
- `remediation recheck <item-id>` refetches the source URL using Direct HTTP under the normal policy (robots/SSRF/limits; no TinyFish fallback) and checks whether the exposed value is present (case-insensitive for emails/text; digit-normalized for phone-like values): found → `still_public`; fetch succeeded and not found → `verified_removed` (note explicitly limits this to the source URL at that time); fetch blocked/failed → `cannot_verify`. Audit event `remediation_rechecked` records status/found; `last_checked_at` is updated.
- Reports: Remediation section in terminal/Markdown and `remediation` array in JSON (id, finding/source IDs, exposure type, status, notes, request draft, timestamps). CLI: `remediation list|show|status|recheck|generate`.
- New labelled PII detectors (address, DOB, national identifier) create the same `sensitive_personal`/`restricted` findings in full scope and therefore auto-generate remediation items; their `exposure_type` falls under `personal_data` in the generic draft template. Credential-like spans never create findings or items.
- Not yet implemented: automated sending (deliberately excluded), site-specific playbooks, screenshot/excerpt archiving, scheduled rechecks, tracker export, broader exposure categories.

## 12. Security summary

See [threat-model.md](threat-model.md). Implemented protections include: secret redaction in logs, env-first keyring with read timeouts, `0700`/`0600` permissions, SSRF/IP guard with redirect revalidation, robots.txt enforcement, response size and content-type limits, per-host delays, no shell execution of fetched content, no LLM tool access, parameterised SQLAlchemy queries, typed errors, and atomic writes for exports/config/blobs. Known limitations (DNS rebinding TOCTOU, local DB unencrypted, PII detector recall, no dependency scanning beyond review) are listed there.

## 13. Dependencies

Runtime: `typer`, `rich`, `pydantic`, `httpx`, `sqlalchemy`, `platformdirs`, `keyring`, `tomlkit`, `trafilatura`, `selectolax` (lexbor), `protego`, `tldextract`, `phonenumbers`.

Dev: `pytest`, `pytest-asyncio`, `hypothesis`, `ruff`, `mypy`, `pip-audit`. CI also runs `scripts/check_licenses.py` (allowlist over installed package metadata) and property-based/prompt-injection tests.

Optional/planned: `playwright` (browser extra), Jinja2 report templates, optional NLP extras for entity/PII detection.

No dependency is a commercial API SDK; all provider access is plain HTTP through `httpx`.
