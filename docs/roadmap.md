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
- Domain enums/models, SQLite schema v1, repository, content-addressed gzip blob store.
- Provider Protocols, typed errors, registry/status matrix, factories, mock search provider.
- CLI skeleton: `doctor`, `config show/path`, `providers` commands, `sessions` commands, `research` guided + scripted.
- Test suite: unit, integration, CLI/end-to-end; ruff + mypy clean.

Remaining for Phase 2 polish:
- Lazy imports to cut CLI startup time (currently ~2 seconds, mostly trafilatura/tldextract).
- `pip-audit` / dependency licence check in CI.
- Project URLs/classifiers in `pyproject.toml`; optional `CHANGELOG.md`.

## Phase 3 — Research engine (initial slice done, hardening next)

Implemented:
- Tavily search adapter + direct HTTP extraction adapter with strict policy fetcher.
- Deterministic query families, sensitive-query gating, canonical URL dedupe.
- Per-run budgets (queries, pages, seconds), resumable-ready schema, session/consent/query/source/provider-call/audit persistence.
- Graceful `partial` and `failed` statuses; blocked/failed sources reported.

Next:
- Concurrent fetching bounded by `research.concurrency` with per-host locks (currently sequential).
- Retry with exponential backoff + jitter for `transient`/`rate_limited` provider errors; circuit breaker; provider fallback chain.
- Cost ledger: per-provider price table, `cost_usd` and unit accounting, `budget.monthly_usd` / `per_run_usd` enforcement and warnings.
- Provider fallback: TinyFish extraction adapter after API verification; additional search adapters; optional Playwright extra for JS pages (still policy-bound).
- Near-duplicate detection (simhash/minhash), lead expansion with explicit round/round-budget caps, search-result caching.
- Evidence archive export (ZIP + manifest hashes) and a `verify` command.
- Raw-snapshot TTL cleanup and retention.

## Phase 4 — Intelligence and verification (planned)

- Claim/fact extraction: deterministic patterns first; optional LLM extraction via OpenRouter/Ollama with strict JSON schema, exact quote spans and span-existence verification against stored text. Reject any claim not tied to verified evidence.
- Wire LLM into the engine with: no tool access for the model, page content as untrusted data, separate `external_llm_sensitive_consent`, egress disclosure, deterministic fallback when no model is configured.
- Content classification: professional, employment, affiliation, social profile, contact, publication, business, corporate registry, media, regulatory, photograph, sensitive-personal, other; source reliability tiers and rationale.
- Sensitive-data expansion: broader PII detectors (address, DOB, identifiers), credential-like detection dropped with a content-free note, photo URL handling; respect consent/purpose matrix.
- Identity resolution: features and transparent scoring, candidate clusters, review queue CLI (merge/split/reject with reasons), never auto-merge; company anchors via registration/domain.
- Verification: corroboration across independent publishers, contradictions, statuses (`directly_supported`, `corroborated`, `single_source`, `possible_match`, `unverified`, `conflicting`) and findings confidence.
- Identity/verification fixture benchmarks and false-positive tests.

## Phase 5 — Reporting and remediation (reporting v1 done)

Implemented:
- Terminal, Markdown and `report-v1` JSON reports; redaction by default; full local terminal view for full scope; `0600` exports; session deletion with blob cleanup.

Next:
- Richer report sections (methodology, coverage gaps, contradictions, unverified claims, privacy exposures).
- Evidence archive (ZIP with manifest) and optional screenshot capture.
- Remediation module: exposure register; status lifecycle `identified → draft_ready → submitted → acknowledged → recheck_due → verified_removed | still_public | cannot_verify`; GDPR/POPIA request templates; extensible playbook catalog; draft-only requests (no automated sending); `recheck` command that refetches under the same policy and compares hashes. Never mark removed on submission alone.

## Phase 6 — Testing and hardening (ongoing)

- Already: 146 tests covering policy matrix, config, secrets/redaction, storage, netguard, fetcher (robots, redirects, SSRF, limits), provider adapters, PII redaction, query planning, budgets, runner end-to-end, CLI end-to-end and guided flow.
- Next: property-based tests (Hypothesis) for canonicalisation/redaction, prompt-injection fixture tests for LLM extraction, more CLI negative paths, optional live smoke tests behind an explicit marker (never in default CI), `pip-audit`, release checklist, docs for troubleshooting, optional SQLCipher at-rest encryption evaluation, DNS-pinning improvement for the SSRF guard.
