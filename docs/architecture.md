# Architecture

This document describes the design of OSINT-Scraper and the state of each part in v0.1.0. It is the living version of the Phase 1 architecture pack. For what is implemented versus planned, see [roadmap.md](roadmap.md) and the README status table.

## 1. Goals and non-negotiable constraints

- **Open source, local-first, Linux-first terminal tool.** Single-user CLI, single process, SQLite and a content-addressed evidence store. No server, queue daemon, telemetry or cloud dependency.
- **Evidence-first.** Every stored source has a URL, canonical URL, fetch timestamp, content hash and extracted text. The v0.1 pipeline does not fabricate findings; later phases must tie claims to verified spans.
- **Provider independence.** Search, extraction and LLM are three separate Protocols. Swapping Tavily for another search API touches one adapter.
- **Deterministic core.** Query planning, budgets, fetching, extraction and reporting work without an LLM. LLM adapters exist but are not yet called by the engine.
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
│ extract,fetcher,detectors/pii}.py · privacy/policy.py · reporting/      │
│ builder.py · (planned: identity/, verification/, remediation/)          │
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
│   └── blobs.py             content-addressed gzip blob store
├── content/
│   ├── canonical.py         URL canonicalisation, registrable domain
│   ├── fetcher.py           SafeFetcher: robots, throttling, redirects, limits
│   ├── extract.py           trafilatura + selectolax(lexbor) extraction
│   └── detectors/pii.py     email + international phone detection, redaction
├── providers/
│   ├── base.py              Protocols and DTOs
│   ├── errors.py            typed provider errors
│   ├── registry.py          provider infos, status matrix, factories
│   ├── search/{tavily,mock}.py
│   ├── extract/http.py      DirectHttpExtractor
│   └── llm/{openrouter,ollama}.py
├── privacy/
│   └── policy.py            scope matrix, raw-snapshot rules
├── engine/
│   ├── queries.py           deterministic query families per target kind
│   ├── budget.py            RunBudget (queries, pages, seconds)
│   └── runner.py            ResearchRunner: search -> fetch -> store -> report-ready state
└── reporting/
    ├── builder.py           ReportData + redaction decision
    ├── terminal.py          Rich report
    ├── markdown.py          Markdown report
    └── jsonfmt.py           report-v1 JSON
```

Planned modules (`identity/`, `verification/`, `remediation/`, browser/TinyFish extraction, claim extraction) are described in the [roadmap](roadmap.md) and are not present yet.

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
 ▼  for each planned query while budget allows
SearchProvider (Tavily)
 ├─ ProviderCallRow + QueryRow persisted
 ├─ provider error → failed query; auth/quota error → FAILED session
 ▼
SearchHit list → canonicalise URL → dedupe within session
 ▼  while page budget allows
ExtractionProvider (Direct HTTP)
 ├─ SafeFetcher: validate URL → resolve & check public IP → robots.txt →
 │  per-host delay → GET (redirects revalidated and robots-checked) →
 │  content-type allowlist → size limit
 ├─ extract_page: title/meta/readable text
 └─ failure/block recorded as SourceRow status (blocked_robots, blocked_policy,
    unsupported, fetch_failed, extraction_failed) — never bypassed
 ▼
sensitive detection on extracted text (emails, international phones)
 ├─ scope FULL: keep text as-is; store FindingRow(s) locally (restricted)
 └─ otherwise: redact spans, then store text with [REDACTED:<category>] markers
 ▼
BlobStore.put_text(stored_text) → SHA-256 digest; SourceRow text_hash
(raw HTML blob only if include_raw_snapshots AND full scope)
 ▼
finish: status completed | partial (limit/query errors) | failed; audit event;
summary + budget snapshot
 ▼
reports: build_report → terminal (local full view when full scope) /
Markdown & JSON (sensitive redacted unless --include-sensitive on full session)
```

## 5. Research engine and budgets

- **Query planning** (`engine/queries.py`): deterministic query families per target kind (`identity`, `professional`, `social`, `documents`, `news`, `contact`, `corporate_registry`, `business`, `regulatory`, `media`, `publications`). QUICK returns 4 queries, STANDARD 8, DEEP all generated queries. Contact-hunting additions for a person (`email`, `phone`, `address`, `contact`) are only generated in full sensitive scope.
- **Budgets** (`engine/budget.py`): per-run caps on queries, fetched pages and elapsed seconds, plus `max_results_per_query` and `max_expansion_rounds` carried in the config. Hitting a cap ends the run gracefully with status `partial` and `hit_limit: true`.
- **Deduplication:** canonical URLs (lower-case scheme/host, default port removal, fragment removal, tracking parameter removal, sorted query parameters) and content-addressed blobs. Near-duplicate content detection is planned.
- **Provider error handling:** typed errors (`auth`, `quota`, `rate_limited`, `transient`, `bad_response`, `not_configured`, `unsupported`). Auth/quota failures fail the session; other search errors mark the query failed and the session becomes `partial`. Automatic retry with backoff and circuit breaking are planned.
- **Not yet implemented:** lead expansion, concurrent fetching (current loop is sequential), LLM query suggestions, LLM claim extraction, retry policy, provider fallback chains, cost ledger/pricing caps, raw-snapshot retention cleanup.

## 6. Provider integration strategy

- Protocols in `providers/base.py`: `SearchProvider.search(query, max_results, options) -> SearchResponse`, `ExtractionProvider.extract(url) -> ExtractedDocument`, `LLMProvider.complete(messages, model, json_schema, temperature) -> LLMResponse`; each with `info` and `health_check()` and `aclose()`.
- `ProviderInfo` declares `kind`, whether an API key is required, environment variable names, default base URL, whether a model is required, and whether data leaves the machine to a third-party API (`external_egress`).
- `providers/registry.py` maps built-ins to status (`ready`, `disabled`, `missing_key`, `missing_model`) and builds adapters from non-secret config plus `SecretStore`.
- All HTTP adapters accept an injected `httpx.AsyncBaseTransport`, which is how tests run without network access.
- **Implemented:** Tavily search, direct HTTP extraction, OpenRouter chat completions (structured output support), Ollama chat (local) with health/status handling, mock search for tests. **Planned:** TinyFish extraction (after verifying its current API), additional search APIs, Playwright extraction extra. LLM adapters are not yet invoked by the research runner.
- See [providers.md](providers.md) for details and how to add an adapter.

## 7. Sensitive-data handling

- `privacy/policy.py` is the single source of truth for the scope matrix and raw-snapshot rule; `ResearchRunner` and `reporting/builder.py` both call it.
- **Consent record:** `consent_records` stores `sensitive_discovery` (explicit yes/no), resolved `scope` (`none`, `professional_only`, `full`), `external_llm_sensitive` (false; reserved for future LLM integration), `jurisdiction`, `policy_profile` (`strict`), timestamp. An audit event records session start and finish.
- **Before storage:** detection always runs. Unless scope is `full`, detected spans are redacted in the text that is hashed and stored. Raw HTML is only stored when scope is `full` and `reporting.include_raw_snapshots` is true (off by default).
- **Findings:** in full scope, each detection becomes a `FindingRow` with category `sensitive_personal`, sensitivity `restricted`, exact character span, confidence 1.0 and verification `directly_supported`. In limited/no scope no finding rows are stored; the redaction count is kept on the source row and summary.
- **Reports:** builder forces redaction for every non-full session, even if `include_sensitive=True` is requested. Terminal local view for full scope shows the full values; Markdown/JSON exports redact unless the user explicitly passes `--include-sensitive`.
- **v0.1 detectors:** email regex and international phone numbers validated by `phonenumbers`. They are deliberately conservative; addresses and names are not detected yet and will be added with the broader classification work in Phase 4.
- **Credentials:** never collected as findings. Detection of credential-like content and dropping it with a content-free note is planned.
- **Limitations:** the extracted-text blob for a full-scope session contains the unredacted text (by design), and the SQLite database/blobs are not encrypted at rest. See [threat-model.md](threat-model.md).

## 8. Identity and verification (planned, Phase 4)

The design is fixed even though the code is not written yet:

- Keep **finding confidence** and **identity-link confidence** separate.
- Signals: hard anchors (handle, email, domain, company registration number), normalised names, affiliation, location, time overlap, cross-links, content similarity. Each signal must cite stored evidence.
- Levels: `confirmed` (only after user confirmation in a review queue), `strong_possible`, `weak_possible`, `insufficient_evidence`, `unrelated`. Name-only matches can never be strong.
- **Never auto-merge.** LLM may normalise attributes or suggest candidates, but deterministic scoring + explicit user confirmation control merges.
- Verification statuses: `directly_supported`, `corroborated`, `single_source`, `possible_match`, `unverified`, `conflicting`; contradictions are surfaced, not averaged.

## 9. Storage design

- **Locations:** `~/.config/osint-scraper/config.toml`; `~/.local/share/osint-scraper/{osint.sqlite3,blobs/,logs/,exports/}`. `OSINT_SCRAPER_HOME` overrides both under one directory.
- **SQLite:** WAL journal mode, foreign keys on, busy timeout 5000 ms; SQLAlchemy 2.0 ORM; schema version in `PRAGMA user_version`. v0.1 uses a small ordered migration runner (see [ADR 0003](adr/0003-local-sqlite-storage.md)) rather than Alembic.
- **Tables:**
  - `sessions` — target, purpose, relationship, depth, consent, resolved scope, jurisdiction, providers, status, config/budget snapshots, summary JSON, timestamps, error.
  - `consent_records` — per-session consent as described above.
  - `queries` — planned query text, family, status, result count, error, timestamps.
  - `sources` — URL, canonical URL, domain, title/metadata, status, HTTP status, error, extraction provider, content type, text/raw blob hashes, byte size, redaction count, fetched timestamp; unique per `(session_id, canonical_url)`.
  - `findings` — category, sensitivity, text, span offsets, confidence, verification status.
  - `leads`, `provider_calls`, `audit_events` — schema present for planned lead expansion, call/cost tracking and append-only audit.
- **Blobs:** SHA-256 of UTF-8 text as the digest, gzip-compressed, written atomically with `0600` in `0700` shard directories; reads verify the digest. Raw HTML snapshots are optional and only under full scope.
- **Deletion:** deleting a session cascades its rows (foreign keys) and removes blobs that are no longer referenced by any source. SQLite WAL checkpoint/VACUUM and exports cleanup are manual/planned; retention TTL cleanup is not implemented.
- **Permissions:** config, DB, logs, blobs and exports are `0600`; app dirs `0700`.
- **Not encrypted at rest:** rely on full-disk encryption; optional SQLCipher is a later enhancement.

## 10. Reporting design

- `reporting/builder.py` assembles `ReportData` from storage and applies the redaction policy once. `terminal.py`, `markdown.py` and `jsonfmt.py` only render what the builder provides.
- **Terminal:** Rich tables for session metadata, summary metrics, queries, sources with status/domain/title/URL and redaction counts, and sensitive findings (full values only in permitted local view).
- **Markdown:** session table, summary, queries, sources, sensitive findings (with a redaction notice where applicable), notes and limitations; table cells escape `|` and collapse newlines.
- **JSON:** `schema_version: "report-v1"`, tool version, generated timestamp, `include_sensitive`, session (including summary and budget snapshot), consent, queries, sources with hashes/statuses, findings with redaction flags. Stable IDs allow downstream tooling.
- Reports state that coverage is limited to examined sources, list blocked/failed sources, and do not claim completeness. Evidence-archive ZIP manifests, remediation sections and coverage-gap statistics are planned.

## 11. Remediation (planned, Phase 5)

Designed but not implemented: an exposure register derived from personal findings; status lifecycle `identified → draft_ready → submitted → acknowledged → recheck_due → verified_removed | still_public | cannot_verify`; GDPR/POPIA request templates; draft-only removal requests (no automated sending); a `recheck` command that refetches under the same policy and compares hashes. “Removed” is never inferred from submission.

## 12. Security summary

See [threat-model.md](threat-model.md). Implemented protections include: secret redaction in logs, env-first keyring with read timeouts, `0700`/`0600` permissions, SSRF/IP guard with redirect revalidation, robots.txt enforcement, response size and content-type limits, per-host delays, no shell execution of fetched content, no LLM tool access, parameterised SQLAlchemy queries, typed errors, and atomic writes for exports/config/blobs. Known limitations (DNS rebinding TOCTOU, local DB unencrypted, PII detector recall, no dependency scanning beyond review) are listed there.

## 13. Dependencies

Runtime: `typer`, `rich`, `pydantic`, `httpx`, `sqlalchemy`, `platformdirs`, `keyring`, `tomlkit`, `trafilatura`, `selectolax` (lexbor), `protego`, `tldextract`, `phonenumbers`.

Dev: `pytest`, `pytest-asyncio`, `hypothesis`, `ruff`, `mypy`.

Optional/planned: `playwright` (browser extra), `pip-audit`, Jinja2 report templates, optional NLP extras for entity/PII detection.

No dependency is a commercial API SDK; all provider access is plain HTTP through `httpx`.
