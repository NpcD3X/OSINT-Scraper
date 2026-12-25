# Providers

OSINT-Scraper separates three capabilities. A provider implements one of them; the engine never depends on a vendor SDK.

| Kind | Protocol | Built-ins (v0.1.0) | Planned |
| --- | --- | --- | --- |
| Search | `SearchProvider.search(query, max_results, options)` | **Tavily**, **TinySearch (TinyFish)**, mock (tests only) | Additional compatible web-search APIs, persistent search-result cache |
| Extraction | `ExtractionProvider.extract(url)` | **Direct HTTP** (policy-bound fetch + readability), **TinyFetch (TinyFish)** fallback | Optional Playwright extra, screenshot capture |
| LLM | `LLMProvider.complete(messages, model, json_schema, temperature)` | **OpenRouter**, **Ollama** (local) | Additional compatible providers |

TinySearch and TinyFetch are two separate TinyFish products sharing one TinyFish API key. Both are implemented against TinyFish's documented APIs (retrieved 2026-12-25), covered by mock-transport tests, and were validated live on 2026-12-25 (TinySearch query results and TinyFetch extraction of `example.com` succeeded). TinyFish's free plan has a generous allowance for search/fetch compared with Tavily's ~1,000 credits, with somewhat higher query latency (~3–5s observed); TinySearch is therefore listed first and is the default "first ready" search provider when both keys are configured.

LLM providers are now wired into the research pipeline for **optional** claim extraction. They are selected per run with `--llm-provider <name>` (or the guided LLM menu); without one, the pipeline runs deterministic-only and produces no LLM claims. Nothing is sent to an LLM unless it is selected for that run.

## Built-in provider reference

### Tavily — search

- **Kind:** search. **Egress:** external API (queries and API key go to Tavily).
- **Key:** `TAVILY_API_KEY` or `OSINT_SCRAPER_TAVILY_API_KEY`, or keyring via `providers set-key tavily`.
- **Endpoint:** `POST https://api.tavily.com/search` with `Authorization: Bearer <key>` header and JSON body `query`, `max_results`, `search_depth` (`basic` by default), `include_answer: false`, `include_raw_content: false`. Extra options `topic`, `days`, `include_domains`, `exclude_domains` are forwarded if set in `providers.tavily.options`.
- **Status:** if the key is missing the provider is `missing_key`; otherwise `ready`.
- **`providers test tavily`** performs one minimal basic search and therefore may consume one Tavily credit.
- **Errors:** HTTP 401/403 → auth, 432/433 → key/plan or pay-as-you-go usage limit exceeded (quota, not retried), 429/434 → rate limit or flex-tier capacity (retried), 5xx/408 → transient, other 4xx → rejected request. Error messages never include the key.

### TinySearch (TinyFish) — search

- **Kind:** search. **Egress:** external API (queries and API key go to TinyFish). Free on the Hobby plan up to a daily allowance; beyond it requests return 429.
- **Key:** `TINYFISH_API_KEY` or `OSINT_SCRAPER_TINYFISH_API_KEY`, or keyring via `providers set-key tinysearch` (also stored under the shared `tinyfish` keyring entry used by TinyFetch). `providers set-key` for either product sets the same shared key.
- **Endpoint:** `GET https://api.search.tinyfish.ai` (override `providers.tinysearch.base_url`) with `X-API-Key` header and query params `query`; optional `providers.tinysearch.options` keys `location`, `language`, `purpose`, `domain_type`, `page`, `recency_minutes`, `after_date`, `before_date`, `pub_year_min`, `pub_year_max`, `include_domains`/`exclude_domains` (lists are joined with commas). Results are returned as title/snippet/url/date; `max_results` slices the returned list.
- **Health check:** `providers test tinysearch` runs one minimal TinySearch request (may count toward your allowance).
- **Errors:** HTTP 401 → auth (not retried), 402/403 → quota/billing (not retried), 429 → rate limit/allowance (retried with `Retry-After`), 408/5xx → transient (retried), other 4xx → rejected request.
- **Fallback / default order:** TinySearch is listed before Tavily, so it is the default primary when its key is configured; set `research.search_fallback = ["tavily"]` to try Tavily when TinySearch fails, or pass `--search-provider tavily` to force Tavily primary. Search calls go through the runner's retry/backoff, circuit breaker, provider-call logging and user-priced cost ledger like Tavily.

### Direct HTTP — extraction

- **Kind:** extraction. **Egress:** none beyond fetching the target page itself; no API key.
- **Behaviour:** uses `SafeFetcher` (URL validation, public-IP-only SSRF guard with redirect re-validation, robots.txt, per-host delay, content-type allowlist `text/html`, `application/xhtml+xml`, `text/plain`, max response size, timeouts, bounded redirects) followed by readability extraction with `trafilatura` and `selectolax` (lexbor) for metadata and body fallback.
- **Output:** title, readable text, author, published date, site name, description, status code, content type, optional raw HTML. Raw HTML is only persisted under full sensitive scope when `reporting.include_raw_snapshots = true`.
- **Blocked/failed outcomes** are recorded per source as `blocked_robots`, `blocked_policy`, `unsupported`, `fetch_failed` or `extraction_failed`. They are never retried through a less restrictive path.

### TinyFetch (TinyFish) — extraction fallback

- **Kind:** extraction, used only as a fallback behind Direct HTTP through `HybridExtractor`. **Egress:** external API — the target URL and TinyFish API key are sent to TinyFish, which fetches/renders the page (including JS-heavy pages and PDFs) and returns markdown. `ProviderInfo.external_egress` is `true`.
- **Key:** `TINYFISH_API_KEY` or `OSINT_SCRAPER_TINYFISH_API_KEY`, or keyring via `providers set-key tinyfetch` (shared `tinyfish` keyring entry with TinySearch).
- **Endpoint:** `POST https://api.fetch.tinyfish.ai` (override `providers.tinyfetch.base_url`) with `X-API-Key`, JSON `{"urls": [url], "format": "markdown"}` plus optional `per_url_timeout_ms` from `providers.tinyfetch.options.per_url_timeout_ms`; client timeout defaults to 150 s (`options.timeout_seconds`). Per-URL failures arrive inside a 200 response as `errors[]` (e.g. `page_not_found`, `timeout`, `bot_blocked`, `empty_content`) and map to a failed fetch; no error body is logged.
- **When it is used:** only when a TinyFish key is configured and `providers.tinyfetch.enabled` is true (default), and the direct HTTP attempt (a) was allowed by URL/SSRF/robots policy AND (b) raised `FetchUnsupported`/`ExtractionError` or returned text shorter than `research.extraction_fallback_min_chars` (default 200 characters). Before calling TinyFetch the router re-checks URL validity, public DNS and robots.txt. **Robots-disallowed, private-address, policy-blocked or HTTP-error primary results never fall back.** If direct text was short but usable and TinyFetch fails, the short direct document is kept; otherwise the source is recorded as `fetch_failed`.
- **Health check:** `providers test tinyfetch` fetches `https://example.com` (may count toward your allowance).
- **Errors:** HTTP 401 → auth, 402/403 → quota/billing, 429 → rate limit/allowance, 408/5xx → transient, other 4xx → rejected request.
- **Observability, retries and cost:** fallback provider-level retryable errors (`ProviderTransientError`/`ProviderRateLimitedError`) are retried by `HybridExtractor` with the standard backoff/`Retry-After` and a per-extractor circuit breaker; non-retryable provider errors and per-URL fetch errors are not retried. Each successful TinyFetch extraction is logged in `provider_calls` (`kind = "extraction"`, `units = 1`, latency from TinyFish's `latency_ms` when present) and costed from `[providers.tinyfetch.pricing]` (`per_call_usd`/`per_unit_usd`) toward the local ledger/soft caps when pricing is configured. **Every failed TinyFetch attempt** (retryable retries exhausted or not, non-retryable provider errors and per-URL fetch errors) is reported through the router's per-run attempt sink and logged by the runner as a failed `provider_calls` row (`kind = "extraction"`, `error = "attempt N: <type>: <message>"`, latency, `cost_usd = null`); the source row still records `extraction_failed`/`fetch_failed`. A circuit-open rejection makes no provider call and is only reflected in the fallback failure on the source. The pre-run cost warning includes a ready `tinyfetch` fallback when `[providers.tinyfetch.pricing]` is missing (and suggests `per_call_usd = 0.0` for free-plan users), but cannot predict whether any page will actually need the fallback; if a successful TinyFetch call has no pricing configured, `cost_unknown_calls` increments. Usage is ultimately tracked in TinyFish's dashboard/allowance. Only `format=markdown` is requested (no raw HTML snapshot). TinyFetch is never invoked directly by the CLI research pipeline; Direct HTTP is always attempted first.
- **Fallback failure classification:** if direct extraction failed or was unsupported and the TinyFetch fallback returns no readable text, the source is recorded as `extraction_failed`; TinyFetch fetch errors (`page_not_found`, timeout, etc.) are recorded as `fetch_failed`. If direct extraction produced short but usable text, that text is kept when TinyFetch fails.

### OpenRouter — LLM

- **Kind:** LLM, used for optional evidence-quoted claim extraction when `--llm-provider openrouter` is selected. **Egress:** external API (research target context, page text and prompts go to OpenRouter and the selected model provider). `ProviderInfo.external_egress` is `true`.
- **Key:** `OPENROUTER_API_KEY` or `OSINT_SCRAPER_OPENROUTER_API_KEY`, or keyring.
- **Model:** required. Set with `providers set-model openrouter <model>` (config field `providers.openrouter.model`).
- **Endpoint:** `POST {base_url}/chat/completions` (default base `https://openrouter.ai/api/v1`), OpenAI-compatible messages, optional `response_format` JSON schema when `json_schema` is supplied, `temperature` default 0.0. The key is sent as `Authorization: Bearer ...`.
- **Health check:** `GET {base_url}/key` (does not spend tokens).
- **Usage and cost:** token counts from the response are persisted as `provider_calls.units` (total tokens) with latency. If you configure `[providers.openrouter.pricing]` (input/output per million tokens, or per-call/per-unit rates), estimated `cost_usd` is recorded and counted toward optional budget caps. No OpenRouter prices are hardcoded.
- **Error mapping:** 401/403 auth (not retried), 402 insufficient credits -> quota (not retried), 429 rate limit -> retried with backoff/`Retry-After`, 5xx/408 -> retried, other 4xx -> rejected (not retried).
- **Sensitive egress:** in a full-scope session, **all** pages are **skipped** for OpenRouter unless the user granted `--external-ai-sensitive-consent` (or answered yes in the guided flow) for that session. Outside full scope the stored text is already redacted before it can be sent.

### Ollama — local LLM

- **Kind:** LLM, used for optional evidence-quoted claim extraction when `--llm-provider ollama` is selected. **Egress:** local by default (`http://localhost:11434`); if you point `base_url` at a remote host, prompts leave the machine and that risk is yours to manage. No API key.
- **Model:** required. Set with `providers set-model ollama <model>`.
- **Endpoint:** `POST {base_url}/api/chat`, `stream: false`, `options.temperature`; JSON schema is passed as the `format` field.
- **Health check:** `GET {base_url}/api/tags`, and verifies the configured model is installed when one is set.
- **Sensitive handling:** local providers are not blocked by the external-LLM egress rule, because text stays on the machine. The session's consent scope still governs what is stored and reported.
- **Usage and cost:** prompt/eval token counts are persisted as `provider_calls.units` when reported. Default pricing is `per_call_usd = 0.0` (local); configure `[providers.ollama.pricing]` if you point it at a paid/remote host.

### LLM claim extraction contract

The claim prompt, JSON schema, parser and verifier live in `extraction/claims.py` (see [ADR 0004](adr/0004-llm-claim-verification.md)). In short:

- Page text is marked as untrusted data; the model has no tools; only JSON matching a strict schema is requested.
- Each claimed fact must include a verbatim `quote`; the claim is stored only if the quote is an exact substring of the text the model was shown. The span is computed from the stored text. Rejected claims are counted (`claims_rejected`).
- Claim categories exclude `sensitive_personal`; sensitive personal data is handled by detectors under the consent scope.
- Provider errors and invalid payloads are recorded (counted in `llm_errors`, logged in `provider_calls`) and never abort the research run.
- Limits: `llm.max_input_chars` (default 12,000 characters per page; text beyond that is not shown to the model) and `llm.max_claims_per_page` (default 25).

## Retries, circuit breaker and search fallback

Resilience is applied by the research runner around every search and LLM provider call, so adapters stay simple and every failed attempt is audited:

- **Retry:** only `rate_limited` and `transient` errors are retried, up to `research.retry.max_attempts` (default 3). Delays use exponential backoff with jitter and honour `Retry-After` headers (seconds or HTTP-date), capped by `max_delay_seconds`. Auth, quota, bad-response, policy and circuit-open errors are never retried.
- **Circuit breaker:** per provider, per run. After `circuit_failure_threshold` retryable failures the breaker opens; calls fail fast until `circuit_cooldown_seconds` elapse, then one half-open trial is allowed. Success closes the breaker; failure reopens it.
- **Audit:** every failed attempt is a failed `provider_calls` row (provider, kind, latency, error). A successful call is an `ok` row with latency, units and estimated cost. Circuit-open rejections make no provider call and are recorded on the query error.
- **Search fallback:** `research.search_fallback = ["name2", ...]` lists search providers tried when the primary fails (any `ProviderError`, including auth/quota/circuit-open). The successful provider is recorded on the query; fallbacks are built/closed by the CLI. Live search adapters are `tinysearch` (listed first/preferred default) and `tavily` (e.g. `search_fallback = ["tavily"]` with TinySearch primary); additional adapters can plug into the same chain. LLM calls do not fall back to another LLM provider in this version.
- **Costs:** each successful call's estimated cost is stored on `provider_calls.cost_usd` when pricing is configured; failed attempts have no cost. See [configuration.md](configuration.md#cost-ledger-and-budget-caps).

## Configuration and commands

```bash
osint-scraper providers list                    # status, detail, egress class
osint-scraper providers set-key tavily         # keyring, hidden prompt
osint-scraper providers set-model openrouter "vendor/model"
osint-scraper providers set-model ollama "llama3.2"
osint-scraper providers enable http
osint-scraper providers disable http
osint-scraper providers test http               # local readiness, no network
osint-scraper providers test tavily             # one minimal search (may cost credit)
osint-scraper providers test openrouter         # validates key via /key
osint-scraper providers test ollama             # checks /api/tags and model
```

Statuses reported by `providers list` / `doctor`: `ready`, `disabled`, `missing_key`, `missing_model`.

Key lookup order: environment variables first (`OSINT_SCRAPER_<NAME>_API_KEY`, then a vendor-specific name such as `TAVILY_API_KEY`), then OS keyring. Environment variables override keyring values. Keyring reads use a short timeout and degrade to "no keyring key" if the secret service does not respond.

## TinyFish integration notes

- Verified against `docs.tinyfish.ai` on 2026-12-25 (TinySearch search API and TinyFetch API). If TinyFish changes its API, update the adapters and their mock-transport tests together.
- Both adapters use `X-API-Key`; the key is never logged. Error messages contain only HTTP status or a TinyFish per-URL error code.
- TinyFish's docs state TinyFetch rejects private IPs/localhost/metadata endpoints; OSINT-Scraper additionally enforces its own public-IP, robots.txt and redirect policy on the direct attempt and re-checks URL/robots before fallback. The TinyFish fetch itself is performed from TinyFish's network, so OSINT-Scraper cannot re-validate TinyFish's redirect chain hop by hop; the service documents its own invalid-redirect rejection. Treat TinyFish as a trusted third-party processor for the URLs sent to it.
- TinyFetch fallback is not a way to bypass bot blocks or HTTP errors: direct `403`/`404`/network failures never trigger it, and policy blocks are final.
- TinyFetch fallback now retries retryable provider errors, logs both successful and failed attempts in `provider_calls`, costs successful calls when `[providers.tinyfetch.pricing]` is configured and is included in pre-run cost warnings when a cap is set without TinyFish pricing. TinySearch runs through the standard runner provider wrapper. Neither adapter sends API keys anywhere except the TinyFish `X-API-Key` header, and error messages never contain response bodies or keys.

## Adding an adapter

1. Add a module under the matching `providers/<kind>/` package.
2. Define `info = ProviderInfo(...)` describing key requirements, env var names, default base URL, model requirement and egress.
3. Implement the Protocol methods (`search`/`extract`/`complete`, `health_check`, `aclose`). Accept `transport: httpx.AsyncBaseTransport | None` (and/or `client`) for tests. Map HTTP failures to the typed errors in `providers/errors.py`; never include secrets or full response bodies in error messages.
4. Register the provider in `providers/registry.py` (`provider_infos`, `build_*_provider`) and add non-secret defaults to `config/settings.py` if needed.
5. Add tests using `httpx.MockTransport` and update this document. Do not describe an adapter as working until its tests pass; mark unverified APIs as planned.

## Provider independence rules

- No commercial API is mandatory. Without a search key the tool still installs, diagnoses, stores, reports and runs tests; live research needs at least one configured search provider (TinySearch or Tavily today).
- Search, extraction and LLM stay decoupled: a research run only needs a search provider and an extraction provider. Running with no LLM is the default; LLMs are opt-in per run.
- When more adapters exist, routing/failover must never route a policy-blocked URL through another provider.
- LLM output is never treated as an authority: only claims with verified exact quotes are stored, with `extraction_method` and verification status recorded.
