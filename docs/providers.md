# Providers

OSINT-Scraper separates three capabilities. A provider implements one of them; the engine never depends on a vendor SDK.

| Kind | Protocol | Built-ins (v0.1.0) | Planned |
| --- | --- | --- | --- |
| Search | `SearchProvider.search(query, max_results, options)` | **Tavily** (live), mock (tests only) | Additional compatible web-search APIs |
| Extraction | `ExtractionProvider.extract(url)` | **Direct HTTP** (policy-bound fetch + readability) | **TinyFish** (after verifying current API), optional Playwright extra |
| LLM | `LLMProvider.complete(messages, model, json_schema, temperature)` | **OpenRouter**, **Ollama** (local) | Additional compatible providers |

LLM providers are now wired into the research pipeline for **optional** claim extraction. They are selected per run with `--llm-provider <name>` (or the guided LLM menu); without one, the pipeline runs deterministic-only and produces no LLM claims. Nothing is sent to an LLM unless it is selected for that run.

## Built-in provider reference

### Tavily — search

- **Kind:** search. **Egress:** external API (queries and API key go to Tavily).
- **Key:** `TAVILY_API_KEY` or `OSINT_SCRAPER_TAVILY_API_KEY`, or keyring via `providers set-key tavily`.
- **Endpoint:** `POST https://api.tavily.com/search` with `api_key`, `query`, `max_results`, `search_depth` (`basic` by default), `include_answer: false`, `include_raw_content: false`. Extra options `topic`, `days`, `include_domains`, `exclude_domains` are forwarded if set in `providers.tavily.options`.
- **Status:** if the key is missing the provider is `missing_key`; otherwise `ready`.
- **`providers test tavily`** performs one minimal basic search and therefore may consume one Tavily credit.
- **Errors:** HTTP 401/403 → auth, 429 → rate limit, 5xx/408 → transient, other 4xx → rejected request. Error messages never include the key.

### Direct HTTP — extraction

- **Kind:** extraction. **Egress:** none beyond fetching the target page itself; no API key.
- **Behaviour:** uses `SafeFetcher` (URL validation, public-IP-only SSRF guard with redirect re-validation, robots.txt, per-host delay, content-type allowlist `text/html`, `application/xhtml+xml`, `text/plain`, max response size, timeouts, bounded redirects) followed by readability extraction with `trafilatura` and `selectolax` (lexbor) for metadata and body fallback.
- **Output:** title, readable text, author, published date, site name, description, status code, content type, optional raw HTML. Raw HTML is only persisted under full sensitive scope when `reporting.include_raw_snapshots = true`.
- **Blocked/failed outcomes** are recorded per source as `blocked_robots`, `blocked_policy`, `unsupported`, `fetch_failed` or `extraction_failed`. They are never retried through a less restrictive path.

### OpenRouter — LLM

- **Kind:** LLM, used for optional evidence-quoted claim extraction when `--llm-provider openrouter` is selected. **Egress:** external API (research target context, page text and prompts go to OpenRouter and the selected model provider). `ProviderInfo.external_egress` is `true`.
- **Key:** `OPENROUTER_API_KEY` or `OSINT_SCRAPER_OPENROUTER_API_KEY`, or keyring.
- **Model:** required. Set with `providers set-model openrouter <model>` (config field `providers.openrouter.model`).
- **Endpoint:** `POST {base_url}/chat/completions` (default base `https://openrouter.ai/api/v1`), OpenAI-compatible messages, optional `response_format` JSON schema when `json_schema` is supplied, `temperature` default 0.0. The key is sent as `Authorization: Bearer ...`.
- **Health check:** `GET {base_url}/key` (does not spend tokens).
- **Usage:** token counts from the response are persisted as `provider_calls.units` (total tokens) with latency; pricing/cost caps are not yet computed.
- **Sensitive egress:** in a full-scope session, **all** pages are **skipped** for OpenRouter unless the user granted `--external-ai-sensitive-consent` (or answered yes in the guided flow) for that session. Outside full scope the stored text is already redacted before it can be sent.

### Ollama — local LLM

- **Kind:** LLM, used for optional evidence-quoted claim extraction when `--llm-provider ollama` is selected. **Egress:** local by default (`http://localhost:11434`); if you point `base_url` at a remote host, prompts leave the machine and that risk is yours to manage. No API key.
- **Model:** required. Set with `providers set-model ollama <model>`.
- **Endpoint:** `POST {base_url}/api/chat`, `stream: false`, `options.temperature`; JSON schema is passed as the `format` field.
- **Health check:** `GET {base_url}/api/tags`, and verifies the configured model is installed when one is set.
- **Sensitive handling:** local providers are not blocked by the external-LLM egress rule, because text stays on the machine. The session's consent scope still governs what is stored and reported.
- **Usage:** prompt/eval token counts are persisted as `provider_calls.units` when reported.

### LLM claim extraction contract

The claim prompt, JSON schema, parser and verifier live in `extraction/claims.py` (see [ADR 0004](adr/0004-llm-claim-verification.md)). In short:

- Page text is marked as untrusted data; the model has no tools; only JSON matching a strict schema is requested.
- Each claimed fact must include a verbatim `quote`; the claim is stored only if the quote is an exact substring of the text the model was shown. The span is computed from the stored text. Rejected claims are counted (`claims_rejected`).
- Claim categories exclude `sensitive_personal`; sensitive personal data is handled by detectors under the consent scope.
- Provider errors and invalid payloads are recorded (counted in `llm_errors`, logged in `provider_calls`) and never abort the research run.
- Limits: `llm.max_input_chars` (default 12,000 characters per page; text beyond that is not shown to the model) and `llm.max_claims_per_page` (default 25).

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

## TinyFish (planned)

The original brief lists TinyFish as an extraction provider "subject to available API functionality". No TinyFish adapter is implemented yet. Before adding one:

1. Verify the current official API, auth scheme and response format from its documentation.
2. Implement it under `providers/extract/tinyfish.py` with the same safety requirements: no bypass of robots.txt/policy blocks, bounded size/time, no credential logging, injected HTTP transport for tests.
3. Route to it only as a fallback when direct extraction yields little content and the page is permitted; **never** use it to fetch a URL that direct HTTP blocked for policy reasons.
4. Apply the same external-LLM-style egress disclosure and consent gating if page text is sent to TinyFish as a third-party service; record `external_egress = true` and document what data is sent.
5. Add tests with mock transports and document egress/cost in this file.

## Adding an adapter

1. Add a module under the matching `providers/<kind>/` package.
2. Define `info = ProviderInfo(...)` describing key requirements, env var names, default base URL, model requirement and egress.
3. Implement the Protocol methods (`search`/`extract`/`complete`, `health_check`, `aclose`). Accept `transport: httpx.AsyncBaseTransport | None` (and/or `client`) for tests. Map HTTP failures to the typed errors in `providers/errors.py`; never include secrets or full response bodies in error messages.
4. Register the provider in `providers/registry.py` (`provider_infos`, `build_*_provider`) and add non-secret defaults to `config/settings.py` if needed.
5. Add tests using `httpx.MockTransport` and update this document. Do not describe an adapter as working until its tests pass; mark unverified APIs as planned.

## Provider independence rules

- No commercial API is mandatory. Without a search key the tool still installs, diagnoses, stores, reports and runs tests; live research needs at least one configured search provider (Tavily today).
- Search, extraction and LLM stay decoupled: a research run only needs a search provider and an extraction provider. Running with no LLM is the default; LLMs are opt-in per run.
- When more adapters exist, routing/failover must never route a policy-blocked URL through another provider.
- LLM output is never treated as an authority: only claims with verified exact quotes are stored, with `extraction_method` and verification status recorded.
