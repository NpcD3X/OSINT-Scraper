# Configuration

OSINT-Scraper reads TOML configuration from:

- `~/.config/osint-scraper/config.toml` by default (Linux XDG), and
- `$OSINT_SCRAPER_HOME/config/config.toml` when `OSINT_SCRAPER_HOME` is set.

Data (SQLite database, evidence blobs, logs, exports) lives in `~/.local/share/osint-scraper/` or `$OSINT_SCRAPER_HOME/data/`.

The file is written atomically with `0600` permissions; its directory uses `0700`. If the file does not exist, built-in defaults are used. Use `osint-scraper config show` to see the effective configuration and `osint-scraper config path` for locations. Many settings are changed with commands (`providers set-model`, `providers enable/disable`), which create or update `config.toml` for you.

**API keys are never stored in `config.toml`.** Use environment variables or the OS keyring (`osint-scraper providers set-key <name>`).

## Default configuration

The defaults are equivalent to this file:

```toml
config_version = 1

[providers.tavily]
enabled = true
base_url = "https://api.tavily.com"

[providers.tinysearch]
enabled = true
base_url = "https://api.search.tinyfish.ai"

[providers.http]
enabled = true

[providers.tinyfetch]
enabled = true
base_url = "https://api.fetch.tinyfish.ai"

[providers.openrouter]
enabled = true
base_url = "https://openrouter.ai/api/v1"

[providers.ollama]
enabled = true
base_url = "http://localhost:11434"

[providers.ollama.pricing]
per_call_usd = 0.0

[providers.http.pricing]
per_call_usd = 0.0

[budget]
# Optional cost caps; enforced against user-configured provider pricing.
# monthly_usd = 20.0
# per_run_usd = 2.0

[llm]
# Claim extraction limits (LLM-assisted or deterministic no-LLM mode).
max_input_chars = 12000
max_claims_per_page = 25

[identity]
# Deterministic identity-link proposal thresholds and signal weights.
strong_threshold = 0.65
weak_threshold = 0.35
weight_same_domain = 0.25
weight_same_author = 0.15
weight_author_is_target = 0.6
weight_target_domain_anchor = 0.8
weight_handle_in_urls = 0.6
weight_context_match = 0.2
weight_title_mention = 0.1

[research]
concurrency = 4
search_fallback = []
# Only used by the TinyFetch extraction fallback (when TinyFetch is ready); set 0 to
# fall back for every allowed direct page, or very large to effectively disable fallback.
extraction_fallback_min_chars = 200
# Near-duplicate pages (SimHash similarity; 0 disables) and minimum text length to compare.
near_duplicate_threshold = 0.92
near_duplicate_min_chars = 200
# Bounded lead expansion: at most this many unused leads become follow-up queries per
# expansion round (0 disables lead discovery/expansion). Round count comes from the preset's
# max_expansion_rounds below.
max_expansion_queries_per_round = 5

[research.lead_caps]
# Per-source lead-discovery caps (number of new leads stored per source per run).
# Set any kind to 0 to stop discovering that kind; max_per_source caps all kinds combined.
max_per_source = 20
domain = 4
handle = 4
organisation = 4
email = 3
phone = 3

[research.retry]
max_attempts = 3
base_delay_seconds = 1.0
max_delay_seconds = 30.0
jitter = 0.25
circuit_failure_threshold = 5
circuit_cooldown_seconds = 60.0

# max_expansion_rounds and max_results_per_query live in each depth preset.

[research.http]
timeout_seconds = 15.0
max_response_bytes = 5000000
max_redirects = 5
per_host_delay_seconds = 1.0
user_agent = "OSINT-Scraper/0.1.0 (+https://github.com/NpcD3X/OSINT-Scraper)"
respect_robots = true

[research.depth_presets.quick]
max_queries = 10
max_pages = 25
max_seconds = 300
max_expansion_rounds = 0
max_results_per_query = 5

[research.depth_presets.standard]
max_queries = 40
max_pages = 100
max_seconds = 900
max_expansion_rounds = 1
max_results_per_query = 5

[research.depth_presets.deep]
max_queries = 120
max_pages = 300
max_seconds = 1800
max_expansion_rounds = 3
max_results_per_query = 10

[reporting]
redact_sensitive_exports = true
include_raw_snapshots = false
snapshot_ttl_days = 30
```

## Provider settings

| Field | Meaning |
| --- | --- |
| `providers.<name>.enabled` | Whether the provider may be used. `providers enable/disable` edits this. |
| `providers.<name>.model` | Required for LLM providers (`openrouter`, `ollama`). Set with `providers set-model`. |
| `providers.<name>.base_url` | Override the API base URL (proxies, local servers, compatible APIs). |
| `providers.<name>.options` | Free-form dictionary passed to an adapter. Tavily forwards `topic`, `days`, `include_domains`, `exclude_domains` and accepts `timeout_seconds`. |
| `providers.<name>.pricing` | Optional local cost-estimation rates (`per_call_usd`, `per_unit_usd`, `input_per_million_usd`, `output_per_million_usd`). No vendor prices are hardcoded. |

## LLM settings

`[llm]` controls optional LLM claim extraction (`--llm-provider openrouter|ollama` or the guided LLM menu). It has no effect on deterministic-only runs.

| Field | Default | Meaning |
| --- | --- | --- |
| `llm.max_input_chars` | `12000` | Maximum characters of stored page text shown to the LLM per page. Text beyond this limit is not extracted as claims. Must be between 500 and 500,000. |
| `llm.max_claims_per_page` | `25` | Maximum verified claims kept per page; extra verified claims are rejected and counted. Must be between 1 and 200. |

LLM providers additionally require `providers.<name>.model` (set with `providers set-model`). LLM calls are opt-in per run; configuring a model does not send anything to a provider until you pass `--llm-provider` or select one in the guided flow. Token usage is recorded on `provider_calls` rows when the provider reports it. `llm.max_claims_per_page` also caps deterministic rule-based claims in no-LLM mode.

## Identity settings

`[identity]` controls the deterministic identity-link proposals computed after extraction. Links are stored as `proposed`; thresholds only decide which pairs are worth showing in the review queue, never an automatic merge. Require `weak_threshold <= strong_threshold`.

| Field | Default | Meaning |
| --- | --- | --- |
| `strong_threshold` | `0.65` | Score at/above which a proposal is `strong_possible`. |
| `weak_threshold` | `0.35` | Score at/above which a proposal is `weak_possible`; below this no link is stored. |
| `weight_same_domain` | `0.25` | Same registrable publisher domain (weak contextual hint). |
| `weight_same_author` | `0.15` | Matching non-target byline across both sources. |
| `weight_author_is_target` | `0.60` | Matching byline that equals/contains the target name. |
| `weight_target_domain_anchor` | `0.80` | Both sources on the target's domain (domain/email targets). |
| `weight_handle_in_urls` | `0.60` | Target username appears in both URL paths (username targets). |
| `weight_context_match` | `0.20` | Target `--context` terms appear on both pages. |
| `weight_title_mention` | `0.10` | Target name appears in both titles (deliberately tiny; name-only matches stay below threshold). |

Signal weights are summed and capped at 1.0; the score, level and signal details are stored with each link. A pair whose only signals are `same_domain` + `title_mention` (e.g. two different pages on the same publisher site that both mention the target name) is intentionally **not** stored as a proposal — a link needs at least one signal beyond those two. Confirming/rejecting via `identity confirm|reject` is the only way links change state.

## Research settings, concurrency, retries and fallback

- `research.depth_presets.<quick|standard|deep>` control the per-run work budget. `max_queries` and `max_pages` cap work; `max_seconds` caps elapsed wall-clock time; `max_results_per_query` caps hits taken per search query; `max_expansion_rounds` bounds lead-expansion rounds after the initial round (QUICK 0, STANDARD 1, DEEP 3; set 0 to disable expansion for that preset).
- `research.max_expansion_queries_per_round` (default 5, range 0–50): maximum unused (`new`) leads turned into expansion queries per round. Leads from the final allowed round are stored as `new` but not expanded; leftover `new` leads remain eligible in later rounds. Set 0 to disable lead discovery/expansion regardless of preset. Combined with `max_expansion_rounds`, the global query/page/time/cost budgets and query dedupe, this bounds expansion: each expansion query consumes `max_queries` and each hit consumes `max_pages`; if budget blocks a possible next round the status becomes `partial`. Expansion scheduling writes count-only `lead_expansion_round` audit events; summary/coverage fields `leads_discovered`, `leads_used`, `expansion_queries_run` and `expansion_rounds_run` report activity. Lead kinds: public `domain`, `handle`, `organisation`; `email`/`phone` only in full sensitive scope and redacted from default exports. See [ADR 0009](adr/0009-lead-expansion.md).
- `research.lead_caps` sets how many leads are discovered from each source, per kind (`domain`, `handle`, `organisation`, `email`, `phone`) and in total (`max_per_source`). Defaults: domain 4, handle 4, organisation 4, email 3, phone 3, total 20 (the sum of the default per-kind maxima, so no kind starves the others). Ranges 0–50 per kind, 0–100 total; setting a kind or the total to 0 disables that discovery. Caps apply before leads are persisted; text-derived kinds are considered first (domains, then handles, email/phone in full scope), then claim-derived organisations, with the total cap spanning all kinds. Dismissed leads are skipped by expansion; unseen `new` leads can be dismissed/restored after a run with `sessions dismiss-lead` / `sessions restore-lead` (stored with `reason` and `reviewed_at`, audit events `lead_dismissed` / `lead_restored`). There is no in-run review pause and no command to resume expansion of reviewed leads yet.
- `research.concurrency` (default `4`, range 1–32) bounds how many page-extraction/claim tasks run at once. Same-host requests are still serialized by the fetcher's per-host delay lock; different hosts can be fetched in parallel.
- `research.search_fallback` is an ordered list of extra search provider names tried when the primary search provider fails (after its own retries, or immediately for non-retryable errors/circuit-open). Live search adapters are `tinysearch` and `tavily`; provider order lists TinySearch first, so when both keys are configured the default "first ready" primary is TinySearch (TinyFish's free plan has a much larger allowance than Tavily's ~1,000 credits, with some latency trade-off). For example `search_fallback = ["tavily"]` makes Tavily the fallback after TinySearch; pass `--search-provider tavily` to force Tavily primary. The CLI builds/closes enabled fallback providers and records the successful provider on each query.
- `research.extraction_fallback_min_chars` (default 200, range 0–100000): when a TinyFish key is configured and `providers.tinyfetch` is enabled, the extraction router uses TinyFetch as a fallback only if the direct HTTP fetch was policy-allowed and returned unsupported/empty/thin text below this many characters. Blocked robots/SSRF/policy or HTTP-error primary results never fall back. Set very high to effectively disable the fallback without removing the key; set 0 to allow fallback for every policy-allowed direct page whose primary result was short (including empty).
- `research.retry` controls provider-call resilience (search and LLM calls):
  - `max_attempts` (default 3, 1–10): total attempts including the first. Set to 1 to disable retries.
  - `base_delay_seconds` (default 1.0) and `max_delay_seconds` (default 30.0): exponential backoff `base * 2^(attempt-1)`, capped.
  - `jitter` (default 0.25, fraction 0–1): each delay is multiplied by a random factor in `[1 - jitter, 1 + jitter]`.
  - If the provider sends a `Retry-After` header (seconds or HTTP-date), the larger of backoff and `Retry-After` is used (still capped at `max_delay_seconds`).
  - Only `rate_limited` and `transient` provider errors are retried. Auth, quota, bad-response, policy and configuration errors are not retried. Quota includes OpenRouter HTTP 402.
  - `circuit_failure_threshold` (default 5) consecutive retryable failures open a per-provider circuit for that run; while open, calls fail fast without contacting the provider. After `circuit_cooldown_seconds` (default 60), one half-open trial is allowed; success closes the circuit, failure reopens it.
  - Every failed attempt is logged as a failed `provider_calls` row; successful calls log `ok` with latency, units and estimated cost. A later fallback search provider success updates the query's `provider`.
- `research.near_duplicate_threshold` (default `0.92`, range 0–1; `0` disables) and `research.near_duplicate_min_chars` (default `200`): after extraction, a 64-bit SimHash fingerprint of the readable text is compared with earlier extracted pages in the same run. At or above the threshold (and at/above the minimum length), the page is stored with source status `duplicate` and skipped for sensitive findings, remediation items and claims; evidence text is still stored redacted per scope. Duplicates are heuristic and may catch boilerplate-only variants or miss heavily rewritten copies. `sources_duplicate` is reported in the summary/coverage.
- `research.http.*` applies to every direct page fetch and to `robots.txt` requests. Lowering `max_response_bytes` protects memory; `per_host_delay_seconds` is a politeness floor (a larger `Crawl-delay` from `robots.txt` wins). `respect_robots` exists for development/tests only and is not exposed as a CLI bypass flag.
- When a query/page/time/cost cap is reached the run ends as `partial`; whatever was collected is kept and reported.

## Cost ledger and budget caps

`budget.per_run_usd` and `budget.monthly_usd` are optional user-side ceilings. There is no hardcoded budget. The local ledger multiplies **user-configured** pricing from `[providers.<name>.pricing]`; prices are intentionally not baked into the tool because they change.

Pricing fields:

| Field | Applies to | Meaning |
| --- | --- | --- |
| `per_call_usd` | search, extraction (TinyFetch), LLM | Fixed cost per successful call. |
| `per_unit_usd` | search, extraction (TinyFetch), LLM | Cost per reported unit: returned hits for search; `1` per extracted URL for TinyFetch (so `per_unit_usd` behaves per-call); total tokens for an LLM when token-specific rates are not usable. |
| `input_per_million_usd` | LLM | Cost per million input/prompt tokens (needs `output_per_million_usd` and prompt/completion token counts). |
| `output_per_million_usd` | LLM | Cost per million output/completion tokens. |

Example (replace illustrative numbers with your provider's current prices):

```toml
[budget]
per_run_usd = 2.0
monthly_usd = 20.0

[providers.tavily.pricing]
per_call_usd = 0.005          # example only
# per_unit_usd = 0.0

[providers.tinysearch.pricing]
per_call_usd = 0.0            # example: TinyFish free-plan allowance (set your own rate)
# per_unit_usd = 0.0

[providers.tinyfetch.pricing]
per_call_usd = 0.0            # example: TinyFish free-plan allowance (set your own rate)
# per_unit_usd = 0.0

[providers.openrouter.pricing]
input_per_million_usd = 0.50  # example only
output_per_million_usd = 1.50 # example only
# per_call_usd = 0.0
# per_unit_usd = 0.000001     # flat per-token fallback
```

`per_call_usd = 0.0` is a valid user choice when you rely on TinyFish's free Hobby allowance; it is not a vendor price baked into the tool. If you are on a paid plan, set a non-zero rate (or leave it unset and accept cost-unknown warnings for TinyFetch).

How caps behave:

- `monthly_usd` is checked against the sum of `provider_calls.cost_usd` for the current UTC calendar month (all sessions). The effective per-run cap is `min(per_run_usd, monthly_usd - spent_this_month)` (or whichever single cap is set). If the monthly cap is already exhausted, no search queries are scheduled and the session is recorded as `partial`.
- Caps are **soft at the call boundary**: once recorded known spend reaches the cap, no new search queries are scheduled and LLM extraction is skipped for remaining pages (`llm_skipped_budget`). Because pages run concurrently, calls already in flight can take recorded spend slightly above the cap.
- If a cap is configured but pricing is missing/insufficient for a provider that will be used — active search providers, the selected LLM (if any), or a ready `tinyfetch` extraction fallback — its calls are recorded with `cost_usd = null` and counted in `cost_unknown_calls`; the summary and report print a **cost warning** explaining that the cap cannot stop those calls. The TinyFetch warning suggests `[providers.tinyfetch.pricing] per_call_usd = 0.0` if you rely on the free allowance. `per_call_usd = 0.0` counts as configured (used for local Ollama and direct HTTP by default).
- Provider pricing is not enforced by providers; it is local estimation. Always verify actual charges with your provider.
- The ledger covers search (TinySearch/Tavily), LLM and TinyFetch extraction-fallback calls. Successful TinyFetch calls record `units = 1` and cost from `[providers.tinyfetch.pricing]` (`per_call_usd` and/or `per_unit_usd`) in `provider_calls` (`kind = "extraction"`). Every failed TinyFetch attempt (including retries) is also logged in `provider_calls` with `status = "failed"`, attempt number, latency and error, and `cost_usd = null`; TinyFish only counts billed units for successful calls. The pre-run cost warning can now name TinyFetch because the extraction router exposes its fallback provider name, but it cannot know in advance whether any page will need the fallback; a successful TinyFetch call with missing pricing still increments `cost_unknown_calls` (configure TinyFish pricing if you want caps to cover it). In-flight TinyFetch calls are not cancelled mid-call when the cap is reached.
- `llm_skipped_budget`, `cost_usd`, `max_cost_usd`, `cost_unknown_calls`, `cost_limit_reached` and `cost_warnings` appear in the session summary (terminal, Markdown notes and JSON); lead-expansion rounds consume the same cost ledger/budget like any other search query.
- TinyFish note: the free Hobby allowance is generous for TinySearch/TinyFetch but requests have higher latency (~3–5s per search observed); TinySearch and TinyFetch share one `TINYFISH_API_KEY`.

## Reporting and retention settings

- `reporting.redact_sensitive_exports = true` (default): Markdown/JSON exports redact sensitive findings unless the user explicitly passes `--include-sensitive` for a full-scope session. The setting documents the default; the CLI flag is the per-export opt-in.
- `reporting.include_raw_snapshots = false` (default): raw HTML is never persisted unless this is `true` **and** the session has full sensitive scope.
- `reporting.snapshot_ttl_days` (default `30`, range 0–3650): raw HTML snapshot retention. At the end of each research run (and via `sessions prune-snapshots [--days N] [--dry-run]`), sources whose `fetched_at`/`created_at` is older than this many days have `raw_hash` cleared; raw blobs are deleted only when no source still references them, and a `raw_snapshots_pruned` audit event is written. Extracted-text blobs are never pruned by this TTL. `0` disables pruning; `sessions delete` remains the way to remove a whole session.

## Environment variables

| Variable | Purpose |
| --- | --- |
| `OSINT_SCRAPER_HOME` | Keep config and data under one directory (portable mode, tests). |
| `TAVILY_API_KEY` / `OSINT_SCRAPER_TAVILY_API_KEY` | Tavily search API key. |
| `TINYFISH_API_KEY` / `OSINT_SCRAPER_TINYFISH_API_KEY` | TinyFish API key shared by TinySearch (`tinysearch`) and TinyFetch (`tinyfetch`). |
| `OPENROUTER_API_KEY` / `OSINT_SCRAPER_OPENROUTER_API_KEY` | OpenRouter API key (external LLM claim extraction). |
| `OLLAMA_HOST` | Not read by OSINT-Scraper; configure `providers.ollama.base_url` instead (default `http://localhost:11434`). |
| `OSINT_SCRAPER_<PROVIDER>_API_KEY` | Generic convention for future providers. |

Environment variables take precedence over keyring entries. `.env.example` lists the variables; the app does **not** auto-load `.env` files, so export them in your shell or use a process manager. Never commit real keys.

## Validation and errors

- Unknown keys or invalid values cause a clear `ConfigError` telling you which file failed; the CLI exits with code 1.
- Partial provider settings are merged over defaults, so adding only `[providers.tavily] enabled = false` does not drop the other providers.
- `None` values are omitted when the config is saved.
