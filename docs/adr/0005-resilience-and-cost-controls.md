# ADR 0005 — Runner-level resilience, bounded concurrency and soft cost caps

- **Status:** accepted
- **Date:** 2026-12-25

## Context

The first research slice was sequential and had no retries, no provider fallback and no cost accounting. Real provider calls fail transiently, get rate-limited, and can cost money; LLM calls add variable token-based spend. We want better reliability and speed without hiding failures, bypassing policy, or hardcoding vendor prices that change.

## Decision

### 1. Retries, circuit breaker and fallback at the runner layer

- The runner wraps every search and LLM provider call in `_call_provider`; adapters remain plain HTTP clients that map status codes to typed errors. Failed attempts are therefore logged consistently in `provider_calls` for every adapter.
- Only `ProviderRateLimitedError` and `ProviderTransientError` are retried, up to `research.retry.max_attempts` (default 3). Backoff is exponential (`base_delay_seconds * 2^(attempt-1)`) with a multiplicative jitter in `[1 - jitter, 1 + jitter]`, capped at `max_delay_seconds`. A provider `Retry-After` header (delta seconds or HTTP-date, parsed by `providers/resilience.py`) raises the delay to at least that value, still capped.
- A per-provider, per-run `CircuitBreaker` opens after `circuit_failure_threshold` retryable failures, rejects calls fast while open, allows one half-open trial after `circuit_cooldown_seconds`, closes on success and reopens on failure. Non-retryable errors (auth, quota, bad response) do not trip the breaker and are never retried.
- Search calls form a fallback chain: the primary provider plus `research.search_fallback` names (built/closed by the CLI). Any `ProviderError` moves to the next provider; the query records the successful provider. LLM calls do not fall back to another LLM provider in this version. At the time only Tavily had a live search adapter; [ADR 0007](0007-tinyfish-fallback-and-remediation.md) later adds TinySearch as a second live search provider, making the chain usable in production. The engine path is also fully tested with scripted providers.
- Every failed attempt (including ones later retried) is a failed `provider_calls` row with latency and error. Circuit-open rejections make no provider call and are recorded in the query error. Successful calls are logged by the caller with units and cost.

### 2. Bounded concurrency for page work

- A per-run `asyncio.Semaphore` (size `research.concurrency`, default 4) bounds the number of page tasks (fetch + extraction + claim extraction) in flight. Hits for a query are deduplicated and page-budgeted in the main loop, then scheduled as tasks and awaited per query with `asyncio.gather`.
- Same-host politeness stays in `SafeFetcher` (per-origin `asyncio.Lock` plus `per_host_delay_seconds` / robots `Crawl-delay`), so concurrency happens across hosts, not by hammering one host. Policy blocks are recorded exactly as before.
- Side effects on shared state: SQLite WAL + per-call sessions handle concurrent writes; stats/budget updates happen in synchronous sections between awaits. The cost cap is therefore soft: tasks already in flight when the cap is reached may finish and push recorded spend slightly over it.

### 3. User-configured pricing and soft budget caps

- No vendor prices are hardcoded. Each provider has optional `pricing` (`per_call_usd`, `per_unit_usd`, `input_per_million_usd`, `output_per_million_usd`). Defaults: local `ollama` and `http` are `per_call_usd = 0.0`; hosted providers start unpriced.
- Successful calls record an estimated `cost_usd` on `provider_calls` (search: per-call + per-unit × returned hits; LLM: per-token rates when both token counts and both rates exist, else per-unit × total tokens, plus per-call). Failed attempts record no cost.
- Effective per-run cap = `per_run_usd`, or `min(per_run_usd, monthly_usd - current-UTC-month recorded spend)`, or the monthly remainder alone. Monthly spend sums `provider_calls.cost_usd` in the current UTC calendar month in the local database.
- Cap enforcement is at call boundaries: the query loop stops scheduling queries once recorded spend reaches the cap; page claim extraction checks the cap before each LLM call and skips with `llm_skipped_budget`. A run that stopped with remaining work is `partial` and `cost_limit_reached` is recorded.
- Unknown pricing increments `cost_unknown_calls` and stores `cost_usd = null`. If a cap is configured but an active provider lacks pricing, `cost_warnings` explains that the cap cannot stop those calls; the warning appears in the terminal report, Markdown notes and JSON summary.

## Consequences

- Reliability improves for transient failures and rate limits while keeping failed attempts transparent and bounded; retries add a small amount of extra load, capped by attempts, cooldown and breaker.
- Page fetching is faster across hosts while respecting per-host politeness; SQLite remains the single-process bottleneck at high concurrency, which is acceptable for a local tool.
- Cost protection is useful without pretending to be a hard financial control: concurrent overshoot, user-supplied estimates and local-only monthly totals are documented limitations (threat model L10/L11).
- Changing retry/cost settings is config-only; tests inject a fake sleep, fixed rng, scripted providers and fake LLM to stay fast and deterministic.
- Existing sessions/providers are unaffected; no schema migration is needed because `provider_calls.cost_usd` already exists.
