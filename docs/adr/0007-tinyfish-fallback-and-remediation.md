# ADR 0007 — TinySearch/TinyFetch adapters, policy-aware extraction fallback and remediation v1

- **Status:** accepted
- **Date:** 2026-12-25

## Context

The roadmap called for a second live search adapter, TinyFish extraction and a remediation module. TinyFish publishes documented REST APIs for two separate products — TinySearch (`GET https://api.search.tinyfish.ai`) and TinyFetch (`POST https://api.fetch.tinyfish.ai`) — both authenticated with an `X-API-Key` header and sharing one `TINYFISH_API_KEY`. A third-party fetch/render provider raises policy questions (robots/SSRF/bot blocks) and cost/observability questions. Remediation must help users request removal without ever claiming removal merely because a request was submitted or storing raw sensitive values in generated drafts.

## Decision

### TinySearch as the second live search adapter

- Implement `providers/search/tinysearch.py` against the documented GET endpoint: query + optional location/language/purpose/domain_type/page/recency/date/domain filters, title/snippet/url/date response mapping, `X-API-Key` header, health check with one minimal request.
- Name the provider `tinysearch`; add config provider settings and registry/status/factory support. It shares `TINYFISH_API_KEY` / keyring `tinyfish` with TinyFetch via SecretStore aliases.
- Because it is a normal `SearchProvider`, the existing runner wrapper gives it retries/backoff/circuit breaker, per-attempt logging and user-priced cost accounting. `research.search_fallback = ["tinysearch"]` makes it a live fallback after Tavily.

### TinyFetch via a policy-aware extraction router

- Implement `providers/extract/tinyfish.py` against the documented POST endpoint (markdown format, per-URL errors including `page_not_found`, `timeout`, `bot_blocked`, `empty_content`, HTTP status mapping, 150 s default client timeout, optional `per_url_timeout_ms`). Name the provider `tinyfetch`.
- `providers/extract/router.py::HybridExtractor` wraps Direct HTTP with optional TinyFetch fallback. Strict rules:
  - `FetchBlocked` (robots/SSRF/policy/size) and `FetchFailed` (HTTP/network) from direct extraction are final — no fallback.
  - Fallback only when direct fetch was policy-allowed and was `FetchUnsupported`/`ExtractionError` or returned text shorter than `research.extraction_fallback_min_chars` (default 200).
  - Before calling TinyFetch, re-check URL validity, public DNS and robots.txt using `SafeFetcher.check_policy`; a blocked result is final.
  - If direct text was short but usable and TinyFetch fails, keep the short direct document; otherwise raise `FetchFailed`.
- CLI builds HybridExtractor only when `providers.tinyfetch` is ready (key configured + enabled). `ExtractedDocument.extraction_provider = "tinyfetch"` records which path produced the page. *(Later superseded — fallback calls are now retried/logged/costed and failed attempts logged in `provider_calls`; see the Update section below and [ADR 0008](0008-evidence-archives-retention-and-sensitive-expansion.md).)*

### Remediation v1

- New `remediation_items` table (migration 004, schema v4), one item per sensitive finding (unique session+finding), cascade-deleted with session/finding/source. Fields: exposure type, source/finding IDs, status, notes, request draft, created/updated/submitted/last-checked timestamps.
- Full-scope sensitive detector findings auto-create items (`identified`) at run end; `remediation generate` backfills. Non-full sessions have no stored sensitive findings.
- Templates are generic and use placeholders; they never embed raw exposed PII; no automated sending. Legal reference mentions GDPR Article 17 only when the session jurisdiction text contains GDPR, otherwise generic applicable data-protection law; guidance is not legal advice.
- Manual statuses: `identified`, `draft_ready`, `submitted` (sets submitted_at), `acknowledged`, `recheck_due`, `still_public`, `cannot_verify`; notes optional/preserved; audit event `remediation_status_changed`. Manual setting of `verified_removed` is rejected.
- `remediation recheck <item-id>` refetches the source URL with Direct HTTP under the normal strict policy (no TinyFish fallback) and uses a presence heuristic (case-insensitive emails/text; digit-normalized phone-like values): found → `still_public`; not found → `verified_removed` with a note limiting the claim to that URL/time; fetch/policy/extraction failure → `cannot_verify`. Audit event `remediation_rechecked`; `last_checked_at` set.
- CLI `remediation list|show|status|recheck|generate`; reports add Remediation section/array and `remediation_items_created` summary counter.

## Update after live TinyFish test (2026-12-25)

- TinySearch and TinyFetch both worked live. TinySearch is listed before Tavily, making it the preferred default search provider when both keys are configured (TinyFish's free allowance is much larger; Tavily can still be forced or configured as `search_fallback`).
- TinyFetch fallback retries retryable TinyFish provider errors under `research.retry` with a circuit breaker inside `HybridExtractor`. Successful TinyFetch calls are logged in `provider_calls` (`kind="extraction"`, `units=1`, TinyFish `latency_ms` when present) and costed from `[providers.tinyfetch.pricing]` toward the local ledger/soft cap when configured. *(Superseded by [ADR 0008](0008-evidence-archives-retention-and-sensitive-expansion.md): failed TinyFetch attempts are now also logged as failed `provider_calls` rows through the router's attempt sink, and pre-run cost warnings include a ready `tinyfetch` fallback with missing pricing.)*
- Fallback failure classification: if direct extraction failed/was unsupported and TinyFetch returns no readable text, the source is `extraction_failed`; TinyFetch fetch errors are `fetch_failed` (a live PDF fallback returned no readable text).
- TinySearch `research.search_fallback` direction is now typically `["tavily"]` with TinySearch primary.

## Consequences

- Users with a TinyFish key get a real live search fallback and a fallback extractor for JS-heavy/thin pages without weakening robots/SSRF policy; users without a key see `missing_key` and the pipeline behaves as before.
- TinyFish's docs and response schemas can change; adapters/tests/docs must be updated together.
- TinyFetch fallback lacks runner retry/circuit-breaker/cost observability for now; this is explicitly tracked rather than hidden.
- Remediation is practical (guidance, drafts, statuses, narrow verified recheck) without overclaiming removal or auto-contacting third parties.
- Schema migration 004 is additive/idempotent; existing sessions keep working (generate can backfill items).
