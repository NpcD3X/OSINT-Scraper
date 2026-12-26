# ADR 0009 — Bounded lead expansion from discovered identifiers

- **Status:** accepted
- **Date:** 2026-12-25

## Context

The `leads` table and `max_expansion_rounds` preset field existed since schema v1, but no engine code discovered or expanded leads. The roadmap asked for "lead expansion from discovered identifiers with explicit round/budget caps": after reading pages, identifiers found on them (domains, handles, organisations, and in full scope email addresses/phones) should be able to drive a few follow-up searches so a session can move from an initial lead to related pages. Unbounded pivoting would be noisy, expensive and risky (contact hunting, stalking-adjacent graph walking), so expansion must remain deterministic, transparent, capped and policy-gated.

## Decision

### Lead kinds and discovery (`engine/leads.py`)

- New `LeadKind`: `domain`, `handle`, `organisation`, `email`, `phone`; `SENSITIVE_LEAD_KINDS = {email, phone}`. Leads are persisted in the existing `leads` table with status `new`; status becomes `used` only when the query derived from that lead is actually consumed from the budget. `dismissed` remains available in the schema but no auto-dismiss/CLI review is added in this slice.
- Discovery happens **after each completed research round**, only from sources created in that round and only for `status = extracted` sources. Duplicate sources (SimHash) do not produce leads. It reads the **stored text blob** (`SourceRow.text_hash`), not raw provider output; missing blobs are logged and skipped.
- Public leads from stored text:
  - **domains**: the page's `final_url` host plus domains mentioned in text, reduced to registrable domains, counted and bounded; platform/aggregator domains (LinkedIn/Facebook/X/GitHub/Google/etc.), file-like suffixes (`.pdf`, `.html`, `.py`, `.js`, …), the target's own domain (domain/email targets) and invalid/empty labels are skipped; max 4 per source.
  - **handles**: `@handle` text mentions plus profile URL paths for GitHub, GitLab, X/Twitter, Instagram, Reddit (`/user/<name>` or `/u/<name>`) and LinkedIn (`/in/<slug>`), including scheme-less mentions of those platforms in text. Reserved platform paths (`about`, `home`, `explore`, …), handles in a small reserved-word set, and the target username itself are skipped; normalized lower-case, displayed as `@handle`; max 4 per source.
- Organisation leads: objects of claim findings (`extraction_method` in `deterministic`, `llm`) for a curated predicate set (`works at`, `worked at`, `joined`, `graduated from`, `studied at`, `acquired`, `founded by`, `director of`, `ceo of`, `board member of`, `subsidiary`, `owned by`, `affiliated with`, …), cleaned, bounded 2–80 chars / ≤8 words, containing letters, not equal to the target, no URLs/emails/redaction markers; max 4 per source. Date/free-text predicates (`founded in`, `published`, `announced`, `launched`, `released`, `provides`, `offers`, …) are not expanded.
- Sensitive lead discovery (email via the PII email detector, phone via `phonenumbers` validation) is gated twice: stored text outside full scope has `[REDACTED:*]` markers (so nothing matches), and the discovery function takes `scope` and only extracts email/phone when `SensitiveScope.FULL`. Max 3 per kind per source. DOB/address/national-ID detections are never turned into leads. Credential-like spans are redacted before storage and are never leads.
- Leads are deduplicated per session by `(kind, value_normalized)` against existing rows loaded at run start and updated as new leads are stored. `leads_discovered` counts newly persisted leads. Discovery is bounded to 12 leads per source; discovery order is domains, handles, email, phone, then claim-organisation leads (so per-round caps prioritise direct identifiers over claim-derived organisations).
- Discovery runs only when expansion is possible: `budget.max_expansion_rounds > 0` and `research.max_expansion_queries_per_round > 0` (a zero per-round cap disables expansion and skips lead discovery entirely). Leads from the final allowed round are still persisted as `new` for visibility; they are not expanded. QUICK's `max_expansion_rounds = 0` therefore produces no leads.

### Expansion queries

- `expansion_query_for_lead(lead, target, round_number)` returns one `PlannedQuery(text, family="expansion_<kind>", lead_id, expansion_round)`:
  - domain → `site:<domain> "<target>"`;
  - handle → `"@<handle>" "<target>"`;
  - email → `"<email>"`;
  - phone → `"<display phone>"`;
  - organisation → `"<target>" "<organisation>"`.
- Invalid/redacted/placeholder values produce no query. Query text is deduplicated case/whitespace-insensitively against all initial planned queries and all expansion queries generated earlier in the session; duplicate queries leave the lead `new`.
- `research.max_expansion_queries_per_round` (default 5, range 0–50) bounds how many `new` leads become queries in a single expansion round. `max_expansion_rounds` comes from the depth preset (QUICK 0, STANDARD 1, DEEP 3; range 0–20). The per-round selection walks `new` leads in creation order (leftover `new` leads from earlier rounds are eligible in later rounds), so DEEP can use remaining leads after a tight per-round cap.

### Runner control flow and budget interaction

- The runner wraps its existing query loop in an outer round loop. Initial queries are round 0; after their page tasks finish, leads are discovered, and at most `max_expansion_queries_per_round` new queries become the next round. Rounds continue until no next queries remain, `max_expansion_rounds` is reached, or the run stops.
- Expansion never bypasses existing caps: every expansion query consumes `max_queries`, elapsed-time checks (`budget.can_query()`), search cost estimation/call logging, and each hit consumes page budget. If budget remains insufficient for another expansion round, the session becomes `partial` with `hit_limit = true` (cost cap sets `cost_limit_reached` too); unused leads stay `new`. Auth/quota failure, page-budget exhaustion, cost cap reached mid-round and any `stop_expansion` condition stop further rounds. Time/query budget checks happen inside the query loop as before.
- `leads_used` increments when a lead-derived query is consumed. Summary gains `leads_discovered`, `leads_used`, `expansion_queries_run`, `expansion_rounds_run`; each scheduled expansion round writes an audit event `lead_expansion_round` with `{round, new_leads, queries, max_expansion_rounds, per_round_cap}` — counts only, never lead values. `queries_planned` remains the count of initial deterministic queries; `queries_run` includes expansion queries.
- `PlannedQuery` gains optional `lead_id` and `expansion_round` fields; existing query generation is unchanged.

### Reporting and redaction

- `ReportData` gains `queries` as `QueryView` and `leads` as `LeadView`. `LeadView` redacts email/phone lead values to `[REDACTED:sensitive]` unless the report is built with `include_sensitive=True` for a full-scope session (same rule as sensitive findings). `QueryView` redacts the query text of `expansion_email`/`expansion_phone` families under the same rule, because those queries contain the raw identifier. Public lead-derived queries remain visible.
- `report-v1` adds top-level `leads[]` (`id, session_id, source_id, kind, value_normalized, value_display, status, redacted, created_at`) and `queries[].redacted`; `coverage` adds `expansion_rounds`, `expansion_queries`, `leads_discovered`, `leads_used`; `session.summary` carries the new counters. These are additive within `report-v1`.
- Markdown/terminal add a **Leads** section/table (with a redaction notice when sensitive leads were hidden) and coverage rows for expansion rounds/queries and leads. `sessions leads <session-id>` lists leads with kind/status/value/source/created; as a local terminal view it uses full-scope values when the session is full scope (like `sessions show`).
- Full-scope stored `leads` rows contain the raw email/phone (as the session's stored evidence already does); default Markdown/JSON/archive exports redact them. Audit events contain counts only.

## Update 2026-12-26 — per-kind discovery caps, lead review commands and schema v5

- Replaced the fixed module-level discovery constants with configurable per-source caps: `research.lead_caps` (`LeadDiscoveryCaps`) fields `domain` (4), `handle` (4), `organisation` (4), `email` (3), `phone` (3) and `max_per_source` (20; the sum of the default per-kind maxima so no kind is silently truncated). `LeadCaps` is passed into `discover_leads_from_text`/`discover_org_leads`; the runner additionally enforces the total per-source cap across text leads and claim-organisation leads combined (text-derived kinds first, then organisations). A kind cap of 0 disables that kind; a total cap of 0 stores no leads. `discover_org_leads` no longer relies on a shared total constant.
- Added post-run lead review:
  - `dismiss_lead(storage, lead_id, reason=None)`: rejects used leads (their query history stays truthful), accepts `new` or already-`dismissed` leads, collapses/rejects reasons over 500 characters, sets status `dismissed`/`reviewed_at`/optional `reason`, is idempotent when the reason is unchanged, and writes `lead_dismissed` audit details `{lead_id, kind, from_status, reason}` (never the lead value).
  - `restore_lead(storage, lead_id)`: only accepts dismissed leads, sets status `new`, clears `reason`, updates `reviewed_at` and writes `lead_restored` details `{lead_id, kind, previous_reason}`.
  - CLI: `sessions leads <session-id> [--status all|new|used|dismissed]` (shows review time/reason; full-scope local view still shows email/phone values), `sessions dismiss-lead <lead-id> [--reason ...]`, `sessions restore-lead <lead-id>`. `_next_expansion_queries` continues to consider only `new` leads, so dismissed leads are excluded from any future expansion round. Review happens after the run; there is no in-run pause or resume-from-reviewed-leads command yet.
  - Leads gain nullable `reason`/`reviewed_at` columns (migration 005, schema version 5); `LeadView`/JSON/Markdown/terminal expose them (`leads[].reason`, `leads[].reviewed_at`). Migration 005 is idempotent and skips synthetic databases lacking a `leads` table.
- Added regression tests: per-kind/total discovery caps (unit + runner config), page-budget interruption of a DEEP expansion chain (2 pages allowed → stops in round 2, `partial`, gamma page not fetched, audit rounds 1–2), cost-cap blocking the next expansion round (8 initial + 1 expansion query reaches the cap → `partial`, beta lead stays `new`), dismiss/restore lifecycle with audit/idempotency/used-lead rejection, CLI review filters/negative paths, config partial-override/default/validation coverage for `research.lead_caps`, and migration 004→005. Total suite: 338 tests.

## Consequences

- STANDARD/DEEP sessions can follow up on public identifiers (and, in full scope, contact identifiers) without manual query authoring, while QUICK remains strictly deterministic and unchanged. Existing QUICK tests and defaults are unaffected.
- Expansion can increase search/provider cost; it is bounded by depth rounds, per-round query cap and the global query/page/time/cost budgets, and budget exhaustion surfaces as `partial`.
- Leads are search candidates, not confirmed identities; identity clusters still require explicit `identity confirm`. No automated contact or form submission is introduced.
- False-positive leads (generic domains, wrong handles, noisy organisation objects) consume expansion slots; dedupe/denylists/label gating reduce noise, and operators can disable expansion with `max_expansion_queries_per_round = 0` or a preset `max_expansion_rounds = 0`.
- Detector recall affects sensitive lead discovery just as it affects sensitive findings; non-full sessions never expand contacts, and full-scope defaults keep exports redacted.
