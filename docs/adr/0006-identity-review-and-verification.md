# ADR 0006 — Human-reviewed identity links, deterministic claims and heuristic verification

- **Status:** accepted
- **Date:** 2026-12-25

## Context

With sources and evidence-backed claims in place, the next risks are: linking the wrong person/company across sources, overstating claim truth, and having no claims at all in no-LLM mode. The project's principles are evidence-based research, never auto-merging uncertain identities, and transparent methodology.

## Decision

### Deterministic claims for no-LLM mode

- `extraction/deterministic.py` implements conservative sentence patterns per target kind. It runs only when no LLM provider is selected (the LLM path replaces it for that run).
- Each claim stores the full sentence as `evidence_quote` with exact offsets into stored text; sentences containing `[REDACTED:` are skipped; claims are deduplicated and capped by `llm.max_claims_per_page`; confidence is fixed at 0.7 and `extraction_method="deterministic"`. Patterns are intentionally high precision, limited recall, and not statistical.

### Identity links (never auto-merged)

- After extraction, `identity/resolution.py` scores every pair of extracted sources with weighted metadata signals: `same_domain` (0.25), `same_author` (0.15), `author_matches_target` (0.60), `title_mention` (0.10), `context_match` (0.20), `target_domain_anchor` (0.80 for domain/email targets), `handle_in_urls` (0.60 for username targets). Weights/thresholds are defaults in `[identity]`, configurable; scores sum and cap at 1.0.
- Title mention alone (0.10) and other below-threshold pairs produce no stored link. Pairs at/above `weak_threshold` are stored in `identity_links` (migration 003) with `status="proposed"`, level `weak_possible`/`strong_possible`, score, signals JSON and timestamps.
- Clusters are computed only from links with `status="confirmed"`. `identity confirm|reject <link-id> [--reason ...]` records the decision, `reviewed_at`, and audit events (`identity_link_confirmed`/`identity_link_rejected`). Rejecting a confirmed link splits clusters on recomputation. `identity list` and `identity clusters` expose the queue and confirmed/unmerged sources; reports/JSON include the same data.
- v1 signals use only metadata (title, author, domain, URL path, context); name-only pairs never link. No auto-merge and no LLM-controlled merging.

### Verification v1

- **Claim statuses:** after pages finish, claims (LLM or deterministic) are grouped by normalised subject+predicate. Different objects -> `conflicting` for all claims in the group and a contradiction entry. Same object on >=2 independent registrable domains -> `corroborated`. Otherwise `single_source`. Same-domain duplicates do not corroborate. Sensitive detector findings keep `directly_supported`. Finding `verification_status` is updated accordingly; summary counters record counts.
- **Contradictions:** computed for reports from findings+sources (`verification.contradictions` in JSON; Contradictions section in terminal/Markdown). No separate table.
- **Source reliability:** domain-based heuristic tiers with rationale: `primary` (target's own domain for domain/email targets), `official` (government/registry-style domains via pattern), `social_or_directory` (curated platform list), `unclassified` (explicitly not rated). Tiers do not feed confidence scores yet.
- **Reports/JSON:** add source reliability, contradictions, identity links/clusters and summary counters; existing `report-v1` gains `identity`, `verification`, and per-source `reliability`.

## Update after live TinyFish test (2026-12-25)

- Pairs whose only signals are `same_domain` + `title_mention` are no longer proposed; a link needs at least one signal beyond those two (fixes same-publisher review-queue noise).
- Contradiction detection is limited to functional predicates. Multi-valued event/action predicates (`announced`, `launched`, `released`, `published`, `acquired`, `joined`, `works at`, `graduated from`, `provides`/`offers`, etc.) are assessed per object and never marked conflicting for different objects.
- A DNS resolution failure is classified as `fetch_failed` (not `blocked_policy`); policy blocking remains for non-public/disallowed addresses and URL-policy violations.

## Consequences

- Deterministic-only runs now produce a small number of high-precision claims with verifiable quotes; broader recall still requires an LLM.
- Identity proposals give reviewers concrete leads while preserving the hard rule that nothing merges without human confirmation. Metadata-only signals can miss or mis-link, so proposals are review aids, not conclusions (threat model L12).
- Corroboration/contradiction are heuristic comparisons of extracted claims, not fact-checking; syndicated copies, paraphrases, role changes and extraction noise can mislead them (L13). Reports state this.
- Schema migration 003 is idempotent and additive; session deletion cascades identity links.
- No new dependencies; tests use synthetic sources/findings and mocked extraction.
