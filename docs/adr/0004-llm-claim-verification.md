# ADR 0004 — Optional LLM claim extraction with exact-quote verification

- **Status:** accepted
- **Date:** 2026-12-25

## Context

The project wants LLM-assisted intelligence (Phase 4 of the roadmap) without turning model output into unverified findings. LLM output can be hallucinated or steered by prompt injection in fetched page text, and sending page text to external providers has privacy implications. The research pipeline must remain fully usable with no LLM configured.

## Decision

1. **Opt-in per run.** LLM claim extraction runs only when an LLM provider is selected (`--llm-provider openrouter|ollama`, or the guided LLM menu). With no provider, the pipeline is deterministic-only and produces no claims. Only providers whose status is `ready` (key where required, model configured) can be selected.
2. **Untrusted text, no tools.** Page text is sent as delimited untrusted data in a single chat completion with a strict JSON schema and a system prompt that forbids following page instructions. The model has no tool access. At most `llm.max_input_chars` characters per page (default 12,000) are shown.
3. **Evidence-only acceptance.** The schema requires `subject`, `predicate`, `object`, `category`, `quote`, `confidence`. Nothing is stored unless `quote` is an exact substring (after trimming only outer whitespace) of the text shown to the model. The accepted span is computed from the stored text; categories are restricted to a claim taxonomy that excludes `sensitive_personal`; quotes containing `[REDACTED:` markers are rejected; no claim can reference a redacted value as evidence. Duplicates are skipped; claims with fabricated quotes, invalid categories or beyond `llm.max_claims_per_page` (default 25) are counted in `claims_rejected`.
4. **Storage and reporting.** Accepted claims become `findings` rows with `extraction_method="llm"`, `verification_status="directly_supported"`, `evidence_quote`, `claim_subject/predicate/object`, span offsets, clamped confidence 0–1 and sensitivity `public` or `professional`. Reports show claim text, evidence quote, method, verification and source. Reports and docs state that quote verification proves the quote exists, not that the claim is truthful or complete.
5. **Egress gating.** Outside full sensitive scope the stored text is already redacted, so only that redacted text is sent to an LLM. In full scope the stored text is unredacted; external providers (`ProviderInfo.external_egress = true`, e.g. OpenRouter) receive **no** page text unless the user granted explicit per-session consent (`--external-ai-sensitive-consent` or the guided yes/no question), which is only valid in full scope and recorded in `consent_records.external_llm_sensitive`. Local providers (Ollama) are not blocked by the external egress rule; their text stays on the machine by default.
6. **Non-fatal failures.** Provider errors, timeouts and malformed JSON are recorded in `llm_errors` and `provider_calls` (latency, units/total tokens where reported, error), never abort the research session, and never discard already-collected sources/findings.

## Consequences

- The default experience remains deterministic and works with no LLM; enabling an LLM requires explicit configuration and selection per run.
- Hallucinated quotes cannot enter findings, but a real quote can still be cherry-picked or misrepresented by the model; claims are evidence-linked leads, not verified facts. Corroboration, contradiction detection and identity review remain future work.
- Sensitive-data redaction before external LLM use outside full scope depends on the v0.1 email/phone detectors; full scope avoids that reliance for external providers by requiring consent for the whole session.
- Larger `max_input_chars` or `max_claims_per_page` values trade cost/latency for coverage; user-configured pricing, the local cost ledger and optional soft budget caps are described in [ADR 0005](0005-resilience-and-cost-controls.md).
- The schema adds finding columns via migration 002 (schema version 2 at that time; later migration 003 adds identity links); older databases upgrade idempotently.
