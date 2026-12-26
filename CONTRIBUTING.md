# Contributing

Thanks for considering a contribution. OSINT-Scraper is a privacy-sensitive research tool; contributions must respect its strict policy (public sources only, no access-control bypass, no breached data, no automated contact).

## Development setup

```bash
git clone https://github.com/NpcD3X/OSINT-Scraper.git
cd OSINT-Scraper
uv sync --extra dev
uv run ruff check src tests scripts
uv run mypy src
uv run pytest
uv run pip-audit
uv run python scripts/check_licenses.py
```

Python 3.12+ is required. Tests must not make live network requests; use `httpx.MockTransport`, the fake resolvers in `tests/helpers.py`, and mock providers. Live tests, if ever added, must be opt-in and excluded from the default suite. `pip-audit` and the licence check (`scripts/check_licenses.py`, an allowlist over installed package metadata) run in CI and may need a network connection to advisory databases.

## What to keep in mind

- **Architecture rules:** core modules (`domain`, `engine`, `content`, `privacy`, reporting builder) must not import provider SDKs or read environment variables. Adapters accept injected config/secrets and HTTP transports. See [docs/architecture.md](docs/architecture.md).
- **Policy:** never add a flag that bypasses `robots.txt`, rate limits, login walls, CAPTCHAs or paywalls, and never route a policy-blocked URL through another provider. Sensitive data must stay behind the consent/purpose matrix in `privacy/policy.py`.
- **Secrets:** never log, print, commit or include API keys in config, tests, fixtures or reports. Use fake keys like `tvly-dummy-key` in tests only.
- **Providers:** map failures to the typed errors in `providers/errors.py`; include a `ProviderInfo` with egress disclosure; add mock-transport tests; do not describe unverified adapters as complete (update docs/roadmap status honestly).
- **Evidence and honesty:** do not add functionality that presents LLM output or unresolved matches as established fact. LLM claims must remain quote-verified against stored text (see [ADR 0004](docs/adr/0004-llm-claim-verification.md)); never store unverified model output as a finding. New storage fields should preserve provenance (URL, spans, hashes, timestamps) where relevant.
- **LLM egress:** keep the gating in `privacy/policy.py` authoritative. Outside full scope only redacted stored text may reach an LLM; in full scope no page text goes to an external provider without explicit session consent; local providers follow the same consent scope.
- **Provider fallbacks:** never route a policy-blocked/failed direct fetch to TinyFetch or any fallback; keep the URL/public-DNS/robots policy check before fallback, keep TinyFetch fallback behind `HybridExtractor`, and never embed raw sensitive values in remediation drafts or automated messages.
- **Remediation:** `verified_removed` must remain unreachable via manual status changes; only `remediation recheck` after a successful policy-bound fetch may set it, with tests proving manual rejection, fetch failure -> `cannot_verify`, and value found -> `still_public`.
- **Sensitive data and credentials:** credential-like spans are detected without retaining values and must be redacted in every scope before text/raw-HTML storage, never becoming findings, remediation items, drafts or archive members; the only trace is a content-free count/audit event. New PII detectors must stay label-gated and conservative, add span-exact tests, and respect the consent/purpose matrix in `privacy/policy.py`.
- **Reports and archives:** report additions must remain additive within `report-v1`, be rendered in terminal + Markdown + JSON, and never bypass builder redaction. `sessions archive` defaults to redacted output: full-scope evidence blobs may only be included with explicit `--include-sensitive`; keep `sessions verify-archive` checking membership, unsafe/duplicate paths, sizes, SHA-256 and report/manifest session consistency. Update the manifest schema version if archive layout/hash semantics change (see [ADR 0008](docs/adr/0008-evidence-archives-retention-and-sensitive-expansion.md)).
- **Retention:** raw-snapshot pruning must only clear `raw_hash`, delete a blob only when no source still references it, leave extracted-text blobs alone, and write an audit event; TTL 0 disables pruning.
- **Near-duplicates:** duplicate pages keep evidence under the session's redaction/raw-snapshot rules but must not create sensitive findings, remediation items or claims; keep threshold 0 as the disable switch and keep the near-duplicate index per run.
- **Lead expansion:** keep discovery deterministic (no LLM-generated queries) and bounded by `max_expansion_rounds`, `research.max_expansion_queries_per_round` and the per-kind/total per-source caps in `research.lead_caps`, with all query/page/time/cost budgets still applied. Discover leads only from stored text/claim objects of extracted non-duplicate sources; email/phone leads only in full sensitive scope (explicit scope gate in `engine/leads.py`); never turn credentials, DOB/address/national-ID detections or redaction markers into leads; never auto-confirm identity links or contact anyone. Leads from the final allowed round stay `new`; budget blocking a possible next round (query/time, page or cost) must produce `partial`. Email/phone lead values and `expansion_email`/`expansion_phone` query text must stay redacted in default exports/redacted views (`LeadView`/`QueryView`); round audit events carry counts only. **Lead review:** only unused (`new`/already-dismissed) leads may be dismissed; used leads must stay rejected; review audit events record lead ID/kind/reason, never the lead value; restore only accepts dismissed leads, clears the reason and returns status `new`; dismissed leads must be skipped by expansion. Schema changes to `leads` need an idempotent migration (`_migration_005` precedent). See [ADR 0009](docs/adr/0009-lead-expansion.md).
- **Dependencies:** keep the dependency set minimal; prefer one well-maintained library over several small ones. Verify that new dependencies have licences compatible with AGPL-3.0 (no GPLv2-only or proprietary code) and update `ALLOWED_PATTERNS` in `scripts/check_licenses.py` only after review. Update `uv.lock` with `uv lock`/`uv add`; run `pip-audit` before pushing.
- **Docs:** update README status table and relevant docs when behaviour changes.

## Tests

- Add tests for every behaviour change and for security-relevant fixes (include a regression test that fails before the fix).
- Run the full checks locally before opening a pull request:
  ```bash
  uv run ruff check src tests scripts
  uv run mypy src
  uv run pytest
  uv run pip-audit
  uv run python scripts/check_licenses.py
  ```
- 338 tests exist at the time of writing; keep them fast and deterministic. Provider tests use mock transports or `FakeLLMProvider`; retry tests inject a fake sleep/rng (no real waiting); no live API calls or real keys. TinySearch/TinyFetch tests follow the documented TinyFish API schemas; update docs/providers.md if the provider API changes. Property-based tests (`tests/test_properties.py`, Hypothesis) and prompt-injection fixtures (`tests/test_prompt_injection.py`) run in the default suite; keep them deterministic and bounded (`max_examples` capped, `deadline=None`).
- Identity/verification changes must keep proposals separate from confirmed clusters (never auto-merge), keep name-only pairs below threshold, and update both report/JSON identity/verification sections and CLI review tests.
- Cost/retry/fallback changes must be tested with scripted providers: retries only for `rate_limited`/`transient`, no retry for auth/quota/bad-response, failed attempts logged, breaker state transitions, fallbacks never bypassing the policy gate, and cost caps/warnings covered.
- Lead-expansion changes must keep regression tests for round limits, per-round caps, per-kind/total discovery caps, zero-round/zero-cap presets, query-, page- and cost-budget interruption (`partial`), sensitive-scope gating, dismiss/restore review rules, and default-export redaction of email/phone leads and expansion queries.

## Installation documentation

User-facing install steps live in the README (`Installation`, `First-run setup`, `Updating and uninstalling`, `Troubleshooting`). When commands, dependencies, Python versions or first-run behaviour change, update the README installation steps and `docs/usage.md` in the same pull request.

## Pull requests

- One focused change per pull request; describe what changed, why, how it was tested, and any risks or follow-ups.
- Note any change to the consent/sensitive-data policy, data model, provider egress or stored data explicitly — these need careful review.
- Maintainers may merge directly once checks pass; there is no CLA. By contributing you agree your contribution is licensed under AGPL-3.0.

## Reporting bugs and security issues

- Normal bugs: open a GitHub issue with reproduction steps and environment details; never paste API keys or sensitive research output.
- Security vulnerabilities: follow [SECURITY.md](SECURITY.md), not a public issue.
