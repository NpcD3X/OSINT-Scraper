# Threat model

Scope: OSINT-Scraper v0.1.0 running as a single-user local CLI on Linux. This document is reviewed whenever the storage, provider, LLM or remediation design changes.

Out of scope: a compromised OS account, malware with read access to the user's files, physical access to an unencrypted disk, and the security of third-party providers themselves.

## Assets

1. **Provider API keys** (Tavily, OpenRouter, future TinyFish) — cost and account abuse if leaked.
2. **Sensitive findings and extracted evidence** — personal data, potentially special-category data; privacy harm if exposed.
3. **Research sessions and reports** — reveal who is being researched and why.
4. **Local host and network** — must not be reachable through target URLs or redirects (SSRF).
5. **Report integrity** — reports must not turn fabricated or poisoned claims into apparent fact.
6. **User and third parties** — the tool must not become a stalking, doxxing, harassment or surveillance instrument.

## Trust boundaries and data flows

- **User → CLI:** trusted interactive user on the local machine; choices such as consent and purpose are persisted in an audit trail.
- **CLI → local files:** config, SQLite DB, blob store, logs and exports; all restricted to the user (`0700` dirs, `0600` files).
- **CLI → search provider (Tavily):** queries and API key leave the machine. Queries can reveal research intent; the user should choose a provider they trust. No page content or findings are sent to the search provider.
- **CLI → target websites:** direct HTTP GETs with a descriptive user agent; `robots.txt`, per-host delay, size limits and content-type allowlist enforced. Only public IPs are contacted.
- **CLI → LLM provider (OpenRouter) / local Ollama:** called only when the user selects an LLM provider for the run (`--llm-provider` or guided choice). The LLM gets the research target description, prompt instructions and up to `llm.max_input_chars` characters of the stored page text per page. Outside full scope that stored text is redacted; in full scope, external providers receive **no** page text unless the user granted `--external-ai-sensitive-consent` for that session. Local Ollama receives the stored text on the local machine. Page text is marked untrusted, the model has no tools, and its output is treated as candidate claims only.
- **Web content → CLI:** completely untrusted. Parsed, never executed (no browser default, no shell, no dynamic imports from page content). LLM responses are likewise untrusted: parsed as JSON and accepted only if each embedded quote exists verbatim in the shown page text.

## Threats and mitigations

| # | Threat | Impact | Mitigation | Status |
| --- | --- | --- | --- | --- |
| T1 | API key leaks via logs, tracebacks, reports or config | Account abuse, cost | Env-first `SecretStore`; keyring storage; keys never written to config/DB; redaction added to every log handler; reports contain no config secrets; tests assert keys are not echoed; error messages omit response bodies | Implemented |
| T2 | Keyring call hangs on headless Linux and freezes CLI | Availability | Secret reads run in daemon threads with short timeout; store falls back to env and tells user; write uses a longer bounded timeout | Implemented |
| T3 | Local archive theft (sensitive findings, evidence blobs, DB) | Privacy harm | `0700` dirs, `0600` files; raw snapshots off by default and only under full scope; secrets not stored; full-disk encryption recommended; DB encryption is not implemented | Partially mitigated |
| T4 | Sensitive data stored without consent | Privacy harm, unlawful processing | Single policy function resolves scope; redaction happens *before* hashing/storage unless scope is full; raw HTML snapshot blocked unless full scope; consent record + audit events; report builder re-checks scope | Implemented |
| T5 | SSRF / local-network probing via target URLs or redirects | Internal network access | `validate_url` allows only http/https without credentials; host resolves to IPs; every IP must be globally routable (loopback, private, link-local, metadata, multicast, CGNAT, IPv4-mapped IPv6 blocked); each redirect hop is re-validated; content-type and size limits | Implemented (see limitation L1) |
| T6 | Malicious web content or prompt injection against the LLM | Fabricated findings, misuse | No HTML execution; readable-text extraction only; LLM only called when explicitly selected; page text marked untrusted data; model has no tools; strict JSON schema; every quote verified as an exact substring of shown text with computed spans; invalid/fabricated claims rejected and counted; provider errors do not abort runs. Residual: a real quote may be cherry-picked or misrepresented | Implemented with residual risk (see L8) |
| T7 | Data poisoning / false claims / defamation risk | Wrong reports, harm to subjects | Claim text is stored with its exact evidence quote, source ID, span, category, `extraction_method` and verification status; rejected claims counted; reports explain verification limits; no auto-merged identities yet. Planned: corroboration tiers, contradictions, identity review queue | Partially (evidence-linked claims implemented) |
| T8 | Misuse for stalking/doxxing/harassment/unauthorised surveillance | Real-world harm | Strict-by-default policy with no bypass flag; purpose + relationship prompt; personal-sensitive discovery only for self/authorised personal audits, professional-only otherwise; no automated contact; no stealth features; explanatory consent panel; README/DISCLAIMER; audit trail | Implemented as far as a local open-source tool can |
| T9 | Breached/credential data ingestion | Illegal/unsafe, misleading | No breach-database integrations; credentials are never a target category. Planned: regex/credential detector that drops content with a content-free note | Partially (no ingestion paths) |
| T10 | Third-party provider exposure and cost | Privacy leak, bill shock | Provider status shows egress class (`external API` vs `local/direct`); LLM use is opt-in per run; full-scope external LLM requires explicit session consent for every page; non-full scope sends only redacted text; per-run query/page/time budgets; provider calls record latency, errors, units/token counts and user-priced estimated `cost_usd`; `budget.per_run_usd`/`monthly_usd` stop scheduling further search queries/LLM calls once recorded known spend reaches the effective cap; missing pricing triggers `cost_warnings` and `cost_unknown_calls`; circuit breaker and bounded retries guard against retry storms. Residual: caps are soft at call boundaries and rely on user-supplied prices (see L10) | Implemented with residual risk |
| T17 | Retry amplification / provider overload | Rate-limit penalties, cost, IP reputation | Retries only for `rate_limited`/`transient`, bounded by `research.retry.max_attempts` (max 10), exponential backoff with jitter, `Retry-After` honoured up to `max_delay_seconds`, circuit breaker opens after repeated failures and fast-fails for a cooldown, direct HTTP extraction still uses per-host delay and does not auto-retry policy blocks | Implemented |
| T11 | Supply-chain compromise / malicious dependency or plugin | Code execution with user privileges | Minimal dependency set; `uv.lock` pins versions; mypy/ruff/tests in CI; no automatic plugin loading. Planned: entry-point plugins with explicit allowlist, `pip-audit` in CI, dependency licence scan | Partially |
| T12 | Evidence tampering or accidental loss | Broken audit trail | Content-addressed SHA-256 blobs verified on read; source rows record hashes; atomic writes; audit events. Planned: archive manifest + verify command, hash-chained audit log | Partially |
| T13 | Deletion leaves remnants | Data persists after purge | `sessions delete` cascades DB rows and removes unreferenced blobs; WAL checkpoint/VACUUM and export cleanup planned; SSD/CoW physical erasure cannot be guaranteed by software | Partially |
| T14 | Report/terminal injection through target-controlled strings | Terminal escape injection, misleading output | Dynamic values passed through Rich markup escaping; Markdown table cell escaping; no raw markup from web content | Implemented |
| T15 | Command/shell injection via URLs or filenames | Code execution | No shell invocation of fetched data; exports written via `Path` + `tempfile`; SQL via SQLAlchemy bound parameters | Implemented |
| T16 | Accidental network access in tests/CI | Flaky/unwanted requests | Tests use `httpx.MockTransport` and a fake resolver; no live calls in the suite | Implemented |

## Known limitations and self-critical notes

- **L1 — DNS rebinding (TOCTOU).** The SSRF guard resolves a hostname and validates the returned IPs, but `httpx` resolves the hostname again when connecting. A hostile DNS server could return a public IP to the validation lookup and a private IP to the connection. This is not covered by tests and is a real gap for worst-case inputs. Mitigation direction: pin the connection to the validated IP (preserving Host/SNI) or use a custom transport. Until then, treat the guard as strong against literal IPs, redirects and ordinary hostnames, not against a determined DNS-rebinding attacker.
- **L2 — PII detector recall.** v0.1 detects only email addresses and international phone numbers. Addresses, names, identifiers and names in images are not detected. Sensitive handling is therefore best-effort; the conservative policy (redact unless full scope) limits exposure, but users should not treat a report as proof that no sensitive data exists.
- **L3 — Local data at rest.** SQLite and blobs are not encrypted. Anyone who can read the user's files (or steal the disk) can read a full-scope archive. Full-disk encryption is assumed.
- **L4 — Consent is user-asserted.** The tool enforces purpose/relationship gating, but cannot verify that the user is the subject or is authorised. Legal basis and lawful purpose remain the user's responsibility.
- **L5 — No completeness guarantee.** Coverage is bounded by Tavily's index, budgets, robots.txt and website availability. The report explicitly does not claim completeness.
- **L6 — Large opaque blobs in tests.** PII redaction tests cover the text path; exported archives/backups are not yet redacted by a separate scanning pass.
- **L7 — Third-party terms.** Honouring robots.txt and rate limits reduces risk but does not equal compliance with every website's terms; the user remains responsible.
- **L8 — Verified quotes are not verified truth.** Exact-quote verification prevents the LLM from inventing evidence, but a model (or a prompt-injected page) can still choose a real quote that is misleading, outdated or unrepresentative, or attach an unsupported claim to a loosely related quote. LLM confidence is a self-assessed score clamped to 0–1, not a truth guarantee. Treat claims as leads and check the linked source; corroboration and contradiction detection are planned.
- **L9 — Redaction before external LLM depends on detector recall.** Outside full scope, stored text is redacted using the v0.1 email/international-phone detectors before an external LLM can see it. Sensitive values those detectors miss could be sent to an external provider when an LLM run is enabled. In full scope, no page text goes to an external LLM without explicit consent, regardless of detector results, which avoids relying on detector recall there. Users who need stronger guarantees should use local Ollama or keep sensitive discovery off.
- **L10 — Cost caps are soft and prices are user-supplied.** Caps compare only recorded, known spend against the configured rates; they are not enforced by providers. Because up to `research.concurrency` page tasks may already be in flight when the cap is reached, recorded spend can overshoot by a call. Providers with no configured pricing record `cost_usd = null` and are not counted toward the cap (a warning is printed and stored) — so a cap configured without pricing for the active providers is advisory only. Prices change; estimates may be wrong. Always check provider invoices/quotas.
- **L11 — Monthly spend is per local database.** `budget.monthly_usd` sums current-UTC-month `provider_calls.cost_usd` in the configured local database only. API calls made outside OSINT-Scraper, from other machines, or using other databases are invisible to the cap. Deleting sessions removes their calls from monthly totals (history of spend is not preserved separately).

## Abuse-resistance review checklist

Before adding a feature, ask:

1. Does it bypass a login, CAPTCHA, paywall, `robots.txt` or other access control? If yes, do not build it.
2. Does it collect credentials, breached data or non-public information? If yes, do not build it.
3. Does it add automated contact, messaging, form submission or account creation? If yes, do not build it.
4. Does it let one session's data flow into another user's context or leave the machine unexpectedly? If yes, add an explicit gate and disclosure.
5. Does it store more sensitive data than necessary, or for longer? If yes, reconsider defaults and retention.
6. Can it be misused to track a third party's location or contacts? If yes, restrict it to authorised personal audits or add corroboration/redaction.
