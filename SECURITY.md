# Security policy

OSINT-Scraper handles sensitive personal data, API keys and local research archives. Security reports are taken seriously.

## Supported versions

| Version | Supported |
| --- | --- |
| 0.1.x (current alpha) | Yes |

## Reporting a vulnerability

Please do **not** open a public issue for a security problem. Use GitHub's private vulnerability reporting on this repository:

1. Go to **Security → Advisories → New draft security advisory** on `NpcD3X/OSINT-Scraper`.
2. Describe the issue, affected version/commit, reproduction steps, impact and any suggested fix.

If private advisories are unavailable, open a minimal issue asking the maintainer for a private contact channel without disclosing details. Do not include API keys, personal data or full exploit payloads in public issues.

Useful details: Python version, OS, exact commit, whether the issue involves the fetcher/policy gate, storage/permissions, secret handling/redaction, provider adapters, reporting or CLI.

## In scope

- Policy bypasses: fetching blocked/non-public/private addresses (SSRF), ignoring `robots.txt`, bypassing size/redirect/content-type limits.
- Secret leakage in logs, reports, errors, config or keyring handling.
- Sensitive-data redaction/consent bypasses: restricted findings stored when they should be redacted, exports leaking sensitive values in default mode, cross-session leakage.
- Local file permission problems for config, database, logs, blobs and exports.
- Prompt injection leading to execution, data exfiltration or unsupported claims once LLM integration is added.
- Dependency vulnerabilities with a realistic impact.

## Known limitations (not vulnerabilities unless they exceed the documented risk)

See [docs/threat-model.md](docs/threat-model.md) for the full list. Highlights:

- The SSRF guard validates resolved IPs before handing the URL to `httpx`; DNS rebinding between validation and connection is a known TOCTOU limitation (L1).
- SQLite, blobs and logs are not encrypted at rest; full-disk encryption is assumed (L3).
- PII detection is conservative and label-gated: email addresses, international phone numbers, labelled dates of birth, single-line labelled postal addresses and labelled national identifiers; credential-like spans are detected without keeping values and redacted in every scope, but unusual formats, unlabelled/free-text values and secrets in images can be missed (L2). Do not treat a report or archive as proof that a page contains no sensitive data or credentials.
- Consent/purpose statements are user-asserted; the tool cannot verify identity or legal authority (L4).
- `sessions verify-archive` proves archive integrity (membership, sizes, SHA-256, report/manifest session id), not the truth of findings; the manifest is not digitally signed. Raw-snapshot TTL pruning runs at the end of research runs and on demand, not on a background timer (L17).
- Dependency vulnerability audit (`pip-audit`) and licence allowlist run in CI, but they cannot prove the absence of all supply-chain or zero-day issues; GitHub Actions pins are major-version tags rather than commit SHAs.

## Hardening already in place

- Strict policy by default with no bypass flag: public IPs only, `robots.txt`, per-host delay, redirect re-validation, content-type allowlist, response-size and redirect limits.
- Environment-first secret store with timeout-guarded keyring calls; keys never written to config, DB, logs or reports; log redaction filter.
- `0700` directories and `0600` files for config, database, logs, blobs and exports; atomic writes.
- Sensitive-data scope resolved from purpose + relationship + explicit session consent; redaction before persistence unless full scope; credential-like spans are always redacted before text/raw-HTML storage without retaining values; exports redacted by default and `--include-sensitive` only effective for full-scope sessions; raw HTML snapshots off by default, restricted to full scope and TTL-pruned; evidence archives are `0600`, redacted by default (full-scope blobs omitted unless explicitly requested) and verifiable with `sessions verify-archive`.
- Human-in-the-loop identity review: links are never auto-merged; clusters form only from user-confirmed links with reasons/audit events; name-only matches stay below threshold; verification statuses and contradiction heuristics are displayed with explicit limitations.
- Near-duplicate pages are kept as evidence with status `duplicate` and never create duplicate findings/claims/remediation items; duplicate detection is configurable and can be disabled with threshold 0.
- Lead expansion is deterministic and bounded by per-preset `max_expansion_rounds`, `research.max_expansion_queries_per_round` (0 disables), per-kind/total per-source `research.lead_caps`, and all query/page/time/cost budgets; contact leads (email/phone) require full sensitive scope and are discovered only from non-redacted stored text; DOB/address/national-ID and credential spans are never leads; email/phone leads and derived `expansion_email`/`expansion_phone` query text are redacted in default exports; no automated contact. `sessions leads|dismiss-lead|restore-lead` provide audited post-run review; used leads cannot be dismissed and review audit details never include the lead value.
- No shell execution of fetched content; no telemetry; tests use mock transports and never contact the network. CI runs dependency vulnerability audit and licence checks.

## Disclosure

Please give the maintainer reasonable time to fix the issue before public disclosure. Credit will be given in the advisory/release notes unless you prefer otherwise.
