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
- v0.1 PII detection covers email addresses and international phone numbers only, so missed sensitive data is possible (L2).
- Consent/purpose statements are user-asserted; the tool cannot verify identity or legal authority (L4).
- Automated secret scanning of dependency updates/history is not yet in CI.

## Hardening already in place

- Strict policy by default with no bypass flag: public IPs only, `robots.txt`, per-host delay, redirect re-validation, content-type allowlist, response-size and redirect limits.
- Environment-first secret store with timeout-guarded keyring calls; keys never written to config, DB, logs or reports; log redaction filter.
- `0700` directories and `0600` files for config, database, logs, blobs and exports; atomic writes.
- Sensitive-data scope resolved from purpose + relationship + explicit session consent; redaction before persistence unless full scope; exports redacted by default and `--include-sensitive` only effective for full-scope sessions; raw HTML snapshots off by default and restricted to full scope.
- Human-in-the-loop identity review: links are never auto-merged; clusters form only from user-confirmed links with reasons/audit events; name-only matches stay below threshold; verification statuses and contradiction heuristics are displayed with explicit limitations.
- No shell execution of fetched content; no telemetry; tests use mock transports and never contact the network.

## Disclosure

Please give the maintainer reasonable time to fix the issue before public disclosure. Credit will be given in the advisory/release notes unless you prefer otherwise.
