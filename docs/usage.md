# Usage

All commands accept `--help`. Run `osint-scraper doctor` after installation to check paths, database, configuration and provider readiness.

## Research

### Guided mode

```bash
osint-scraper research
```

The guided flow mirrors the original brief:

1. Choose a target type (individual, company, username, email, phone, domain or address) and enter the target; optional context disambiguates people and companies.
2. Choose the research purpose: personal digital-footprint audit, company digital-footprint audit, public company research, or other legitimate research.
3. For a personal audit, state whether it is your own footprint, an authorised subject, or a third party (third-party research is limited to professional information).
4. **Sensitive information discovery:** an explicit `[1] YES` / `[2] NO` choice with no default. Choosing YES explains the categories and how they are handled. The answer is recorded with the session.
5. Choose depth (QUICK / STANDARD / DEEP) and legal context (default `GDPR`).

### Scripted mode

Passing `--target` switches to scripted mode. Required options must be present explicitly; the CLI exits with code 2 and lists what is missing if not.

```bash
osint-scraper research \
  --target "Jane Doe" \
  --type person \
  --context "Example Corp" \
  --purpose personal_audit \
  --relationship self \
  --depth standard \
  --sensitive-consent no \
  --jurisdiction GDPR \
  --search-provider tavily
```

| Option | Values |
| --- | --- |
| `--target`, `-t` | Target value. Omit to enter guided mode. |
| `--type` | `person`, `company`, `username`, `email`, `phone`, `domain`, `address` |
| `--context` | Optional disambiguator; also added to person/company queries |
| `--purpose` | `personal_audit`, `company_audit`, `public_company_research`, `other` |
| `--relationship` | `self`, `authorised`, `third_party`. Defaults: `self` for `personal_audit`, otherwise `third_party`. |
| `--depth` | `quick`, `standard`, `deep` |
| `--sensitive-consent` | **Required**, literally `yes` or `no`; never assumed |
| `--jurisdiction` | Free text recorded with the consent record; default `GDPR` |
| `--search-provider` | Provider name; default is the first ready search provider (Tavily) |
| `--llm-provider` | Optional; recorded on the session (LLM is not invoked in v0.1) |

A run prints the terminal report and the session ID. If a configured limit or a query error stops remaining work, the status is `partial` and a note is shown; if the search provider rejects credentials or quotas, the session is marked `failed` and the command exits 1 (the partial record remains stored).

### What a run does

1. Deterministic query families are generated from the target and depth (4 queries for QUICK, 8 for STANDARD, all for DEEP). Contact-hunting queries for a person are only generated in full sensitive scope.
2. Each query is sent to the search provider (Tavily). Search hits are canonicalised and deduplicated.
3. Up to the page budget, each unique URL is fetched directly under the strict policy:
   - `robots.txt` is fetched and honoured; 401/403/5xx or an unreachable robots file disallows the fetch.
   - Hostnames must resolve only to public IP addresses; every redirect is re-validated.
   - Only `text/html`, `application/xhtml+xml` and `text/plain` are accepted; size, redirect count, timeout and per-host delay limits apply.
   - Blocked, unsupported and failed sources are recorded with their reason and appear in the report.
4. Readable text and metadata are extracted. Email addresses and international phone numbers are detected. Unless the session has full scope, spans are replaced with `[REDACTED:<category>]` **before** the text is hashed and stored.
5. The extracted text is stored as a gzip blob addressed by SHA-256. Raw HTML is only stored in full scope with `reporting.include_raw_snapshots = true`.

`tavily` search results are the only discovery source in v0.1. Lead expansion, LLM-assisted extraction, identity review, contradiction detection and remediation are listed in [roadmap.md](roadmap.md).

## Sessions

```bash
osint-scraper sessions list [-n LIMIT]
osint-scraper sessions show <session-id>
osint-scraper sessions report <session-id> [--format markdown|json|terminal] [--output FILE] [--include-sensitive]
osint-scraper sessions delete <session-id> [--yes]
```

- **show** renders the terminal report. In a full-scope session the local terminal view shows sensitive values in full; otherwise sensitive rows cannot exist and redaction notes are shown.
- **report markdown / json** writes to stdout unless `--output` is given; files are written atomically with `0600` permissions. Sensitive findings are redacted by default. `--include-sensitive` only unredacts when the session's own scope is `full`; otherwise a warning is printed and the export stays redacted.
- **delete** removes the session's rows (queries, sources, findings, leads, calls, consent, audit events) via cascade and removes evidence blobs that are no longer referenced by any remaining source or session. `--yes` skips the confirmation prompt.
- Terminal format cannot be combined with `--output` (use markdown or json for files).

## Providers

```bash
osint-scraper providers list
osint-scraper providers set-key <name>
osint-scraper providers set-model <llm-name> <model>
osint-scraper providers enable <name>
osint-scraper providers disable <name>
osint-scraper providers test <name>
```

See [providers.md](providers.md) for each built-in adapter, its egress and what `test` does.

## Diagnostics and configuration

```bash
osint-scraper doctor
osint-scraper config show
osint-scraper config path
```

`doctor` makes no network requests and never prints API keys. It checks Python, directories, config file presence, database schema version, evidence directory, provider readiness and whether any search provider is ready. Missing keys/models and a missing config file are warnings; schema/config failures are errors (exit code 1).

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Success (including a `partial` research run that saved results) |
| 1 | Runtime error (missing provider key, failed session, unknown session, provider test failure) |
| 2 | Invalid usage/options (missing scripted options, invalid enum value, invalid consent value, bad `--format`) |

## Interpreting reports

Reports list only the queries and sources examined in that session. A source marked `blocked_robots`, `blocked_policy`, `unsupported`, `fetch_failed` or `extraction_failed` was not read. Presence of a URL does not mean it contains relevant or accurate information. Reports state these limitations explicitly; treat extracted findings as leads to verify, not established facts.
