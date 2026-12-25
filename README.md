# OSINT-Scraper

[![CI](https://github.com/NpcD3X/OSINT-Scraper/actions/workflows/ci.yml/badge.svg)](https://github.com/NpcD3X/OSINT-Scraper/actions/workflows/ci.yml)

Local-first, evidence-based OSINT and digital-footprint research for the terminal.

OSINT-Scraper searches public information about a target (person, company, username, email, phone, domain or address), extracts and stores what it finds with provenance, and produces structured reports. It is built to be provider-independent: search, extraction and LLM backends are separate adapters, and the core works without an LLM.

> **Status: 0.1.0 alpha.** This is the first working slice. See [What works today](#what-works-today) for exactly what is implemented and what is still planned.

> **Responsible use.** OSINT-Scraper is for lawful, legitimate research and personal digital-footprint audits. It only accesses public pages; it respects `robots.txt`, rate limits and access controls, and will not bypass logins, CAPTCHAs, paywalls or other technical restrictions. It does not ingest breached or stolen data and has no automated-contact features. You are responsible for complying with applicable law (for example GDPR/POPIA) and website terms. Read [DISCLAIMER.md](DISCLAIMER.md) before use.

## What works today

| Area | Status |
| --- | --- |
| Guided + scripted `research` CLI | Implemented |
| Provider management (`list`, `test`, `set-key`, `set-model`, `enable`, `disable`) | Implemented |
| Search adapter: **Tavily** | Implemented |
| Extraction adapter: **Direct HTTP** (policy-bound fetch + readability extraction) | Implemented |
| LLM adapters: **OpenRouter**, **Ollama** | Adapters implemented; not yet called by the research pipeline |
| Query planning (deterministic families, sensitive-query gating) | Implemented |
| Per-run budgets: queries, pages, elapsed time | Implemented |
| Deduplication (canonical URLs) + content-addressed evidence blobs | Implemented |
| Policy-bound fetcher: robots.txt, SSRF guard, redirect re-validation, size/content-type limits, per-host delay | Implemented |
| SQLite session history + append-only audit events | Implemented |
| Sensitive-data policy matrix, email + international phone detection, redaction before storage | Implemented (v0.1 detectors) |
| Reports: terminal, Markdown, JSON, redaction controls | Implemented |
| Session deletion including unreferenced evidence blobs | Implemented |
| Output validation: ruff, mypy, pytest suite, CI | Implemented |
| Cost ledger + budget caps | Partial: call logs exist; price table/caps not enforced yet |
| Identity resolution, claim verification, contradictions | Planned (Phase 4) |
| LLM-assisted planning/extraction wired into the engine | Planned (Phase 4) |
| TinyFish extraction adapter | Planned (pending verification of current API) |
| Evidence archive ZIP, screenshot capture, raw-snapshot TTL cleanup | Planned |
| Remediation register, request templates, status tracker | Planned (Phase 5) |
| Optional Playwright browser extractor | Planned |

## Install

Requirements: Linux, Python 3.12 or newer, and [uv](https://docs.astral.sh/uv/) (recommended) or pip.

```bash
git clone https://github.com/NpcD3X/OSINT-Scraper.git
cd OSINT-Scraper
uv sync --extra dev
uv run osint-scraper doctor
```

Or install it as a standalone tool:

```bash
uv tool install .
osint-scraper --help
```

## Configure providers

API keys are read from environment variables first, then the OS keyring. They are never written to `config.toml`, the database, logs or reports.

```bash
export TAVILY_API_KEY="tvly-..."          # search (required for live research today)
export OPENROUTER_API_KEY="sk-or-..."     # optional LLM provider
uv run osint-scraper providers list
```

Store keys in the OS keyring instead:

```bash
uv run osint-scraper providers set-key tavily
uv run osint-scraper providers set-key openrouter
uv run osint-scraper providers set-model openrouter "your-chosen-model"
uv run osint-scraper providers set-model ollama "llama3.2"
uv run osint-scraper providers test http
uv run osint-scraper providers test tavily   # runs one minimal search; may use one credit
```

If the keyring is unavailable (common on headless Linux), use environment variables. Keyring reads time out quickly so a missing secret service never hangs the CLI.

## Run research

Guided mode walks through target, purpose, subject relationship, explicit sensitive-data consent, depth and jurisdiction:

```bash
uv run osint-scraper research
```

Scripted mode requires explicit options, including `--sensitive-consent`:

```bash
uv run osint-scraper research \
  --target "Jane Doe" \
  --type person \
  --context "Example Corp" \
  --purpose personal_audit \
  --relationship self \
  --depth quick \
  --sensitive-consent no \
  --jurisdiction GDPR
```

`--type` accepts `person`, `company`, `username`, `email`, `phone`, `domain`, `address`. `--purpose` accepts `personal_audit`, `company_audit`, `public_company_research`, `other`. `--depth` accepts `quick`, `standard`, `deep`.

### Sensitive-data policy

Consent is session-specific, recorded in the database and included in reports.

| Purpose / relationship | Consent = YES | Consent = NO |
| --- | --- | --- |
| Personal audit, `self` or `authorised` | **Full scope.** Personal-sensitive findings are stored locally in full, shown in the local terminal; exports stay redacted unless `--include-sensitive` is passed. | Nothing sensitive is stored; detected values are redacted before storage. |
| Company audit / public company / other, or `third_party` | **Professional-only scope.** Personal-sensitive values are redacted before storage; no sensitive findings are recorded. | Nothing sensitive is stored. |

- Credentials and authentication secrets are never stored.
- Raw HTML snapshots are off by default and are only stored under full scope when `reporting.include_raw_snapshots = true`.
- External LLM egress for sensitive content requires separate consent; the v0.1 pipeline does not call an LLM at all.
- If the search provider or a site is unreachable or blocked, the source is listed with its status; blocked requests are never bypassed or retried through another provider.

## Sessions and reports

```bash
uv run osint-scraper sessions list
uv run osint-scraper sessions show <session-id>
uv run osint-scraper sessions report <session-id> --format markdown
uv run osint-scraper sessions report <session-id> --format json --output report.json
uv run osint-scraper sessions report <session-id> --format markdown --include-sensitive
uv run osint-scraper sessions delete <session-id> --yes
```

- Markdown and JSON exports are **redacted by default**. `--include-sensitive` only takes effect for full-scope sessions.
- Export files are written with `0600` permissions.
- `sessions delete` removes the session's database rows and any evidence blobs no longer referenced anywhere.
- JSON reports use the versioned `report-v1` schema.

Other commands:

```bash
uv run osint-scraper doctor          # local diagnostics; no network calls, no keys printed
uv run osint-scraper config show     # effective non-secret config as TOML
uv run osint-scraper config path     # config/data locations
```

## How a run works

```
CLI → session + consent record → query planner (deterministic)
    → search adapter (Tavily) → canonical URL dedupe
    → policy-bound fetch (robots.txt, SSRF guard, limits)
    → readable-text extraction → sensitive detection → consent gate/redaction
    → SHA-256 content-addressed blob store + SQLite records
    → terminal / Markdown / JSON report
```

- **QUICK / STANDARD / DEEP** presets control query, page and time limits. Defaults are 10 queries / 25 pages / 5 minutes, 40 / 100 / 15 minutes, and 120 / 300 / 30 minutes. Users can change them in `config.toml`.
- When a limit is reached the run ends gracefully as `partial` and the report says so.
- Lead expansion from discovered identifiers, LLM-assisted planning/extraction, identity matching, corroboration and remediation are not yet wired into the pipeline; see [docs/roadmap.md](docs/roadmap.md).

## Data and privacy

- Default locations follow XDG: `~/.config/osint-scraper/` for config and `~/.local/share/osint-scraper/` for the SQLite database, evidence blobs and logs. Set `OSINT_SCRAPER_HOME` to keep everything under one directory.
- Directories are created with `0700` permissions; config, database, logs, blobs and exports use `0600`.
- No telemetry, no cloud storage requirement, no automatic report sharing. Outbound network traffic only goes to configured providers and the public pages being researched.
- The SQLite database is not encrypted at rest. Use full-disk encryption for sensitive local archives; see [docs/threat-model.md](docs/threat-model.md).

## Documentation

- [Architecture](docs/architecture.md)
- [Configuration](docs/configuration.md)
- [Usage](docs/usage.md)
- [Providers](docs/providers.md)
- [Threat model](docs/threat-model.md)
- [Roadmap](docs/roadmap.md)
- [Security policy](SECURITY.md)
- [Contributing](CONTRIBUTING.md)
- [Disclaimer](DISCLAIMER.md)
- [Architecture decision records](docs/adr/)

## Development

```bash
uv sync --extra dev
uv run ruff check src tests
uv run mypy src
uv run pytest
```

Tests never make live network requests: provider calls use `httpx.MockTransport`, DNS uses a fake resolver, and the research engine is exercised end-to-end with a deterministic mock search provider and local HTML fixtures.

## Licence

GNU Affero General Public License v3.0 (AGPL-3.0). See [LICENSE](LICENSE). The licence covers this application's source code; it does not grant permission to use third-party websites or data in violation of their terms or applicable law.
