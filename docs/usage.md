# Usage

All commands accept `--help`. Run `osint-scraper doctor` after installation to check paths, database, configuration and provider readiness. If you installed from a source checkout with `uv sync`, either activate `.venv` or prefix commands with `uv run`.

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
5. Choose depth (QUICK / STANDARD / DEEP).
6. If at least one LLM provider is ready (key and model configured), choose whether to use one for evidence-quoted claim extraction, or `No LLM — deterministic only`. If an **external** LLM is selected and the session has full sensitive scope, an extra explicit question asks whether stored text that may contain sensitive values may be sent to that provider for this session (default: no).
7. Choose legal context (default `GDPR`).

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

Add optional LLM claim extraction with `--llm-provider`:

```bash
# Local Ollama (page text stays on the machine)
osint-scraper research \
  --target "Jane Doe" --type person --purpose personal_audit --relationship self \
  --depth standard --sensitive-consent no --llm-provider ollama

# External OpenRouter (page text goes to OpenRouter and the chosen model provider)
osint-scraper research \
  --target "Jane Doe" --type person --purpose personal_audit --relationship self \
  --depth standard --sensitive-consent no --llm-provider openrouter

# Full-scope personal audit: explicitly allow external LLM egress of stored text that
# may contain sensitive values for this session only (default: no)
osint-scraper research \
  --target "Jane Doe" --type person --purpose personal_audit --relationship self \
  --depth standard --sensitive-consent yes \
  --llm-provider openrouter --external-ai-sensitive-consent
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
| `--llm-provider` | Optional LLM provider for claim extraction (`ollama` local, `openrouter` external). Omit for deterministic-only mode. |
| `--external-ai-sensitive-consent` | Flag (default off). Permits sending stored text that may contain sensitive values to an **external** LLM. Only effective in full sensitive scope; otherwise a note is printed and consent is recorded as not granted. |

A run prints the terminal report and the session ID. If a configured limit or a query error stops remaining work, the status is `partial` and a note is shown; if the search provider rejects credentials or quotas, the session is marked `failed` and the command exits 1 (the partial record remains stored). LLM errors never fail or abort the run: they are counted in the summary and logged in `provider_calls`.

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
6. **If an LLM provider is configured for the run:** each extracted page is passed to `LLMClaimExtractor` (truncated to `llm.max_input_chars` characters per page, default 12,000) with a strict JSON schema and prompt-injection-resistant instructions. The model returns atomic claims with a verbatim `quote`, `category`, `subject`, `predicate`, `object` and `confidence`.
   - Each quote is checked as an **exact substring** of the text the model was shown; its character span is computed from the stored text. Claims with fabricated/altered quotes, invalid categories, redaction markers in the quote, or beyond `llm.max_claims_per_page` (default 25) are rejected and counted.
   - Accepted claims are stored as findings with `extraction_method = "llm"`, `verification_status = "directly_supported"` and the verified evidence quote. The LLM's confidence is clamped to 0–1.
   - **Egress rule:** outside full scope the stored text is already redacted, so that redacted text may be sent to an external LLM. In full scope, **all** pages are **skipped** for external LLM providers unless `--external-ai-sensitive-consent` was granted, because raw stored text may contain sensitive values even when detectors miss them. Local providers (Ollama) are not subject to this external-egress skip.
   - Token usage (`total_tokens`, when reported by the provider) and latency are recorded in `provider_calls` with `kind = "llm"`.

Without `--llm-provider` (and when choosing "No LLM" in guided mode), step 6 is skipped entirely and no claims are produced; the rest of the pipeline is unchanged. Rule-based deterministic claim patterns are a planned addition.

### Findings

The report's **Findings** section can contain two kinds:

- **Detector findings** (`extraction_method = "sensitive_detector"`, category `sensitive_personal`, sensitivity `restricted`): stored only in full scope with sensitive consent; redacted in exports by default.
- **LLM claims** (`extraction_method = "llm"`): categories from the claim taxonomy (professional, employment, affiliation, social_profile, publication, business, corporate_registry, media, regulatory, photograph, other), sensitivity `public` or `professional`. Verification proves the quoted text exists verbatim in the source; it does not prove the claim is true, complete or representative. Reports state this explicitly and should be treated as machine-extracted leads.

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

See [providers.md](providers.md) for each built-in adapter, its egress and what `test` does. LLM providers must be `ready` (key where required, and a model configured) before they appear in the guided LLM menu or can be selected with `--llm-provider`.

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
| 1 | Runtime error (missing provider key/model, failed session, unknown session, provider test failure, LLM provider not ready) |
| 2 | Invalid usage/options (missing scripted options, invalid enum value, invalid consent value, bad `--format`) |

## Interpreting reports

Reports list only the queries and sources examined in that session. A source marked `blocked_robots`, `blocked_policy`, `unsupported`, `fetch_failed` or `extraction_failed` was not read. Presence of a URL does not mean it contains relevant or accurate information. LLM claims whose quotes could not be verified are rejected and counted in `claims_rejected`; accepted claims are evidence-linked leads, not established facts. Reports state these limitations explicitly.
