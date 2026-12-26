# OSINT-Scraper

[![CI](https://github.com/NpcD3X/OSINT-Scraper/actions/workflows/ci.yml/badge.svg)](https://github.com/NpcD3X/OSINT-Scraper/actions/workflows/ci.yml)

Local-first, evidence-based OSINT and digital-footprint research for the terminal.

OSINT-Scraper searches public information about a target (person, company, username, email, phone, domain or address), extracts and stores what it finds with provenance, and produces structured reports. It is built to be provider-independent: search, extraction and LLM backends are separate adapters, and the core works without an LLM. When an LLM is enabled, it can extract factual claims — but only claims whose supporting quote is verified verbatim in the stored page text.

> **Status: 0.1.0 alpha.** This is an early working slice. See [What works today](#what-works-today) for exactly what is implemented and what is still planned.

> **Responsible use.** OSINT-Scraper is for lawful, legitimate research and personal digital-footprint audits. It only accesses public pages; it respects `robots.txt`, rate limits and access controls, and will not bypass logins, CAPTCHAs, paywalls or other technical restrictions. It does not ingest breached or stolen data and has no automated-contact features. You are responsible for complying with applicable law (for example the GDPR or other applicable privacy and data-protection laws) and website terms. Read [DISCLAIMER.md](DISCLAIMER.md) before use.

## What works today

| Area | Status |
| --- | --- |
| Guided + scripted `research` CLI | Implemented |
| Provider management (`list`, `test`, `set-key`, `set-model`, `enable`, `disable`) | Implemented |
| Search adapters: **Tavily**, **TinySearch (TinyFish)** | Implemented |
| Extraction adapters: **Direct HTTP** (policy-bound fetch + readability), **TinyFetch (TinyFish)** fallback | Implemented |
| LLM adapters: **OpenRouter**, **Ollama** | Implemented |
| Optional LLM claim extraction with strict JSON schema, exact-quote verification and external-LLM egress gating | Implemented |
| Deterministic-only mode (no LLM required) | Implemented |
| Query planning (deterministic families, sensitive-query gating) | Implemented |
| Per-run budgets: queries, pages, elapsed time, soft cost caps | Implemented |
| Retries with exponential backoff + jitter, `Retry-After`, per-provider circuit breaker | Implemented |
| Search provider fallback chain (`research.search_fallback`, e.g. TinySearch → Tavily) | Implemented (default prefers TinySearch when both keys are configured) |
| Bounded concurrent page fetching (`research.concurrency`) with per-host politeness locks | Implemented |
| Deduplication (canonical URLs) + content-addressed evidence blobs | Implemented |
| Policy-bound fetcher: robots.txt, SSRF guard, redirect re-validation, size/content-type limits, per-host delay | Implemented |
| SQLite session history + append-only audit events | Implemented |
| Sensitive-data policy matrix, consent-gated redaction before storage | Implemented (v0.2 detectors) |
| Reports: terminal, Markdown, JSON, redaction controls | Implemented |
| Session deletion including unreferenced evidence blobs | Implemented |
| Output validation: ruff, mypy, pytest suite, CI | Implemented |
| Cost ledger + soft budget caps (`per_run_usd`/`monthly_usd`, user-configured pricing, warnings) | Implemented (soft caps; no hardcoded vendor prices; TinyFetch failures/usage logged, pre-run warnings include TinyFetch) |
| Rule-based deterministic claim extraction (when no LLM provider is selected) | Implemented (conservative sentence patterns) |
| Deterministic identity-link proposals + CLI review queue (confirm/reject, audit trail, never auto-merged) | Implemented |
| Source reliability tiers, cross-source claim corroboration, contradiction detection | Implemented (heuristic v1) |
| Remediation register, removal guidance, request drafts, status tracker and recheck | Implemented (draft-only; `verified_removed` only via recheck) |
| Reporting: methodology, coverage gaps, claim-verification and privacy-exposure summaries | Implemented |
| Sensitive data: email, phone, labelled DOB/address/identifier detection; credential-like spans always redacted (values never stored) | Implemented (conservative v0.2 detectors) |
| Evidence archive ZIP + SHA-256 manifest + `sessions verify-archive` | Implemented |
| Raw-snapshot TTL retention (`reporting.snapshot_ttl_days`, auto-prune and `sessions prune-snapshots`) | Implemented |
| Near-duplicate page detection (SimHash, `sources.status = duplicate`, no duplicate claims/findings) | Implemented (configurable threshold) |
| Bounded lead expansion from discovered identifiers (depth `max_expansion_rounds`, `research.max_expansion_queries_per_round`, per-kind `research.lead_caps`, full-scope contact gating) | Implemented (public domains/handles/orgs + full-scope email/phone; review with `sessions leads`/`dismiss-lead`/`restore-lead`; leads are candidates, never auto-merged) |
| Property-based tests (Hypothesis), prompt-injection fixtures, CI dependency audit + licence check | Implemented |
| Screenshot capture, optional Playwright browser extractor, persistent search cache | Planned |

## Installation

### Requirements

- Linux (tested on Ubuntu/Debian-family systems; other Linux distributions with Python 3.12+ should work)
- **Python 3.12 or newer** (3.12 and 3.13 are tested in CI)
- One of: [uv](https://docs.astral.sh/uv/) (recommended), [pipx](https://pipx.pypa.io/), or pip inside a virtual environment
- Network access to GitHub/PyPI for installation, and to your chosen providers and public pages at runtime
- Optional: an OS keyring (Secret Service) if you want to store API keys outside environment variables. Headless setups can use environment variables instead.

Check your Python version first:

```bash
python3 --version    # should be 3.12 or newer
```

### Option A — Install as an isolated command with uv (recommended)

Install `uv` if you do not have it:

```bash
curl -LsSf https://astral.sh/uv/install.sh | sh
# Make sure ~/.local/bin is on your PATH, then reopen your shell or:
export PATH="$HOME/.local/bin:$PATH"
```

Install the latest `main` directly from GitHub:

```bash
uv tool install "git+https://github.com/NpcD3X/OSINT-Scraper.git"
osint-scraper --version
osint-scraper doctor
```

Or install from a local clone:

```bash
git clone https://github.com/NpcD3X/OSINT-Scraper.git
cd OSINT-Scraper
uv tool install .
osint-scraper --version
```

`uv tool install` places the `osint-scraper` executable in `~/.local/bin` (make sure that directory is on your `PATH`). `uv` manages Python itself if needed.

### Option B — Install with pipx

```bash
python3 -m pip install --user pipx
python3 -m pipx ensurepath          # reopen the shell afterwards
pipx install "git+https://github.com/NpcD3X/OSINT-Scraper.git"
osint-scraper --version
```

### Option C — Install from source in a virtual environment

Use this if you want the development tools and test suite:

```bash
git clone https://github.com/NpcD3X/OSINT-Scraper.git
cd OSINT-Scraper
uv sync --extra dev
source .venv/bin/activate          # optional; otherwise prefix commands with `uv run`
osint-scraper doctor
```

Without `uv`, use a standard virtual environment with pip:

```bash
git clone https://github.com/NpcD3X/OSINT-Scraper.git
cd OSINT-Scraper
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install .
osint-scraper doctor
```

For development installs with pip, use `python -m pip install -e ".[dev]"` instead.

### First-run setup

```bash
# 1. Check local directories, database, config and provider readiness (no network calls)
osint-scraper doctor

# 2. Configure a search provider key (required for live research today)
export TINYFISH_API_KEY="tf-..."            # preferred: TinySearch (+ TinyFetch fallback)
export TAVILY_API_KEY="tvly-..."            # or Tavily (explicit / fallback)
#    or store them in the OS keyring:
#    osint-scraper providers set-key tinysearch
#    osint-scraper providers set-key tavily

# 3. Optional: configure an LLM for claim extraction
export OPENROUTER_API_KEY="sk-or-..."        # external provider
osint-scraper providers set-model openrouter "your-chosen-model"
#    or local Ollama (no API key):
osint-scraper providers set-model ollama "llama3.2"

# 4. Confirm providers
osint-scraper providers list
osint-scraper providers test http

# 5. Start a guided research session
osint-scraper research
```

Follow the [Troubleshooting](#troubleshooting) section below if a step fails.

### Updating and uninstalling

| Installed with | Update | Uninstall |
| --- | --- | --- |
| `uv tool install "git+..."` | `uv tool upgrade osint-scraper` | `uv tool uninstall osint-scraper` |
| `uv tool install .` (local clone) | `git pull` then `uv tool install --force .` | `uv tool uninstall osint-scraper` |
| `pipx install "git+..."` | `pipx upgrade osint-scraper` | `pipx uninstall osint-scraper` |
| Source checkout + `uv sync` | `git pull` then `uv sync --extra dev` | remove the clone and `.venv` |

To remove local research data (sessions, evidence blobs, logs, config and exports):

```bash
# Prefer deleting sessions through the CLI while you still have it installed:
osint-scraper sessions delete <session-id> --yes
# Remove all remaining app data and configuration (irreversible):
rm -rf ~/.config/osint-scraper ~/.local/share/osint-scraper
# If you set OSINT_SCRAPER_HOME, remove that directory instead.
```

### Troubleshooting

- **`osint-scraper: command not found`** — ensure the tool directory is on your `PATH` (`export PATH="$HOME/.local/bin:$PATH"`), then reopen your shell or reload its profile.
- **`No search provider is ready`** — set `TAVILY_API_KEY` (or `OSINT_SCRAPER_TAVILY_API_KEY`), or run `osint-scraper providers set-key tavily`, then check `osint-scraper providers list`.
- **Keyring prompt hangs or fails on a server/container** — use environment variables instead. Keyring reads time out quickly and fall back to env vars; writes may take longer before reporting an error.
- **`Python 3.12 or newer is required`** — install a newer Python (for `uv`, run `uv python install 3.12`) and reinstall the tool.
- **No claims are extracted** — claim extraction is opt-in: pass `--llm-provider ollama` (local) or `--llm-provider openrouter` (external), or choose an LLM in the guided flow after configuring a model. Without an LLM the tool still runs deterministically and saves sources/sensitive findings.
- **External LLM claims are skipped in a full-scope session** — when sensitive discovery is enabled for a self/authorised personal audit, no page text is sent to an external LLM unless you explicitly pass `--external-ai-sensitive-consent` (or answer yes in the guided flow). Use local Ollama or grant consent for that session if appropriate.
- **`Cost warning: pricing is not set`** — you configured a cost cap but did not set rates for an active provider. Add `[providers.<name>.pricing]` rates (see [Cost caps and budgets](#cost-caps-and-budgets)); until then those calls are recorded as cost-unknown and the cap cannot stop them.
- **`status: partial`** — a configured query/page/time/cost budget was reached or a recoverable query failure occurred. Results collected so far are saved and reported.
- **`sessions verify-archive` reports a SHA-256 or size mismatch** — the archive was modified, truncated or corrupted after export; do not trust its reports or evidence blobs. Re-export from the local database and compare hashes.
- **Raw snapshots are missing after some time** — `reporting.snapshot_ttl_days` (default 30) prunes raw HTML snapshots older than the TTL at the end of each run; extracted text evidence is kept. Use `sessions prune-snapshots --dry-run` to inspect. Set the TTL to `0` to disable automatic pruning.
- **Inspect paths** — run `osint-scraper config path` and `osint-scraper config show` (the latter never shows secrets).

## Configure providers

API keys are read from environment variables first, then the OS keyring. They are never written to `config.toml`, the database, logs or reports.

```bash
export TAVILY_API_KEY="tvly-..."          # search provider (primary)
export TINYFISH_API_KEY="tf-..."          # optional: TinySearch + TinyFetch adapters
export OPENROUTER_API_KEY="sk-or-..."     # optional LLM provider
osint-scraper providers list
```

Store keys in the OS keyring instead:

```bash
osint-scraper providers set-key tavily
osint-scraper providers set-key tinysearch     # one TinyFish key serves tinysearch + tinyfetch
osint-scraper providers set-key openrouter
osint-scraper providers set-model openrouter "your-chosen-model"
osint-scraper providers set-model ollama "llama3.2"
osint-scraper providers test http
osint-scraper providers test tavily       # runs one minimal search; may use one credit
osint-scraper providers test tinysearch   # one minimal TinySearch request (plan allowance)
osint-scraper providers test tinyfetch    # one small TinyFetch request (plan allowance)
osint-scraper providers test openrouter
osint-scraper providers test ollama
```

**TinySearch** is the preferred live search adapter when its key is configured (it is listed before Tavily, so the default "first ready" search provider is TinySearch; TinyFish's free plan has a much larger allowance than Tavily's ~1,000 credits, at some query latency cost). To fall back to Tavily when TinySearch fails, set `research.search_fallback = ["tavily"]`; to use Tavily as primary instead, pass `--search-provider tavily`. **TinyFetch** is used automatically as an extraction fallback when a TinyFish key is configured and enabled: direct HTTP still runs first, and TinyFetch is only tried when the direct fetch was policy-allowed but returned unsupported/empty/thin content (below `research.extraction_fallback_min_chars`, default 200). Robots-disallowed, private-address, HTTP-error or otherwise policy-blocked URLs are **never** sent to TinyFish. Successful TinyFetch fallback calls are logged in `provider_calls` and, when `[providers.tinyfetch.pricing]` is configured, counted in the cost ledger/soft caps; retryable TinyFish provider errors during fallback are retried with the standard backoff/breaker policy, and every failed TinyFetch attempt is logged as a failed `provider_calls` row. When a cost cap is configured without TinyFish pricing, the pre-run cost warnings now include the `tinyfetch` extraction fallback as well.

If the keyring is unavailable (common on headless Linux), use environment variables. Keyring reads time out quickly so a missing secret service never hangs the CLI. See [docs/providers.md](docs/providers.md) for endpoints, egress, fallback rules and costs.

## Run research

Guided mode walks through target, purpose, subject relationship, explicit sensitive-data consent, depth, optional LLM selection (when a provider is ready) and jurisdiction:

```bash
osint-scraper research
```

Scripted mode requires explicit options, including `--sensitive-consent`:

```bash
osint-scraper research \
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

### Optional LLM claim extraction

Add `--llm-provider` to extract factual claims from each fetched page. Without it the run is deterministic-only and produces no claims. Models are configured with `osint-scraper providers set-model`, not a per-run flag.

```bash
# Local: page content stays on your machine (Ollama must be running with the model installed)
osint-scraper research \
  --target "Jane Doe" --type person --purpose personal_audit --relationship self \
  --depth standard --sensitive-consent no \
  --llm-provider ollama

# External provider (OpenRouter): queries/page text go to OpenRouter and the chosen model provider
osint-scraper research \
  --target "Jane Doe" --type person --purpose personal_audit --relationship self \
  --depth standard --sensitive-consent no \
  --llm-provider openrouter

# Full-scope personal audit: allow sending stored text that may contain sensitive values
# to an EXTERNAL LLM provider for this session only (off by default)
osint-scraper research \
  --target "Jane Doe" --type person --purpose personal_audit --relationship self \
  --depth standard --sensitive-consent yes \
  --llm-provider openrouter --external-ai-sensitive-consent
```

How claims are handled:

- The LLM receives at most `llm.max_input_chars` characters per page (default 12,000) plus strict JSON-schema instructions; page text is marked as untrusted data and the model has no tools.
- A claim is stored only if its `quote` is an **exact substring** of the text the model was shown. The accepted quote and its character span are stored with the claim; claims with missing, altered or fabricated quotes are rejected and counted in the summary.
- Accepted claims are findings with `extraction_method: "llm"` and `verification_status: "directly_supported"`. Verification proves the quote exists, not that the claim is true, complete or unbiased; reports label claims as machine-extracted leads.
- LLM failures (provider error, malformed JSON) never abort a research run: the source is kept, the error is counted and logged in `provider_calls`, and the run continues.
- **Egress rule:** when no/limited sensitive consent is given, the stored text is already redacted before any LLM sees it. For a full-scope session, **all** pages are skipped for external LLM providers unless `--external-ai-sensitive-consent` is granted, because raw stored text may contain sensitive values even if a detector missed them. Local Ollama is never blocked by this external-egress rule but still obeys the session's consent scope.
- Claim categories exclude `sensitive_personal`; sensitive data is handled separately by detectors.

### Cost caps and budgets

Costs are estimated **locally from rates you configure** — no vendor prices are hardcoded. Add pricing to `config.toml` (paths: `osint-scraper config path`) and optional caps:

```toml
[budget]
per_run_usd = 2.0
monthly_usd = 20.0

[providers.tavily.pricing]
per_call_usd = 0.005          # example only — use your provider's current price
# per_unit_usd = 0.0          # optional: per returned search hit

[providers.tinysearch.pricing]
per_call_usd = 0.0            # example: TinyFish free-plan allowance (use your own rate)

[providers.tinyfetch.pricing]
per_call_usd = 0.0            # example: TinyFish free-plan allowance (use your own rate)

[providers.openrouter.pricing]
input_per_million_usd = 0.50  # example only
output_per_million_usd = 1.50 # example only
```

- Each successful search/LLM/TinyFetch call records estimated `cost_usd` plus units (hits, tokens, or 1 per TinyFetch URL) in the local call ledger; failed attempts (including failed TinyFetch attempts) record no cost but are logged in `provider_calls`.
- `per_run_usd` and `monthly_usd` (current UTC calendar month) are **soft caps**: once recorded known spend reaches the effective cap, no new search queries are scheduled and LLM extraction is skipped for remaining pages (`llm_skipped_budget`). Calls already in flight can overshoot slightly; local Ollama defaults to `per_call_usd = 0.0`. Caps are checked at search/LLM call boundaries; an in-flight TinyFetch fallback is not cancelled mid-call.
- If a cap is configured without pricing for an active provider (search, LLM, or a ready TinyFetch extraction fallback), calls are marked cost-unknown (`cost_unknown_calls`) and the report prints a cost warning. A cap configured without pricing is advisory only. Setting `per_call_usd = 0.0` is valid when you rely on TinyFish's free allowance; no vendor prices are hardcoded.
- Full details and formulas: [docs/configuration.md](docs/configuration.md#cost-ledger-and-budget-caps).

### Resilience and concurrency

- **Retries:** transient/rate-limited search and LLM errors are retried up to 3 attempts (configurable via `[research.retry]`) with exponential backoff + jitter and `Retry-After` support; auth/quota/bad-response errors are not retried. Every failed attempt is logged in `provider_calls`.
- **Circuit breaker:** after repeated retryable failures a provider's circuit opens for the run and calls fail fast; after a cooldown one half-open trial is allowed. Search falls back to providers listed in `research.search_fallback` (e.g. `["tavily"]` with TinySearch primary); TinyFetch fallback is handled by the extraction router (with its own retry/breaker for TinyFish provider errors) and is never used to bypass policy blocks.
- **Concurrency:** unique pages for a query are processed by up to `research.concurrency` tasks (default 4); same-host requests still wait for the per-host politeness delay. Budgets and dedupe happen before scheduling.

### Sensitive-data policy

Consent is session-specific, recorded in the database and included in reports.

| Purpose / relationship | Consent = YES | Consent = NO |
| --- | --- | --- |
| Personal audit, `self` or `authorised` | **Full scope.** Personal-sensitive findings are stored locally in full, shown in the local terminal; exports stay redacted unless `--include-sensitive` is passed. | Nothing sensitive is stored; detected values are redacted before storage. |
| Company audit / public company / other, or `third_party` | **Professional-only scope.** Personal-sensitive values are redacted before storage; no sensitive findings are recorded. | Nothing sensitive is stored. |

- **Detectors (conservative, label-gated):** personal email, international phone, explicitly labelled dates of birth, single-line labelled postal addresses, and labelled national identifiers (national ID/identity number, SSN, passport, driver's licence, tax ID). In limited/no scope all detected spans (and credential-like spans) are replaced with `[REDACTED:<category>]` before hashing/storage; in full scope PII findings are stored with exact spans and become remediation items.
- **Credentials and authentication secrets are never stored.** A separate detector finds private-key blocks, common token formats and `password: …`/`api_key = …` assignments; only spans are kept (never the value), they are redacted in **every** scope (including full scope and raw HTML snapshots before storage), never become findings/remediation items, and the audit trail records only a content-free `credentials_redacted` count.
- Raw HTML snapshots are off by default and are only stored under full scope when `reporting.include_raw_snapshots = true`; snapshots are subject to `reporting.snapshot_ttl_days` pruning.
- Near-duplicate pages (SimHash similarity `>= research.near_duplicate_threshold`, default 0.92, for text `>= research.near_duplicate_min_chars`, default 200) are stored as evidence with source status `duplicate` but do not produce duplicate sensitive findings, remediation items or claims. Set the threshold to `0` to disable.
- Lead expansion reads the stored (already redacted outside full scope) text and claim objects; credentials, DOB/address/national-ID detections, platform domains and target-owned domains are never leads. Full-scope email/phone leads exist only with explicit sensitive consent and stay redacted in default exports; `leads` are never auto-confirmed as identity links.
- External LLM egress in a full-scope session requires separate session consent for all page text; outside full scope external providers receive redacted text. Local Ollama keeps text on your machine.
- If the search provider or a site is unreachable or blocked, the source is listed with its status; blocked requests are never bypassed or retried through another provider.

## Sessions and reports

```bash
osint-scraper sessions list
osint-scraper sessions show <session-id>
osint-scraper sessions report <session-id> --format markdown
osint-scraper sessions report <session-id> --format json --output report.json
osint-scraper sessions report <session-id> --format markdown --include-sensitive
osint-scraper sessions archive <session-id> --output session.zip
osint-scraper sessions verify-archive session.zip
osint-scraper sessions prune-snapshots --dry-run
osint-scraper sessions leads <session-id> [--status all|new|used|dismissed]
osint-scraper sessions dismiss-lead <lead-id> [--reason "..."]
osint-scraper sessions restore-lead <lead-id>
osint-scraper sessions delete <session-id> --yes
```

- Reports include **Methodology**, **Coverage and gaps**, **Leads**, **Claim verification summary** (unconfirmed claims are listed), and **Privacy exposure summary** sections in addition to Session/Summary/Queries/Sources/Findings/Contradictions/Identity/Remediation. For a full-scope session with raw snapshots you may see `raw_snapshots_pruned`; credential-like spans are reported only as a count (`credentials_redacted`) and never as values.
- **Lead expansion:** after each research round, public identifiers from the freshly extracted, stored text become leads (`domain`, `handle`, `organisation`); in full scope only, detected email addresses and phone numbers also become leads. Depth presets set `max_expansion_rounds` (QUICK 0, STANDARD 1, DEEP 3), `research.max_expansion_queries_per_round` (default 5; 0 disables) caps leads used per round, `[research.lead_caps]` sets per-source caps per kind (`domain`, `handle`, `organisation`, `email`, `phone`; defaults 4/4/4/3/3) and in total (`max_per_source`, default 20), and all normal query/page/time/cost budgets still apply. Expansion queries are tagged `expansion_<kind>` and use `site:<domain> "<target>"`, `"@handle" "<target>"`, `"<email>"`, `"<phone>"` or `"<target>" "<organisation>"`. Leads are search candidates, not confirmed identities, and no automated contact is performed. Email/phone leads and their derived query text are redacted in default exports (`[REDACTED:sensitive]`) and shown only in full-scope local views / `--include-sensitive` exports.
- **Lead review:** `sessions leads <session-id> [--status all|new|used|dismissed]` lists leads with status, source, review time and reason; `sessions dismiss-lead <lead-id> [--reason "..."]` marks an unused (`new`) lead `dismissed` (used leads cannot be dismissed); `sessions restore-lead <lead-id>` returns a dismissed lead to `new`. Dismissed leads are skipped by expansion; both review actions write `lead_dismissed`/`lead_restored` audit events (lead ID/kind/reason only, never the lead value) and store `reason`/`reviewed_at` on the lead.
- **Evidence archive (`sessions archive`):** writes a `0600` ZIP with `manifest.json` (schema `evidence-archive-v1`, SHA-256 + size for every member), `report.json`, `report.md` and referenced evidence blobs under `evidence/<sha256>.txt.gz`. It is **redacted by default**: non-full-scope stored blobs are already redacted and are included; a full-scope session's blobs (unredacted extracted text and raw HTML) are **omitted** unless `--include-sensitive` is passed. `sessions verify-archive` checks membership, unsafe/duplicate paths, sizes, SHA-256 digests and that `report.json`'s session id matches the manifest. Verification proves archive integrity, not that the underlying research is true.
- **Raw-snapshot retention:** raw HTML snapshots older than `reporting.snapshot_ttl_days` (default 30) are pruned automatically at the end of a run and via `sessions prune-snapshots [--days N] [--dry-run]`. Pruning clears the source's `raw_hash`, deletes the blob only if no source still references it, writes a `raw_snapshots_pruned` audit event, and never touches extracted-text blobs. TTL `0` disables pruning.
- The **Findings** section includes detector findings, verified LLM claims and rule-based deterministic claims, each with category, sensitivity, claim text, evidence quote, extraction method, verification status and source ID.
- The **Remediation** section lists privacy-exposure tracker items (sensitive findings in full-scope sessions). Commands:

```bash
osint-scraper remediation list <session-id>
osint-scraper remediation show <item-id>                       # details, guidance, request draft
osint-scraper remediation status <item-id> submitted --note "sent by email, ref 42"
osint-scraper remediation recheck <item-id>                    # refetch source URL under policy
osint-scraper remediation generate <session-id>                # create items for older sessions
```

  Drafts are generated locally for you to edit and send yourself — the tool never sends requests automatically. `submitted` is not proof of removal: only `remediation recheck` sets `verified_removed`, and only when the source URL fetch succeeds and no longer contains the exposed value (it verifies that URL at that time, not the whole web). If the recheck cannot fetch or parse the source, the item becomes `cannot_verify`; if the value is still found, `still_public`.
- **Verification v1:** claim findings are marked `corroborated` when the same subject/predicate/object appears on at least two independent registrable domains, `conflicting` when a **functional** subject/predicate has different objects (listed in the **Contradictions** section), and `single_source` otherwise. Multi-valued event/action predicates (`announced`, `launched`, `released`, `published`, `acquired`, `joined`, `works at`, `graduated from`, `provides`/`offers`, etc.) do not conflict when their objects differ; they are assessed per object. Sensitive detector findings stay `directly_supported`. Source reliability tiers (`primary`, `official`, `social_or_directory`, `unclassified`) and rationales are shown per source; unclassified is explicit and no authority score is invented. These are transparent heuristics, not fact-checking.
- **Identity section:** proposed links between sources (with score, level, signals) are shown alongside confirmed clusters. Links are **never auto-merged**; only links you confirm form clusters. Review from the CLI:

```bash
osint-scraper identity list <session-id>                     # proposed links (use --all for history)
osint-scraper identity clusters <session-id>                 # confirmed clusters + unmerged sources
osint-scraper identity confirm <link-id> --reason "same byline and name"
osint-scraper identity reject <link-id> --reason "different person"
```

- Markdown and JSON exports are **redacted by default**. `--include-sensitive` only takes effect for full-scope sessions.
- Export files are written with `0600` permissions.
- `sessions delete` removes the session's database rows, identity links and any evidence blobs no longer referenced anywhere.
- JSON reports use the versioned `report-v1` schema; claim fields, `identity` (links/clusters), `verification` (contradictions + `claim_summary`), `methodology`, `coverage`, `privacy_exposure`, `leads` and `queries[].redacted` are part of the schema.

Other commands:

```bash
osint-scraper doctor          # local diagnostics; no network calls, no keys printed
osint-scraper config show     # effective non-secret config as TOML
osint-scraper config path     # config/data locations
```

## How a run works

```
CLI → session + consent record → query planner (deterministic)
    → search adapter + retries/backoff/circuit breaker/fallback → canonical URL dedupe
    → bounded concurrent page workers (per-host politeness locks)
    → policy-bound fetch (robots.txt, SSRF guard, limits)
    → readable-text extraction; if policy-allowed but thin/unsupported → optional TinyFetch fallback
    → credential-like spans redacted (always) → sensitive detection → consent gate/redaction
    → near-duplicate check (SimHash) → SHA-256 content-addressed blob store + SQLite records
    → claims: LLM extraction (same retry/breaker) OR deterministic sentence patterns in no-LLM mode
      (near-duplicate sources are kept as evidence but skip findings/claims)
    → exact-quote verification → findings
    → after each round: discover leads from stored text/claims (per-kind [research.lead_caps]; full-scope contacts only)
      → unused "new" leads → next-round expansion queries (max_expansion_rounds, max_expansion_queries_per_round, budgets)
    → identity link proposals (never auto-confirmed) + human review queue
    → cross-source verification: single_source / corroborated / conflicting + contradictions
    → remediation items for sensitive findings (draft + guidance + status tracker)
    → raw-snapshot TTL pruning
    → soft cost-cap checks + local call ledger throughout
    → terminal / Markdown / JSON report (with methodology, coverage gaps, leads, claim and exposure summaries)
```

- **Rounds and lead expansion:** initial deterministic queries form round 0. After each round the runner discovers leads from sources created in that round (domains, `@handles`/social profile URLs, selected claim organisations, and email/phone in full scope only), applies `[research.lead_caps]` per-kind and total per-source caps, persists new ones as `status = new`, and turns at most `research.max_expansion_queries_per_round` unused `new` leads into expansion queries for the next round (dismissed and used leads are never used). `max_expansion_rounds` per preset bounds the number of expansion rounds (QUICK 0, STANDARD 1, DEEP 3); a lead becomes `used` only when its query is actually consumed from the query budget. Remaining query/page/time/cost budgets still apply, and if they block another expansion round the session ends `partial`. Leads from the final allowed round are recorded as `new` but not expanded. Expansion rounds write a count-only `lead_expansion_round` audit event; `leads_discovered`, `leads_used`, `expansion_queries_run` and `expansion_rounds_run` appear in the summary/coverage.

- **QUICK / STANDARD / DEEP** presets control query, page and time limits. Defaults are 10 queries / 25 pages / 5 minutes, 40 / 100 / 15 minutes, and 120 / 300 / 30 minutes. Users can change them in `config.toml`.
- **Claim modes:** selecting `--llm-provider` uses LLM claim extraction (with exact-quote verification). In deterministic no-LLM mode, conservative rule-based patterns extract explicit claims such as `works at`, `joined`, `founded in`, `headquartered in`, `acquired`, role-of statements and `published`. The full sentence is stored as the quote with exact offsets; sentences containing redaction markers are rejected.
- **Identity links:** after extraction, source pairs are scored with transparent signals (`author_matches_target`, `same_author`, `same_domain`, `context_match`, `title_mention`, `target_domain_anchor`, `handle_in_urls`). Pairs reaching at least the weak threshold are stored as `proposed` links; name-only mentions are never enough, and pairs whose only signals are `same_domain` + `title_mention` (different pages on the same publisher site) are not proposed — a link needs at least one stronger identity signal. Only `identity confirm` forms clusters; `identity reject` or re-review recalculates them, and decisions are audited.
- When a limit (including a cost cap) is reached the run ends gracefully as `partial` and the report says so.
- Near-duplicate detection compares the readable text of pages extracted in the same session; the first page is processed normally and later similar pages are recorded with `status = duplicate` and a reason naming the earlier source and similarity. Duplicate pages still have redacted evidence stored and still respect consent/raw-snapshot rules, but they do not create duplicate sensitive findings, remediation items or claims.
- Optional Playwright extraction, screenshots, persistent search-result caching, resuming expansion of reviewed `new` leads after a run, and extra remediation playbooks are not yet wired into the pipeline; see [docs/roadmap.md](docs/roadmap.md). Failed TinyFetch attempts are logged in `provider_calls` and excluded from cost (only successful calls are costed); TinyFish pricing still has to be configured by the user (no vendor prices are hardcoded; `per_call_usd = 0.0` is valid for the free allowance).

## Data and privacy

- Default locations follow XDG: `~/.config/osint-scraper/` for config and `~/.local/share/osint-scraper/` for the SQLite database, evidence blobs and logs. Set `OSINT_SCRAPER_HOME` to keep everything under one directory.
- Directories are created with `0700` permissions; config, database, logs, blobs and exports use `0600`.
- No telemetry, no cloud storage requirement, no automatic report sharing. Outbound network traffic only goes to configured providers (including the selected external LLM, if any) and the public pages being researched.
- Reports, Markdown/JSON exports and evidence archives are redacted by default; `--include-sensitive` only works for full-scope sessions and is still an explicit per-export opt-in. Sensitive email/phone leads and the expansion queries derived from them are redacted unless visibly included in a full-scope local view or explicit export. Archive files are written `0600` and carry a SHA-256 manifest verifiable with `sessions verify-archive`.
- Raw HTML snapshots (optional, full scope only) are removed after `reporting.snapshot_ttl_days` (default 30); extracted-text evidence is kept until you delete the session.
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
uv run ruff check src tests scripts
uv run mypy src
uv run pytest
uv run pip-audit
uv run python scripts/check_licenses.py
```

Tests (338) never make live network requests: provider calls use `httpx.MockTransport`, DNS uses a fake resolver, LLM tests use an in-memory fake provider, and the research engine is exercised end-to-end with a deterministic mock search provider and local HTML fixtures. Property-based tests use Hypothesis; prompt-injection fixtures cover the LLM claim extractor; CI runs lint, mypy, pytest on Python 3.12 and 3.13, `pip-audit` and the dependency licence check (allowlist in `scripts/check_licenses.py`).

## Licence

GNU Affero General Public License v3.0 (AGPL-3.0). See [LICENSE](LICENSE). The licence covers this application's source code; it does not grant permission to use third-party websites or data in violation of their terms or applicable law.
