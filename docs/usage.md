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
| `--search-provider` | Provider name; default is the first ready search provider (TinySearch when a TinyFish key is configured, otherwise Tavily) |
| `--llm-provider` | Optional LLM provider for claim extraction (`ollama` local, `openrouter` external). Omit for deterministic-only mode. |
| `--external-ai-sensitive-consent` | Flag (default off). Permits sending stored text that may contain sensitive values to an **external** LLM. Only effective in full sensitive scope; otherwise a note is printed and consent is recorded as not granted. |

A run prints the terminal report and the session ID. If a configured query/page/time/cost limit or a query error stops remaining work, the status is `partial` and a note is shown. Retryable search/LLM failures are retried with backoff/`Retry-After` and the circuit breaker (see [configuration.md](configuration.md)); every failed attempt is recorded. If search still fails after fallbacks with auth/quota errors, the session is marked `failed` and the command exits 1 (the partial record remains stored). LLM errors never fail or abort the run: they are counted in the summary and logged in `provider_calls`.

### What a run does

1. Deterministic query families are generated from the target and depth (4 queries for QUICK, 8 for STANDARD, all for DEEP). Contact-hunting queries for a person are only generated in full sensitive scope.
2. Each query is sent to the primary search provider (first ready in provider order: TinySearch, then Tavily) and retried on `transient`/`rate_limited` errors with exponential backoff + jitter honouring `Retry-After`, under a per-provider circuit breaker. On failure the configured `research.search_fallback` providers are tried in order (all failures, including auth/quota/circuit-open, move to the next provider), e.g. `["tavily"]` makes Tavily the fallback after TinySearch; use `--search-provider tavily` to force Tavily primary. The successful provider is recorded on the query; every failed attempt is a failed `provider_calls` row with latency and error. Search cost is estimated from user-configured pricing and recorded. Search hits are canonicalised and deduplicated.
3. Up to the page budget, unique URLs are fetched under the strict policy **with bounded concurrency** (`research.concurrency`, default 4) while same-host requests remain serialized by the fetcher's per-host delay lock:
   - `robots.txt` is fetched and honoured; 401/403/5xx or an unreachable robots file disallows the fetch.
   - Hostnames must resolve only to public IP addresses; every redirect is re-validated.
   - Only `text/html`, `application/xhtml+xml` and `text/plain` are accepted; size, redirect count, timeout and per-host delay limits apply.
   - **TinyFetch fallback (optional):** if a TinyFish key is configured (`TINYFISH_API_KEY` or keyring) and `providers.tinyfetch` is enabled, a policy-allowed direct fetch that is unsupported/empty/extraction-failed or yields fewer than `research.extraction_fallback_min_chars` (default 200) characters is retried through TinyFetch. URL validity, public DNS and robots.txt are re-checked before TinyFetch is called. Robots-disallowed/private/policy-blocked or HTTP-error primary results **never** fall back. The returned document records `extraction_provider = "tinyfetch"`; if the primary gave short usable text and TinyFetch fails, that short primary document is kept. Each successful TinyFetch call is logged/costed (`provider_calls`, `kind = extraction`); each failed attempt (including retry attempts) is logged as a failed `provider_calls` row with attempt number, latency and error and no cost.
   - Blocked, unsupported and failed sources are recorded with their reason and appear in the report.
4. Readable text and metadata are extracted. Credential-like spans (private-key blocks, common token formats, `password: …`/`api_key = …` assignments) are detected without keeping their values and are **always** redacted with `[REDACTED:credential]`. Supported PII is then detected: email addresses, international phone numbers, explicitly labelled dates of birth, single-line labelled postal addresses, and labelled national identifiers (national ID/identity number, SSN, passport, driver's licence, tax ID). Unless the session has full scope, all PII spans are also replaced with `[REDACTED:<category>]`. Redaction happens **before** hashing/storage. In full scope PII stays in stored text and becomes restricted findings; credentials never do.
5. A near-duplicate check (SimHash, `research.near_duplicate_threshold` default 0.92, `research.near_duplicate_min_chars` default 200) compares the page with earlier extracted pages in the run. A duplicate is stored as evidence with `status = duplicate`, redacted per scope, error naming the original source and similarity, and is skipped for sensitive findings, remediation items and claims (`sources_duplicate`). The extracted text is stored as a gzip blob addressed by SHA-256. Raw HTML is only stored in full scope with `reporting.include_raw_snapshots = true` and credentials are redacted from it before storage; raw snapshots older than `reporting.snapshot_ttl_days` (default 30) are pruned after the run.
6. **If an LLM provider is configured for the run:** each extracted page is passed to `LLMClaimExtractor` (truncated to `llm.max_input_chars` characters per page, default 12,000) with a strict JSON schema and prompt-injection-resistant instructions. The model returns atomic claims with a verbatim `quote`, `category`, `subject`, `predicate`, `object` and `confidence`. LLM calls use the same retry/backoff and circuit-breaker policy as search.
   - Each quote is checked as an **exact substring** of the text the model was shown; its character span is computed from the stored text. Claims with fabricated/altered quotes, invalid categories, redaction markers in the quote, or beyond `llm.max_claims_per_page` (default 25) are rejected and counted.
   - Accepted claims are stored as findings with `extraction_method = "llm"`, `verification_status = "directly_supported"` and the verified evidence quote. The LLM's confidence is clamped to 0–1.
   - **Egress rule:** outside full scope the stored text is already redacted, so that redacted text may be sent to an external LLM. In full scope, **all** pages are **skipped** for external LLM providers unless `--external-ai-sensitive-consent` was granted, because raw stored text may contain sensitive values even when detectors miss them. Local providers (Ollama) are not subject to this external-egress skip.
   - Token usage (`total_tokens`, when reported by the provider) and latency are recorded in `provider_calls` with `kind = "llm"`; estimated cost is recorded when pricing is configured.
7. **Cost caps:** if `budget.per_run_usd`/`budget.monthly_usd` is set, the effective cap is `min(per_run_usd, monthly remaining)` computed from current UTC-month recorded spend. Once recorded known spend reaches the cap, no new search queries are scheduled and remaining pages skip LLM extraction (`llm_skipped_budget`); the run is `partial` if work remained. Caps are soft at the call boundary: concurrent in-flight calls can overshoot slightly. Calls with no configured pricing record `cost_usd = null`, count in `cost_unknown_calls`, and produce `cost_warnings` when a cap is configured; the pre-run warning list covers active search providers, the selected LLM and a ready TinyFetch extraction fallback. Failed attempts (including failed TinyFetch attempts) are logged with no cost. See [configuration.md](configuration.md#cost-ledger-and-budget-caps) for pricing TOML fields and examples (including `per_call_usd = 0.0` for TinyFish's free allowance).

Without `--llm-provider` (and when choosing "No LLM" in guided mode), LLM step 6 is skipped. Instead, **rule-based deterministic claim extraction** runs on each stored page: conservative sentence patterns for explicit claims (for a person: `works at`, `joined`, roles such as `is the CEO of`, `graduated from`, `published`; common: `founded in`, `headquartered in`, `provides/offers/...`, `acquired`/`bought`, `announced`/`launched`/`released`). The full sentence becomes the evidence quote with exact offsets, sentences containing `[REDACTED:` markers are skipped, and claims are capped by `llm.max_claims_per_page`. These patterns trade recall for precision; LLM mode is still available for broader extraction.

**Rounds and lead expansion:** after each round of queries finishes, the runner reads the stored text of sources created in that round (plus claim objects) and discovers leads:
- public **domains** (source host + domains mentioned in text, registrable form; platform/file-like/target domains skipped), **handles** (`@mentions` and GitHub/GitLab/X/Instagram/Reddit/LinkedIn profile URLs), and **organisation** objects of selected claim predicates (`works at`, `joined`, `graduated from`, `acquired`, `director of`, etc.);
- only in **full sensitive scope**, validated **email addresses** and **phone numbers** detected in stored text. Outside full scope those values are redacted before storage; DOB/address/national-ID detections and credential-like spans are never leads.

Per-source discovery is capped per kind by `[research.lead_caps]` (`domain` 4, `handle` 4, `organisation` 4, `email` 3, `phone` 3; set a kind to 0 to stop discovering it) and in total (`max_per_source` 20). Text-derived kinds are considered first (domains, handles, email/phone in full scope), then claim-derived organisations, with the total cap spanning all kinds. New leads are stored with status `new` (deduplicated per session). At most `research.max_expansion_queries_per_round` (default 5; 0 disables expansion) unused `new` leads become expansion queries for the next round (dismissed and used leads are never used), templated as `site:<domain> "<target>"`, `"@handle" "<target>"`, `"<email>"`, `"<phone>"`, or `"<target>" "<organisation>"` and tagged family `expansion_<kind>`. `max_expansion_rounds` comes from the depth preset (QUICK 0, STANDARD 1, DEEP 3); leads from the final allowed round are recorded but not expanded. A lead becomes `used` only when its query is actually consumed from the query budget; query dedupe covers initial and expansion queries; all existing query/page/time/cost budgets still apply. If the budget stops a possible next expansion round the session ends `partial` and remaining leads stay `new`. Round scheduling writes a count-only `lead_expansion_round` audit event; the summary/coverage report `leads_discovered`, `leads_used`, `expansion_queries_run` and `expansion_rounds_run`. Leads are search candidates, not confirmed identities, and no automated contact occurs.

After all rounds, the runner also:
- proposes **identity links** between extracted sources using deterministic weighted signals and stores them as `proposed` only (never auto-confirmed), and
- runs **cross-source verification** on claim findings: same subject/predicate/object on at least two independent registrable domains -> `corroborated`; for **functional** predicates (e.g. `founded in`, `headquartered in`, role statements) different objects for the same subject/predicate -> `conflicting` (and listed as contradictions); multi-valued event/action predicates (`announced`, `launched`, `released`, `published`, `acquired`, `joined`, `works at`, `graduated from`, `provides`/`offers`, etc.) never conflict on different objects and are assessed per object instead; otherwise `single_source`. Sensitive detector findings keep `directly_supported`.

Reports show cost metrics (`cost_usd`, `max_cost_usd`, `cost_unknown_calls`, `cost_limit_reached`, `llm_skipped_budget`) in the summary and print cost warnings when caps cannot be enforced because pricing is missing. Reports also include a **Methodology** table, **Coverage and gaps** (queries/sources attempted/extracted/blocked/failed/duplicate, distinct domains, explicit gap statements including budget skips and LLM egress/budget skips), a **Claim verification summary** listing unconfirmed claims, and a **Privacy exposure summary** (sensitive finding count, remediation items by status/exposure type, open vs. verified-removed, whether sensitive values are shown in this report). JSON adds `methodology`, `coverage`, `verification.claim_summary` and `privacy_exposure`. Costs are local estimates from your configured rates, not provider invoices.

### Findings

The report's **Findings** section can contain three kinds:

- **Detector findings** (`extraction_method = "sensitive_detector"`, category `sensitive_personal`, sensitivity `restricted`, verification `directly_supported`): stored only in full scope with sensitive consent; redacted in exports by default. Categories currently include email, phone, labelled date of birth, labelled postal address and labelled national identifier. Credential-like spans are **never** findings; only a content-free `credentials_redacted` count is recorded.
- **LLM claims** (`extraction_method = "llm"`): categories from the claim taxonomy (professional, employment, affiliation, social_profile, publication, business, corporate_registry, media, regulatory, photograph, other), sensitivity `public` or `professional`.
- **Deterministic claims** (`extraction_method = "deterministic"`): produced when no LLM is selected, using the conservative patterns above, with confidence 0.7 and the same quote/span fields.

Claim findings start as directly supported by their verified quote, then receive a cross-source verification status: `corroborated`, `single_source` or `conflicting`. Quote verification proves the quoted text exists verbatim in the source; it does not prove the claim is true, complete or representative. Corroboration across independent domains is a heuristic signal, and contradictions are surfaced not resolved. Reports state these limits; treat claims as leads.

### Remediation (privacy exposures)

In full-scope sessions, each sensitive detector finding automatically becomes a **remediation item** (status `identified`) with a generic removal-request draft and guidance. Non-full sessions have no sensitive findings, so no items are created. Manage them with:

```bash
osint-scraper remediation list <session-id>
osint-scraper remediation show <item-id>                       # metadata, guidance, request draft
osint-scraper remediation status <item-id> submitted --note "sent by email, ref 42"
osint-scraper remediation status <item-id> acknowledged
osint-scraper remediation recheck <item-id>
osint-scraper remediation generate <session-id>                # create items for older sessions
```

- Manual statuses: `identified`, `draft_ready`, `submitted`, `acknowledged`, `recheck_due`, `still_public`, `cannot_verify`. Setting `submitted` records `submitted_at`; notes are optional and preserved when omitted on later updates. Every change writes a `remediation_status_changed` audit event.
- **`verified_removed` cannot be set manually** — `remediation status` rejects it. Only `remediation recheck` can set it.
- `remediation recheck` refetches the item's source URL with the normal strict Direct HTTP extractor (robots/SSRF/size limits, no TinyFish fallback) and checks whether the exposed value is still present:
  - value found → `still_public` (audit `remediation_rechecked`);
  - fetch succeeded and value not found → `verified_removed`, with a note that only this URL at this time was checked (not a guarantee of removal elsewhere);
  - fetch blocked/failed/extraction failed → `cannot_verify` (never treated as removed).
- Drafts never embed the raw exposed value; they contain placeholders for your identity/details and the specific information. OSINT-Scraper does not send removal requests automatically and does not claim removal merely because a request was submitted. The guidance template is generic and not legal advice. See `docs/providers.md`/README for the full lifecycle.

### Identity review

After extraction, identity links between extracted sources are proposed from transparent signals (weights/thresholds configurable in `[identity]`):
- `author_matches_target` / `same_author`: bylines normalised (accents/punctuation stripped) and compared.
- `same_domain`: same registrable publisher domain (weak hint; not an identity proof).
- `context_match`: target context terms appear on both pages.
- `target_domain_anchor`: both sources sit on the target domain (domain/email targets).
- `handle_in_urls`: target username appears in both URL paths (username targets).
- `title_mention`: target name appears in both titles (tiny weight; name-only pairs stay below threshold and produce no link).

Links that reach `weak_possible` or `strong_possible` are stored with `status = proposed`, score, level and signal details. Pairs whose only signals are `same_domain` + `title_mention` (e.g. two different pages on the same publisher site) are **not** proposed; a link needs at least one signal beyond those two. Clusters are computed **only** from links a human explicitly confirmed; proposed links never merge anything. Review from the CLI:

```bash
osint-scraper identity list <session-id>                    # proposed links awaiting review
osint-scraper identity list <session-id> --all              # include confirmed/rejected
osint-scraper identity clusters <session-id>                # confirmed clusters + unmerged sources
osint-scraper identity confirm <link-id> --reason "..."
osint-scraper identity reject <link-id> --reason "..."
```

Confirming sets `status = confirmed`, `reviewed_at` and a reason, writes an `identity_link_confirmed` audit event, and places both sources in the same confirmed cluster. Rejecting sets `status = rejected`, writes `identity_link_rejected`, and removes that link from cluster calculation (splitting if necessary). Reports show confirmed clusters, all links with status/signals, and this is also included in `report-v1` JSON under `identity`.

### Source reliability and contradictions

Every source gets a heuristic reliability tier and rationale, shown in the report:
- `primary`: source is on the target's own domain (domain/email targets).
- `official`: government/registry-style domain (e.g. `.gov`, `gov.uk`, `europa.eu`, `gc.ca`, `.mil`).
- `social_or_directory`: known social/directory platform list (LinkedIn, GitHub, X, Reddit, etc.).
- `unclassified`: no heuristic matched — explicitly not rated.

This is a modest domain-based heuristic, not an authority ranking. The **Contradictions** report section lists functional claim groups where the same normalised subject+predicate has different objects, with the sources involved (`report-v1`: `verification.contradictions`). Multi-valued event/action predicates (e.g. multiple `announced` events over time) are not treated as contradictions.

## Sessions

```bash
osint-scraper sessions list [-n LIMIT]
osint-scraper sessions show <session-id>
osint-scraper sessions report <session-id> [--format markdown|json|terminal] [--output FILE] [--include-sensitive]
osint-scraper sessions archive <session-id> [--output FILE] [--include-sensitive]
osint-scraper sessions verify-archive <archive.zip>
osint-scraper sessions prune-snapshots [--days N] [--dry-run]
osint-scraper sessions leads <session-id> [--status all|new|used|dismissed]
osint-scraper sessions dismiss-lead <lead-id> [--reason "..."]
osint-scraper sessions restore-lead <lead-id>
osint-scraper sessions delete <session-id> [--yes]
```

- **show** renders the terminal report. In a full-scope session the local terminal view shows sensitive values in full; otherwise sensitive rows cannot exist and redaction notes are shown.
- **archive** writes a `0600` ZIP (default `./osint-scraper-<session-id>-archive.zip`) with `manifest.json` (`evidence-archive-v1`: path, size, SHA-256 for every member), `report.json`, `report.md` and referenced evidence blobs under `evidence/<sha256>.txt.gz`. Non-full-scope blobs are already redacted and included; full-scope blobs (unredacted text/raw HTML) are omitted unless `--include-sensitive` is passed, in which case the report is unredacted too. Missing referenced blobs abort export rather than producing a misleading manifest. Use `sessions verify-archive` (exit code 1 on any error) to check membership, sizes, hashes, unsafe/duplicate paths and report/manifest session consistency.
- **prune-snapshots** deletes raw HTML snapshots older than the TTL (default uses `reporting.snapshot_ttl_days`); `--dry-run` only reports candidates, `--days 0` shows that retention is disabled. The same pruning runs automatically at the end of each research run. Extracted-text evidence is not affected.
- **leads** lists discovered leads with kind, status (`new`/`used`/`dismissed`), value, source ID, creation/review times and review reason; `--status new|used|dismissed` filters the list (`all` is the default). As a local terminal view a full-scope session shows full email/phone lead values (like `sessions show`), while non-full sessions only contain public leads.
- **dismiss-lead** marks an unused (`new`) lead `dismissed` with an optional `--reason` (max 500 characters; whitespace collapsed). Already-dismissed leads are idempotent (a new reason updates it). Used leads already produced expansion queries and cannot be dismissed. Dismissal writes a `lead_dismissed` audit event (lead ID, kind, previous status, reason — never the lead value), stores `reason` and `reviewed_at`, and excludes the lead from future expansion rounds.
- **restore-lead** returns a dismissed lead to `new` (clears `reason`, sets `reviewed_at`, writes `lead_restored` with the previous reason). Non-dismissed leads are rejected. Leads from the final allowed round or left over by caps/budget stay `new` for review; there is no command yet to resume expansion of reviewed leads after a run.
- **Reports** include a **Leads** section/table (and `leads[]` in JSON with `reason`/`reviewed_at`) and coverage rows for expansion rounds/queries/leads. Email/phone lead values and the text of `expansion_email`/`expansion_phone` queries are shown as `[REDACTED:sensitive]` in default Markdown/JSON/terminal exports; only a full-scope local view or `--include-sensitive` reveals them. Public lead values remain visible.
- **delete** removes the session's rows (queries, sources, findings, leads, calls, consent, audit events) via cascade and removes evidence blobs that are no longer referenced by any remaining source or session. `--yes` skips the confirmation prompt.
- **report markdown / json** writes to stdout unless `--output` is given; files are written atomically with `0600` permissions. Sensitive findings are redacted by default. `--include-sensitive` only unredacts when the session's own scope is `full`; otherwise a warning is printed and the export stays redacted.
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
| 0 | Success (including a `partial` research run that saved results because of query/page/time/cost limits or recoverable errors) |
| 1 | Runtime error (missing provider key/model, failed session, unknown session, provider test failure, LLM provider not ready, invalid fallback configuration) |
| 2 | Invalid usage/options (missing scripted options, invalid enum value, invalid consent value, bad `--format`) |

## Interpreting reports

Reports list only the queries and sources examined in that session. A source marked `blocked_robots`, `blocked_policy`, `unsupported`, `fetch_failed` or `extraction_failed` was not read. Presence of a URL does not mean it contains relevant or accurate information. LLM claims whose quotes could not be verified are rejected and counted in `claims_rejected`; accepted claims are evidence-linked leads, not established facts. Discovered leads are search candidates derived by heuristics from stored text or claim objects; they can be noisy or wrong, unused `new` leads were not searched (round/per-round/per-kind/budget caps), `dismissed` leads were explicitly excluded by review after the run, and confirming identity links still requires explicit `identity confirm`. Reports state these limitations explicitly.
