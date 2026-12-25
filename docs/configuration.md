# Configuration

OSINT-Scraper reads TOML configuration from:

- `~/.config/osint-scraper/config.toml` by default (Linux XDG), and
- `$OSINT_SCRAPER_HOME/config/config.toml` when `OSINT_SCRAPER_HOME` is set.

Data (SQLite database, evidence blobs, logs, exports) lives in `~/.local/share/osint-scraper/` or `$OSINT_SCRAPER_HOME/data/`.

The file is written atomically with `0600` permissions; its directory uses `0700`. If the file does not exist, built-in defaults are used. Use `osint-scraper config show` to see the effective configuration and `osint-scraper config path` for locations. Many settings are changed with commands (`providers set-model`, `providers enable/disable`), which create or update `config.toml` for you.

**API keys are never stored in `config.toml`.** Use environment variables or the OS keyring (`osint-scraper providers set-key <name>`).

## Default configuration

The defaults are equivalent to this file:

```toml
config_version = 1

[providers.tavily]
enabled = true
base_url = "https://api.tavily.com"

[providers.http]
enabled = true

[providers.openrouter]
enabled = true
base_url = "https://openrouter.ai/api/v1"

[providers.ollama]
enabled = true
base_url = "http://localhost:11434"

[budget]
# Optional cost caps (not enforced yet in v0.1; intended for the cost ledger).
# monthly_usd = 20.0
# per_run_usd = 2.0

[research]
concurrency = 4
# max_expansion_rounds and max_results_per_query live in each depth preset.

[research.http]
timeout_seconds = 15.0
max_response_bytes = 5000000
max_redirects = 5
per_host_delay_seconds = 1.0
user_agent = "OSINT-Scraper/0.1.0 (+https://github.com/NpcD3X/OSINT-Scraper)"
respect_robots = true

[research.depth_presets.quick]
max_queries = 10
max_pages = 25
max_seconds = 300
max_expansion_rounds = 0
max_results_per_query = 5

[research.depth_presets.standard]
max_queries = 40
max_pages = 100
max_seconds = 900
max_expansion_rounds = 1
max_results_per_query = 5

[research.depth_presets.deep]
max_queries = 120
max_pages = 300
max_seconds = 1800
max_expansion_rounds = 3
max_results_per_query = 10

[reporting]
redact_sensitive_exports = true
include_raw_snapshots = false
snapshot_ttl_days = 30
```

## Provider settings

| Field | Meaning |
| --- | --- |
| `providers.<name>.enabled` | Whether the provider may be used. `providers enable/disable` edits this. |
| `providers.<name>.model` | Required for LLM providers (`openrouter`, `ollama`). Set with `providers set-model`. |
| `providers.<name>.base_url` | Override the API base URL (proxies, local servers, compatible APIs). |
| `providers.<name>.options` | Free-form dictionary passed to an adapter. Tavily forwards `topic`, `days`, `include_domains`, `exclude_domains` and accepts `timeout_seconds`. |

## Research settings and budgets

- `research.depth_presets.<quick|standard|deep>` control the per-run budget. `max_queries` and `max_pages` cap work; `max_seconds` caps elapsed wall-clock time; `max_results_per_query` caps hits taken per search query; `max_expansion_rounds` is reserved for the planned lead-expansion engine.
- `research.http.*` applies to every direct page fetch and to `robots.txt` requests. Lowering `max_response_bytes` protects memory; `per_host_delay_seconds` is a politeness floor (a larger `Crawl-delay` from `robots.txt` wins). `respect_robots` exists for development/tests only and is not exposed as a CLI bypass flag.
- When a cap is reached the run ends as `partial`; whatever was collected is kept and reported.
- `budget.monthly_usd` / `budget.per_run_usd` are optional user-configured cost ceilings. **v0.1 does not yet enforce cost caps or compute prices** — provider calls are logged but `cost_usd` is unset. Per-run query/page/time limits are enforced.

## Reporting and retention settings

- `reporting.redact_sensitive_exports = true` (default): Markdown/JSON exports redact sensitive findings unless the user explicitly passes `--include-sensitive` for a full-scope session. The setting documents the default; the CLI flag is the per-export opt-in.
- `reporting.include_raw_snapshots = false` (default): raw HTML is never persisted unless this is `true` **and** the session has full sensitive scope.
- `reporting.snapshot_ttl_days`: reserved for the planned retention cleanup. No automatic TTL cleanup runs in v0.1; use `sessions delete`.

## Environment variables

| Variable | Purpose |
| --- | --- |
| `OSINT_SCRAPER_HOME` | Keep config and data under one directory (portable mode, tests). |
| `TAVILY_API_KEY` / `OSINT_SCRAPER_TAVILY_API_KEY` | Tavily search API key. |
| `OPENROUTER_API_KEY` / `OSINT_SCRAPER_OPENROUTER_API_KEY` | OpenRouter API key (LLM adapter). |
| `OSINT_SCRAPER_<PROVIDER>_API_KEY` | Generic convention for future providers. |

Environment variables take precedence over keyring entries. `.env.example` lists the variables; the app does **not** auto-load `.env` files, so export them in your shell or use a process manager. Never commit real keys.

## Validation and errors

- Unknown keys or invalid values cause a clear `ConfigError` telling you which file failed; the CLI exits with code 1.
- Partial provider settings are merged over defaults, so adding only `[providers.tavily] enabled = false` does not drop the other providers.
- `None` values are omitted when the config is saved.
