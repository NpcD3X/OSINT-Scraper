# SPDX-License-Identifier: AGPL-3.0-only
"""Typed application configuration stored in TOML (never API keys)."""

from __future__ import annotations

import os
import tempfile
import tomllib
from pathlib import Path
from typing import Any

import tomlkit
from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from osint_scraper import __version__
from osint_scraper.config.paths import AppPaths
from osint_scraper.errors import ConfigError

DEFAULT_USER_AGENT = (
    f"OSINT-Scraper/{__version__} (+https://github.com/NpcD3X/OSINT-Scraper)"
)


class DepthSettings(BaseModel):
    """Per-run limits for a research depth preset."""

    model_config = ConfigDict(extra="forbid")

    max_queries: int = Field(default=40, ge=1, le=2000)
    max_pages: int = Field(default=100, ge=1, le=10000)
    max_seconds: int = Field(default=900, ge=5, le=86400)
    max_expansion_rounds: int = Field(default=1, ge=0, le=20)
    max_results_per_query: int = Field(default=5, ge=1, le=50)


class HttpSettings(BaseModel):
    """Limits and identification used for all outbound web fetches."""

    model_config = ConfigDict(extra="forbid")

    timeout_seconds: float = Field(default=15.0, gt=0, le=300)
    max_response_bytes: int = Field(default=5_000_000, ge=1024, le=100_000_000)
    max_redirects: int = Field(default=5, ge=0, le=20)
    per_host_delay_seconds: float = Field(default=1.0, ge=0, le=60)
    user_agent: str = DEFAULT_USER_AGENT
    respect_robots: bool = True


class RetrySettings(BaseModel):
    """Retry and circuit-breaker policy for provider calls (search, LLM)."""

    model_config = ConfigDict(extra="forbid")

    max_attempts: int = Field(default=3, ge=1, le=10)
    base_delay_seconds: float = Field(default=1.0, ge=0, le=60)
    max_delay_seconds: float = Field(default=30.0, ge=0, le=600)
    jitter: float = Field(default=0.25, ge=0, le=1)
    circuit_failure_threshold: int = Field(default=5, ge=1, le=100)
    circuit_cooldown_seconds: float = Field(default=60.0, ge=0, le=3600)


class LeadDiscoveryCaps(BaseModel):
    """Per-source discovery caps for each lead kind and in total."""

    model_config = ConfigDict(extra="forbid")

    max_per_source: int = Field(default=20, ge=0, le=100)
    domain: int = Field(default=4, ge=0, le=50)
    handle: int = Field(default=4, ge=0, le=50)
    organisation: int = Field(default=4, ge=0, le=50)
    email: int = Field(default=3, ge=0, le=50)
    phone: int = Field(default=3, ge=0, le=50)


class ResearchSettings(BaseModel):
    model_config = ConfigDict(extra="forbid")

    concurrency: int = Field(default=4, ge=1, le=32)
    search_fallback: list[str] = Field(default_factory=list)
    extraction_fallback_min_chars: int = Field(default=200, ge=0, le=100_000)
    near_duplicate_threshold: float = Field(default=0.92, ge=0, le=1)
    near_duplicate_min_chars: int = Field(default=200, ge=0, le=1_000_000)
    max_expansion_queries_per_round: int = Field(default=5, ge=0, le=50)
    lead_caps: LeadDiscoveryCaps = Field(default_factory=LeadDiscoveryCaps)
    retry: RetrySettings = Field(default_factory=RetrySettings)
    http: HttpSettings = Field(default_factory=HttpSettings)
    depth_presets: dict[str, DepthSettings] = Field(
        default_factory=lambda: {
            "quick": DepthSettings(
                max_queries=10,
                max_pages=25,
                max_seconds=300,
                max_expansion_rounds=0,
                max_results_per_query=5,
            ),
            "standard": DepthSettings(
                max_queries=40,
                max_pages=100,
                max_seconds=900,
                max_expansion_rounds=1,
                max_results_per_query=5,
            ),
            "deep": DepthSettings(
                max_queries=120,
                max_pages=300,
                max_seconds=1800,
                max_expansion_rounds=3,
                max_results_per_query=10,
            ),
        }
    )


class LlmSettings(BaseModel):
    """Limits for optional LLM-assisted and deterministic claim extraction."""

    model_config = ConfigDict(extra="forbid")

    max_input_chars: int = Field(default=12_000, ge=500, le=500_000)
    max_claims_per_page: int = Field(default=25, ge=1, le=200)


class IdentitySettings(BaseModel):
    """Thresholds and signal weights for deterministic identity-link proposals."""

    model_config = ConfigDict(extra="forbid")

    strong_threshold: float = Field(default=0.65, ge=0, le=1)
    weak_threshold: float = Field(default=0.35, ge=0, le=1)
    weight_same_domain: float = Field(default=0.25, ge=0, le=1)
    weight_same_author: float = Field(default=0.15, ge=0, le=1)
    weight_author_is_target: float = Field(default=0.6, ge=0, le=1)
    weight_target_domain_anchor: float = Field(default=0.8, ge=0, le=1)
    weight_handle_in_urls: float = Field(default=0.6, ge=0, le=1)
    weight_context_match: float = Field(default=0.2, ge=0, le=1)
    weight_title_mention: float = Field(default=0.1, ge=0, le=1)

    @model_validator(mode="after")
    def _thresholds_ordered(self) -> IdentitySettings:
        if self.weak_threshold > self.strong_threshold:
            raise ValueError("weak_threshold must not exceed strong_threshold")
        return self


class ReportingSettings(BaseModel):
    model_config = ConfigDict(extra="forbid")

    redact_sensitive_exports: bool = True
    include_raw_snapshots: bool = False
    snapshot_ttl_days: int = Field(default=30, ge=0, le=3650)


class BudgetSettings(BaseModel):
    """Optional user-configured cost caps. No dollar amount is hardcoded."""

    model_config = ConfigDict(extra="forbid")

    monthly_usd: float | None = Field(default=None, ge=0)
    per_run_usd: float | None = Field(default=None, ge=0)


class ProviderPricing(BaseModel):
    """Optional user-configured call pricing used for the local cost ledger.

    No vendor prices are hardcoded. A provider's cost is unknown (recorded as
    ``None``) until at least one applicable rate is configured here.
    """

    model_config = ConfigDict(extra="forbid")

    per_call_usd: float | None = Field(default=None, ge=0)
    per_unit_usd: float | None = Field(default=None, ge=0)
    input_per_million_usd: float | None = Field(default=None, ge=0)
    output_per_million_usd: float | None = Field(default=None, ge=0)


class ProviderSettings(BaseModel):
    """Non-secret settings for one provider. Keys live in keyring/env."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = True
    model: str | None = None
    base_url: str | None = None
    options: dict[str, Any] = Field(default_factory=dict)
    pricing: ProviderPricing = Field(default_factory=ProviderPricing)


def default_provider_settings() -> dict[str, ProviderSettings]:
    return {
        "tavily": ProviderSettings(
            enabled=True,
            base_url="https://api.tavily.com",
        ),
        "tinysearch": ProviderSettings(
            enabled=True,
            base_url="https://api.search.tinyfish.ai",
        ),
        "http": ProviderSettings(enabled=True, pricing=ProviderPricing(per_call_usd=0.0)),
        "tinyfetch": ProviderSettings(
            enabled=True,
            base_url="https://api.fetch.tinyfish.ai",
        ),
        "openrouter": ProviderSettings(
            enabled=True,
            base_url="https://openrouter.ai/api/v1",
        ),
        "ollama": ProviderSettings(
            enabled=True,
            base_url="http://localhost:11434",
            pricing=ProviderPricing(per_call_usd=0.0),
        ),
    }


class AppConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    config_version: int = 1
    providers: dict[str, ProviderSettings] = Field(
        default_factory=default_provider_settings
    )
    research: ResearchSettings = Field(default_factory=ResearchSettings)
    llm: LlmSettings = Field(default_factory=LlmSettings)
    identity: IdentitySettings = Field(default_factory=IdentitySettings)
    reporting: ReportingSettings = Field(default_factory=ReportingSettings)
    budget: BudgetSettings = Field(default_factory=BudgetSettings)


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    merged = dict(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged[key] = _deep_merge(merged[key], value)
        else:
            merged[key] = value
    return merged


def _default_config_dict() -> dict[str, Any]:
    return AppConfig().model_dump(mode="json")


def _strip_none(value: Any) -> Any:
    if isinstance(value, dict):
        return {k: _strip_none(v) for k, v in value.items() if v is not None}
    if isinstance(value, list):
        return [_strip_none(v) for v in value]
    return value


def load_config(paths: AppPaths | None = None) -> AppConfig:
    """Load config.toml, merging user values over defaults."""
    resolved = paths or AppPaths.resolve()
    config_file = resolved.config_file
    if not config_file.exists():
        return AppConfig()
    try:
        raw = tomllib.loads(config_file.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise ConfigError(f"Could not read {config_file}: {exc}") from exc
    try:
        return AppConfig.model_validate(_deep_merge(_default_config_dict(), raw))
    except ValidationError as exc:
        raise ConfigError(f"Invalid configuration in {config_file}:\n{exc}") from exc


def config_to_toml(config: AppConfig) -> str:
    """Render the effective configuration as TOML (contains no secrets)."""
    data = _strip_none(config.model_dump(mode="json"))
    try:
        return tomlkit.dumps(tomlkit.item(data))
    except Exception as exc:  # pragma: no cover - tomlkit defensive guard
        raise ConfigError(f"Could not serialise configuration: {exc}") from exc


def save_config(config: AppConfig, paths: AppPaths | None = None) -> Path:
    """Atomically write config.toml with 0600 permissions."""
    resolved = paths or AppPaths.resolve()
    resolved.ensure_dirs()
    path = resolved.config_file
    rendered = config_to_toml(config)

    fd, tmp_name = tempfile.mkstemp(
        prefix=".config-", suffix=".toml", dir=str(resolved.config_dir)
    )
    tmp_path = Path(tmp_name)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(rendered)
            handle.flush()
            os.fsync(handle.fileno())
        tmp_path.replace(path)
        path.chmod(0o600)
    except Exception as exc:
        tmp_path.unlink(missing_ok=True)
        raise ConfigError(f"Could not write {path}: {exc}") from exc
    return path
