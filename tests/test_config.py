# SPDX-License-Identifier: AGPL-3.0-only
from __future__ import annotations

import stat
from pathlib import Path

import pytest

from osint_scraper.config.paths import HOME_ENV_VAR, AppPaths
from osint_scraper.config.settings import (
    AppConfig,
    config_to_toml,
    load_config,
    save_config,
)
from osint_scraper.errors import ConfigError


def test_defaults_have_expected_presets_and_providers() -> None:
    config = AppConfig()
    assert {"quick", "standard", "deep"} <= set(config.research.depth_presets)
    assert config.research.depth_presets["quick"].max_pages == 25
    assert config.research.depth_presets["deep"].max_queries == 120
    assert {"tavily", "http", "openrouter", "ollama"} <= set(config.providers)
    assert config.reporting.redact_sensitive_exports is True
    assert config.reporting.include_raw_snapshots is False
    assert config.budget.monthly_usd is None
    assert config.research.http.respect_robots is True
    assert config.llm.max_input_chars == 12_000
    assert config.llm.max_claims_per_page == 25
    assert config.research.concurrency == 4
    assert config.research.search_fallback == []
    assert config.research.retry.max_attempts == 3
    assert config.research.retry.base_delay_seconds == 1.0
    assert config.research.retry.max_delay_seconds == 30.0
    assert config.research.retry.circuit_failure_threshold == 5
    assert config.providers["ollama"].pricing.per_call_usd == 0.0
    assert config.providers["tavily"].pricing.per_call_usd is None
    caps = config.research.lead_caps
    assert (
        caps.max_per_source,
        caps.domain,
        caps.handle,
        caps.organisation,
        caps.email,
        caps.phone,
    ) == (20, 4, 4, 4, 3, 3)
    assert config.research.max_expansion_queries_per_round == 5


def test_lead_caps_partial_override_and_validation(paths: AppPaths) -> None:
    paths.config_file.write_text(
        "[research.lead_caps]\ndomain = 1\nhandle = 0\nphone = 0\n", encoding="utf-8"
    )
    loaded = load_config(paths)
    caps = loaded.research.lead_caps
    assert (caps.domain, caps.handle, caps.phone) == (1, 0, 0)
    # Omitted per-kind/total values fall back to defaults rather than zero.
    assert (caps.organisation, caps.email, caps.max_per_source) == (4, 3, 20)
    assert "[research.lead_caps]" in config_to_toml(loaded)

    paths.config_file.write_text("[research.lead_caps]\ndomain = -1\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="lead_caps"):
        load_config(paths)
    paths.config_file.write_text("[research.lead_caps]\nunknown = 1\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="lead_caps"):
        load_config(paths)


def test_paths_env_override(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(HOME_ENV_VAR, str(tmp_path / "custom"))
    paths = AppPaths.resolve()
    assert paths.root == (tmp_path / "custom").resolve()
    assert paths.config_file == paths.root / "config" / "config.toml"
    assert paths.database_file == paths.root / "data" / "osint.sqlite3"


def test_ensure_dirs_permissions(paths: AppPaths) -> None:
    paths.ensure_dirs()
    for directory in (paths.config_dir, paths.data_dir, paths.blobs_dir, paths.logs_dir):
        assert directory.is_dir()
        assert stat.S_IMODE(directory.stat().st_mode) == 0o700


def test_load_missing_file_returns_defaults(paths: AppPaths) -> None:
    config = load_config(paths)
    assert config == AppConfig()


def test_save_and_load_roundtrip(paths: AppPaths) -> None:
    config = AppConfig()
    config.providers["ollama"].model = "llama3.2"
    config.providers["openrouter"].model = "test/model"
    config.budget.per_run_usd = 1.5
    config.reporting.include_raw_snapshots = True
    config.research.depth_presets["quick"].max_pages = 3

    written = save_config(config, paths)
    assert written == paths.config_file
    assert stat.S_IMODE(written.stat().st_mode) == 0o600
    text = written.read_text(encoding="utf-8")
    assert "llama3.2" in text
    assert "api_key" not in text.lower()

    loaded = load_config(paths)
    assert loaded.providers["ollama"].model == "llama3.2"
    assert loaded.providers["openrouter"].model == "test/model"
    assert loaded.budget.per_run_usd == 1.5
    assert loaded.reporting.include_raw_snapshots is True
    assert loaded.research.depth_presets["quick"].max_pages == 3


def test_partial_provider_config_keeps_defaults(paths: AppPaths) -> None:
    paths.config_file.write_text(
        '[providers.tavily]\nenabled = false\n', encoding="utf-8"
    )
    config = load_config(paths)
    assert config.providers["tavily"].enabled is False
    assert "openrouter" in config.providers
    assert config.providers["http"].enabled is True


def test_invalid_toml_raises_config_error(paths: AppPaths) -> None:
    paths.config_file.write_text("this is not = [toml", encoding="utf-8")
    with pytest.raises(ConfigError):
        load_config(paths)


def test_unknown_field_raises_config_error(paths: AppPaths) -> None:
    paths.config_file.write_text("unknown_setting = 1\n", encoding="utf-8")
    with pytest.raises(ConfigError):
        load_config(paths)


def test_invalid_value_raises_config_error(paths: AppPaths) -> None:
    paths.config_file.write_text(
        "[research.http]\nmax_redirects = 999\n", encoding="utf-8"
    )
    with pytest.raises(ConfigError):
        load_config(paths)


def test_config_to_toml_has_no_secret_placeholders() -> None:
    rendered = config_to_toml(AppConfig())
    assert "api_key" not in rendered.lower()
    assert "[providers.tavily]" in rendered
    assert "monthly_usd" not in rendered  # None values are omitted
