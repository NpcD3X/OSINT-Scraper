# SPDX-License-Identifier: AGPL-3.0-only
from __future__ import annotations

import json
import stat
from pathlib import Path

import pytest
from typer.testing import CliRunner

from osint_scraper.cli.app import app
from osint_scraper.cli.commands import research as research_mod
from osint_scraper.config.paths import AppPaths
from osint_scraper.config.settings import AppConfig, save_config
from osint_scraper.providers.base import SearchHit
from osint_scraper.providers.extract.http import DirectHttpExtractor
from osint_scraper.providers.search.mock import MockSearchProvider
from osint_scraper.storage.database import Database
from osint_scraper.storage.repository import Storage
from tests.helpers import make_transport, resolver_for

runner = CliRunner()

PAGE = (
    "<html><head><title>Alice Example Profile</title></head><body><article>"
    "<h1>Alice Example</h1><p>Alice Example works at Example Corp on research projects. "
    "You can reach her at alice@example.com or +44 20 7946 0958 for more information "
    "about the public project and its publications.</p></article></body></html>"
)


def _output(result) -> str:
    return (result.output or "") + (getattr(result, "stderr", "") or "")


@pytest.fixture
def cli_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> AppPaths:
    home = tmp_path / "cli-home"
    monkeypatch.setenv("OSINT_SCRAPER_HOME", str(home))
    monkeypatch.setenv("COLUMNS", "200")
    for name in (
        "OSINT_SCRAPER_TAVILY_API_KEY",
        "TAVILY_API_KEY",
        "OSINT_SCRAPER_OPENROUTER_API_KEY",
        "OPENROUTER_API_KEY",
        "OSINT_SCRAPER_TINYFISH_API_KEY",
        "TINYFISH_API_KEY",
    ):
        monkeypatch.delenv(name, raising=False)
    paths = AppPaths.resolve(home=home)
    paths.ensure_dirs()
    config = AppConfig()
    config.research.http.per_host_delay_seconds = 0.0
    save_config(config, paths)
    return paths


def _db(paths: AppPaths) -> Storage:
    return Storage(Database(paths.database_file))


def test_help_and_version(cli_env: AppPaths) -> None:
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0
    for word in ("research", "providers", "sessions", "doctor", "config"):
        assert word in result.output
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert "osint-scraper 0.1.0" in result.output


def test_doctor_reports_healthy_and_hides_keys(
    cli_env: AppPaths, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("TAVILY_API_KEY", "tvly-super-secret-doctor-key")
    result = runner.invoke(app, ["doctor"])
    text = _output(result)
    assert result.exit_code == 0, text
    assert "Local setup is healthy" in text
    assert "tvly-super-secret-doctor-key" not in text
    assert str(cli_env.database_file) in text or "schema v1" in text


def test_doctor_without_any_key_still_works(
    cli_env: AppPaths, monkeypatch: pytest.MonkeyPatch
) -> None:
    config = AppConfig()
    config.research.http.per_host_delay_seconds = 0.0
    config.providers["tavily"].enabled = False
    save_config(config, cli_env)
    result = runner.invoke(app, ["doctor"])
    text = _output(result)
    assert result.exit_code == 0, text
    assert "no search provider ready" in text


def test_providers_list_configure_and_config_show(
    cli_env: AppPaths, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("TAVILY_API_KEY", "tvly-super-secret-provider-key")
    monkeypatch.setenv("OPENROUTER_API_KEY", "or-super-secret-provider-key")

    result = runner.invoke(app, ["providers", "list"])
    text = _output(result)
    assert result.exit_code == 0, text
    for name in ("tavily", "http", "openrouter", "ollama"):
        assert name in text
    assert "missing model" in text
    assert "tvly-super-secret-provider-key" not in text

    assert runner.invoke(app, ["providers", "set-model", "openrouter", "vendor/model"]).exit_code == 0
    assert runner.invoke(app, ["providers", "set-model", "ollama", "llama3.2"]).exit_code == 0
    assert runner.invoke(app, ["providers", "disable", "http"]).exit_code == 0
    assert runner.invoke(app, ["providers", "enable", "http"]).exit_code == 0

    result = runner.invoke(app, ["providers", "list"])
    text = _output(result)
    assert result.exit_code == 0
    assert "vendor/model" in text
    assert "llama3.2" in text

    config_file = cli_env.config_file
    assert stat.S_IMODE(config_file.stat().st_mode) == 0o600
    assert "tvly-super-secret-provider-key" not in config_file.read_text(encoding="utf-8")

    result = runner.invoke(app, ["config", "show"])
    assert result.exit_code == 0
    assert "vendor/model" in result.output
    assert "tvly-super-secret-provider-key" not in result.output
    assert "or-super-secret-provider-key" not in result.output

    result = runner.invoke(app, ["config", "path"])
    assert result.exit_code == 0
    assert str(cli_env.config_dir) in result.output


def test_providers_validation_errors(cli_env: AppPaths) -> None:
    result = runner.invoke(app, ["providers", "set-key", "nope"])
    assert result.exit_code == 1
    assert "Unknown provider" in _output(result)
    result = runner.invoke(app, ["providers", "set-key", "http"])
    assert result.exit_code == 1
    assert "does not use an API key" in _output(result)
    result = runner.invoke(app, ["providers", "set-model", "tavily", "x"])
    assert result.exit_code == 1
    assert "does not use a model" in _output(result)
    result = runner.invoke(app, ["providers", "test", "tavily"])
    assert result.exit_code == 1
    assert "Tavily API key is not configured" in _output(result)


def test_research_scripted_option_validation(cli_env: AppPaths) -> None:
    result = runner.invoke(app, ["research", "--target", "Jane Doe", "--type", "person"])
    assert result.exit_code == 2
    assert "Missing required option" in _output(result)
    assert "--sensitive-consent" in _output(result)

    result = runner.invoke(
        app,
        [
            "research",
            "--target",
            "Jane Doe",
            "--type",
            "person",
            "--purpose",
            "personal_audit",
            "--depth",
            "quick",
            "--sensitive-consent",
            "maybe",
        ],
    )
    assert result.exit_code == 2
    assert "explicitly 'yes' or 'no'" in _output(result)

    result = runner.invoke(
        app,
        [
            "research",
            "--target",
            "Jane Doe",
            "--type",
            "not-a-kind",
            "--purpose",
            "personal_audit",
            "--depth",
            "quick",
            "--sensitive-consent",
            "no",
        ],
    )
    assert result.exit_code == 2
    assert "Invalid --type" in _output(result)


def test_research_without_ready_provider_explains(cli_env: AppPaths) -> None:
    config = AppConfig()
    config.providers["tavily"].enabled = False
    save_config(config, cli_env)
    result = runner.invoke(
        app,
        [
            "research",
            "--target",
            "Jane Doe",
            "--type",
            "person",
            "--purpose",
            "personal_audit",
            "--depth",
            "quick",
            "--sensitive-consent",
            "no",
        ],
    )
    assert result.exit_code == 1
    assert "No search provider is ready" in _output(result)


def test_research_cli_end_to_end_and_sessions(
    cli_env: AppPaths, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    hits = [SearchHit(title="Alice", url="https://example.com/alice", snippet="Alice")]
    routes = {"https://example.com/alice": (200, "text/html", PAGE)}
    transport, _calls = make_transport(routes)
    resolver = resolver_for()

    def fake_search(name, config, secrets):
        return MockSearchProvider(hits=hits)

    def fake_extract(name, config, secrets):
        settings = config.research.http
        return DirectHttpExtractor(settings, resolver=resolver, transport=transport)

    monkeypatch.setattr(research_mod, "build_search_provider", fake_search)
    monkeypatch.setattr(research_mod, "build_extraction_provider", fake_extract)
    # Only used for provider selection; the builders above bypass the real adapter.
    monkeypatch.setenv("TAVILY_API_KEY", "tvly-dummy-key-for-cli-test")

    result = runner.invoke(
        app,
        [
            "research",
            "--target",
            "Jane Doe",
            "--type",
            "person",
            "--purpose",
            "personal_audit",
            "--relationship",
            "self",
            "--depth",
            "quick",
            "--sensitive-consent",
            "yes",
        ],
    )
    text = _output(result)
    assert result.exit_code == 0, text
    assert "OSINT research report" in text
    assert "Jane Doe" in text
    assert "Sources examined" in text
    assert "alice@example.com" in text  # full-scope local terminal view
    assert "tvly-dummy-key-for-cli-test" not in text

    storage = _db(cli_env)
    sessions = storage.list_sessions()
    assert len(sessions) == 1
    session_id = sessions[0].id
    assert sessions[0].sensitive_scope == "full"

    result = runner.invoke(app, ["sessions", "list"])
    assert result.exit_code == 0
    assert session_id in result.output
    assert "Jane Doe" in result.output

    result = runner.invoke(app, ["sessions", "show", session_id])
    assert result.exit_code == 0
    assert "alice@example.com" in result.output

    result = runner.invoke(app, ["sessions", "show", "ses_missing"])
    assert result.exit_code == 1
    assert "No research session" in _output(result)

    result = runner.invoke(app, ["sessions", "report", session_id, "--format", "markdown"])
    assert result.exit_code == 0
    assert "[REDACTED:sensitive]" in result.output
    assert "alice@example.com" not in result.output

    result = runner.invoke(
        app, ["sessions", "report", session_id, "--format", "markdown", "--include-sensitive"]
    )
    assert result.exit_code == 0
    assert "alice@example.com" in result.output

    json_out = tmp_path / "export" / "report.json"
    result = runner.invoke(
        app, ["sessions", "report", session_id, "--format", "json", "--output", str(json_out)]
    )
    assert result.exit_code == 0
    assert json_out.exists()
    assert stat.S_IMODE(json_out.stat().st_mode) == 0o600
    data = json.loads(json_out.read_text(encoding="utf-8"))
    assert data["schema_version"] == "report-v1"
    assert data["include_sensitive"] is False
    assert "alice@example.com" not in json_out.read_text(encoding="utf-8")

    md_out = tmp_path / "export" / "report.md"
    result = runner.invoke(
        app, ["sessions", "report", session_id, "--format", "markdown", "--output", str(md_out)]
    )
    assert result.exit_code == 0
    assert "alice@example.com" not in md_out.read_text(encoding="utf-8")

    result = runner.invoke(
        app, ["sessions", "report", session_id, "--format", "terminal", "--output", str(md_out)]
    )
    assert result.exit_code == 2

    result = runner.invoke(app, ["sessions", "delete", session_id, "--yes"])
    assert result.exit_code == 0, _output(result)
    assert storage.list_sessions() == []
    remaining = list(cli_env.blobs_dir.rglob("*.gz"))
    assert remaining == []

    result = runner.invoke(app, ["sessions", "delete", session_id, "--yes"])
    assert result.exit_code == 1
    assert "No research session" in _output(result)


def test_research_interactive_guided_flow(
    cli_env: AppPaths, monkeypatch: pytest.MonkeyPatch
) -> None:
    hits = [SearchHit(title="Alice", url="https://example.com/alice", snippet="Alice")]
    transport, _calls = make_transport({"https://example.com/alice": (200, "text/html", PAGE)})
    resolver = resolver_for()

    monkeypatch.setattr(
        research_mod,
        "build_search_provider",
        lambda name, config, secrets: MockSearchProvider(hits=hits),
    )
    monkeypatch.setattr(
        research_mod,
        "build_extraction_provider",
        lambda name, config, secrets: DirectHttpExtractor(
            config.research.http, resolver=resolver, transport=transport
        ),
    )
    monkeypatch.setenv("TAVILY_API_KEY", "tvly-dummy-key-for-guided-test")
    # target menu, target, blank context, purpose, relationship, NO consent, quick, GDPR default
    result = runner.invoke(app, ["research"], input="1\nJane Doe\n\n1\n1\n2\n1\n\n")
    text = _output(result)
    assert result.exit_code == 0, text
    assert "SENSITIVE INFORMATION DISCOVERY" in text
    assert "Sensitive discovery is disabled for this session" in text
    assert "OSINT research report" in text
    assert "alice@example.com" not in text

    storage = _db(cli_env)
    sessions = storage.list_sessions()
    assert len(sessions) == 1
    session = sessions[0]
    assert session.target_value == "Jane Doe"
    assert session.purpose == "personal_audit"
    assert session.relationship == "self"
    assert session.depth == "quick"
    assert session.sensitive_consent is False
    assert session.sensitive_scope == "none"
    assert session.jurisdiction == "GDPR"
    findings_rows = storage.list_findings(session.id)
    assert findings_rows == []
