# SPDX-License-Identifier: AGPL-3.0-only
from __future__ import annotations

import json
import stat
from pathlib import Path

import pytest
from typer.testing import CliRunner

from osint_scraper.cli.app import app
from osint_scraper.cli.commands import remediation as remediation_mod
from osint_scraper.cli.commands import research as research_mod
from osint_scraper.config.paths import AppPaths
from osint_scraper.config.settings import AppConfig, load_config, save_config
from osint_scraper.providers.base import ExtractedDocument, SearchHit
from osint_scraper.providers.extract.http import DirectHttpExtractor
from osint_scraper.providers.search.mock import MockSearchProvider
from osint_scraper.storage.database import Database
from osint_scraper.storage.repository import Storage
from tests.helpers import FakeLLMProvider, make_transport, resolver_for

runner = CliRunner()

PAGE = (
    "<html><head><title>Alice Example Profile</title></head><body><article>"
    "<h1>Alice Example</h1><p>Alice Example works at Example Corp on research projects. "
    "You can reach her at alice@example.com or +44 20 7946 0958 for more information "
    "about the public project and its publications.</p></article></body></html>"
)
CLAIM_PAGE = (
    "<html><head><title>Alice Example | Example Corp</title></head><body><article>"
    "<h1>Alice Example</h1><p>Alice Example works at Example Corp as a research lead. "
    "She joined Example Corp in 2021 and has published several papers on privacy.</p>"
    "</article></body></html>"
)
CLAIMS_JSON = json.dumps(
    {
        "claims": [
            {
                "subject": "Alice Example",
                "predicate": "works at",
                "object": "Example Corp",
                "category": "employment",
                "quote": "Alice Example works at Example Corp",
                "confidence": 0.95,
            },
            {
                "subject": "Alice Example",
                "predicate": "joined",
                "object": "Example Corp in 2021",
                "category": "employment",
                "quote": "joined Example Corp in 2021",
                "confidence": 0.8,
            },
            {
                "subject": "Alice Example",
                "predicate": "fabricated",
                "object": "nothing",
                "category": "other",
                "quote": "Alice Example lives on the moon",
                "confidence": 0.9,
            },
        ]
    }
)
CLAIMS_JSON_PII = json.dumps(
    {
        "claims": [
            {
                "subject": "Alice Example",
                "predicate": "works at",
                "object": "Example Corp",
                "category": "employment",
                "quote": "Alice Example works at Example Corp",
                "confidence": 0.95,
            },
            {
                "subject": "Alice Example",
                "predicate": "fabricated",
                "object": "nothing",
                "category": "other",
                "quote": "Alice Example lives on the moon",
                "confidence": 0.9,
            },
        ]
    }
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
    for word in ("research", "providers", "sessions", "doctor", "config", "identity"):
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


def _scripted_args(*extra: str) -> list[str]:
    return [
        "research",
        "--target",
        "Alice Example",
        "--type",
        "person",
        "--purpose",
        "personal_audit",
        "--relationship",
        "self",
        "--depth",
        "quick",
        "--sensitive-consent",
        "no",
        *extra,
    ]


def test_research_invalid_llm_provider(cli_env: AppPaths, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TAVILY_API_KEY", "tvly-dummy-key")
    result = runner.invoke(app, _scripted_args("--llm-provider", "nope"))
    assert result.exit_code == 1
    assert "Unknown provider" in _output(result)
    result = runner.invoke(app, _scripted_args("--llm-provider", "http"))
    assert result.exit_code == 1
    assert "not an LLM provider" in _output(result)
    result = runner.invoke(app, _scripted_args("--llm-provider", "ollama"))
    assert result.exit_code == 1
    assert "not ready" in _output(result)
    assert "missing_model" in _output(result) or "no model configured" in _output(result)


def _patch_providers(
    monkeypatch: pytest.MonkeyPatch,
    *,
    page: str,
    llm: FakeLLMProvider | None = None,
    llm_name: str = "ollama",
):
    hits = [SearchHit(title="Alice Example", url="https://example.com/alice", snippet="Alice")]
    transport, calls = make_transport({"https://example.com/alice": (200, "text/html", page)})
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
    if llm is not None:
        monkeypatch.setattr(
            research_mod,
            "build_llm_provider",
            lambda name, config, secrets: llm,
        )
    return calls


def test_research_cli_with_llm_claims(
    cli_env: AppPaths, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    config = load_config(cli_env)
    config.providers["ollama"].model = "fake-model"
    save_config(config, cli_env)
    fake_llm = FakeLLMProvider(
        CLAIMS_JSON, name="ollama", external_egress=False, usage={"total_tokens": 19}
    )
    _patch_providers(monkeypatch, page=CLAIM_PAGE, llm=fake_llm)
    monkeypatch.setenv("TAVILY_API_KEY", "tvly-dummy-key")

    result = runner.invoke(app, _scripted_args("--llm-provider", "ollama"))
    text = _output(result)
    assert result.exit_code == 0, text
    assert "LLM: ollama" in text
    assert "Findings" in text
    assert "Alice Example — works at — Example Corp" in text
    assert "Alice Example works at Example Corp" in text
    assert "joined Example Corp in 2021" in text
    assert "fake-model" not in text  # the model is not printed, only the provider name
    assert fake_llm.closed is True

    storage = _db(cli_env)
    sessions = storage.list_sessions()
    assert len(sessions) == 1
    session = sessions[0]
    assert session.llm_provider == "ollama"
    assert session.summary["claims_extracted"] == 2
    assert session.summary["claims_rejected"] == 1
    assert session.summary["llm_calls"] == 1
    findings = storage.list_findings(session.id)
    assert len(findings) == 2
    assert all(f.extraction_method == "llm" for f in findings)

    json_out = tmp_path / "claims.json"
    result = runner.invoke(
        app, ["sessions", "report", session.id, "--format", "json", "--output", str(json_out)]
    )
    assert result.exit_code == 0
    payload = json.loads(json_out.read_text(encoding="utf-8"))
    llm_findings = [f for f in payload["findings"] if f["extraction_method"] == "llm"]
    assert len(llm_findings) == 2
    assert {f["evidence_quote"] for f in llm_findings} == {
        "Alice Example works at Example Corp",
        "joined Example Corp in 2021",
    }
    assert payload["session"]["summary"]["llm_calls"] == 1


def test_research_cli_uses_configured_search_fallback(
    cli_env: AppPaths, monkeypatch: pytest.MonkeyPatch
) -> None:
    config = load_config(cli_env)
    config.research.search_fallback = ["backup"]
    config.research.retry.max_attempts = 1
    config.research.retry.base_delay_seconds = 0.0
    save_config(config, cli_env)

    class _PrimaryFail(MockSearchProvider):
        def __init__(self) -> None:
            super().__init__(hits=[])
            self.calls = 0

        async def search(self, query, *, max_results=5, options=None):
            self.calls += 1
            from osint_scraper.providers.errors import ProviderTransientError

            raise ProviderTransientError("primary down")

    primary = _PrimaryFail()
    hits = [SearchHit(title="Alice Example", url="https://example.com/alice")]
    backup = MockSearchProvider(hits=hits)

    _patch_providers(monkeypatch, page=CLAIM_PAGE)
    monkeypatch.setattr(
        research_mod,
        "build_search_provider",
        lambda name, config, secrets: primary if name == "tavily" else backup,
    )
    monkeypatch.setenv("TAVILY_API_KEY", "tvly-dummy-key")

    result = runner.invoke(app, _scripted_args())
    text = _output(result)
    assert result.exit_code == 0, text
    assert "OSINT research report" in text
    assert "Sources examined" in text
    assert primary.calls == 4
    storage = _db(cli_env)
    session = storage.list_sessions()[0]
    assert session.status == "completed"
    assert session.summary["sources_extracted"] == 1
    queries = storage.list_queries(session.id)
    assert all(q.status == "done" for q in queries)
    assert all(q.provider == "mock" for q in queries)
    calls = storage.list_provider_calls(session.id)
    assert len([c for c in calls if c.provider == "mock" and c.kind == "search" and c.status == "ok"]) == 4
    assert len([c for c in calls if c.provider == "mock" and c.status == "failed"]) == 4


PAGE_ID_ONE = (
    "<html><head><title>Alice Example | Example Corp</title>"
    '<meta name="author" content="Alice Example"></head><body><article>'
    "<h1>Alice Example</h1><p>Alice Example works at Example Corp as a research lead. "
    "She leads privacy work and public publications.</p></article></body></html>"
)
PAGE_ID_TWO = (
    "<html><head><title>Alice Example - Profile</title>"
    '<meta name="author" content="Alice Example"></head><body><article>'
    "<h1>Alice Example</h1><p>Alice Example joined Example Corp in 2021. "
    "This profile page has enough readable content for extraction.</p></article></body></html>"
)


def test_identity_cli_review_flow(cli_env: AppPaths, monkeypatch: pytest.MonkeyPatch) -> None:
    url_one = "https://example.com/alice-story"
    url_two = "https://example.org/alice-profile"
    transport, _calls = make_transport(
        {
            url_one: (200, "text/html", PAGE_ID_ONE),
            url_two: (200, "text/html", PAGE_ID_TWO),
        }
    )
    resolver = resolver_for()
    hits = [
        SearchHit(title="Alice Example | Example Corp", url=url_one),
        SearchHit(title="Alice Example - Profile", url=url_two),
    ]

    def fake_search(name, config, secrets):
        return MockSearchProvider(
            responder=lambda query, max_results: hits if query == '"Alice Example"' else []
        )

    def fake_extract(name, config, secrets):
        return DirectHttpExtractor(
            config.research.http, resolver=resolver, transport=transport
        )

    monkeypatch.setattr(research_mod, "build_search_provider", fake_search)
    monkeypatch.setattr(research_mod, "build_extraction_provider", fake_extract)
    monkeypatch.setenv("TAVILY_API_KEY", "tvly-dummy-key")

    result = runner.invoke(
        app,
        [
            "research",
            "--target",
            "Alice Example",
            "--type",
            "person",
            "--purpose",
            "personal_audit",
            "--relationship",
            "self",
            "--depth",
            "quick",
            "--sensitive-consent",
            "no",
        ],
    )
    text = _output(result)
    assert result.exit_code == 0, text
    assert "Findings" in text
    assert "deterministic" in text
    assert "Identity links (never auto-merged)" in text
    assert "strong_possible" in text
    assert "author_matches_target" in text

    storage = _db(cli_env)
    session = storage.list_sessions()[0]
    links = storage.list_identity_links(session.id)
    assert len(links) == 1
    link_id = links[0].id
    assert link_id in text
    assert session.summary["identity_links_proposed"] == 1
    assert session.summary["claims_extracted"] == 2

    result = runner.invoke(app, ["identity", "list", session.id])
    text = _output(result)
    assert result.exit_code == 0, text
    assert link_id in text
    assert "proposed" in text
    assert "strong_possible" in text
    assert "author_matches_target" in text

    result = runner.invoke(app, ["identity", "clusters", session.id])
    text = _output(result)
    assert result.exit_code == 0, text
    assert "No confirmed identity clusters yet." in text
    assert "1 proposed link(s) awaiting review" in text
    assert "example.com" in text
    assert "example.org" in text

    result = runner.invoke(
        app, ["identity", "confirm", link_id, "--reason", "same byline and name"]
    )
    text = _output(result)
    assert result.exit_code == 0, text
    assert "Confirmed link" in text
    link = storage.get_identity_link(link_id)
    assert link is not None
    assert link.status == "confirmed"
    assert link.reason == "same byline and name"
    assert link.reviewed_at is not None
    events = storage.list_audit_events(session.id)
    assert events[-1].event == "identity_link_confirmed"
    assert events[-1].details["link_id"] == link_id

    result = runner.invoke(app, ["identity", "clusters", session.id])
    text = _output(result)
    assert result.exit_code == 0, text
    assert "Confirmed identity clusters" in text
    assert "example.com" in text
    assert "example.org" in text

    result = runner.invoke(app, ["sessions", "report", session.id, "--format", "json"])
    assert result.exit_code == 0
    payload = json.loads(result.output)
    assert payload["identity"]["links"][0]["status"] == "confirmed"
    assert len(payload["identity"]["clusters"]) == 1
    assert len(payload["identity"]["clusters"][0]["member_source_ids"]) == 2

    result = runner.invoke(app, ["sessions", "report", session.id, "--format", "markdown"])
    assert result.exit_code == 0
    assert "## Identity" in result.output
    assert "Confirmed clusters" in result.output
    assert link_id in result.output

    result = runner.invoke(
        app, ["identity", "reject", link_id, "--reason", "actually different people"]
    )
    text = _output(result)
    assert result.exit_code == 0, text
    assert "Rejected link" in text
    link = storage.get_identity_link(link_id)
    assert link is not None
    assert link.status == "rejected"
    assert link.reason == "actually different people"
    assert storage.list_audit_events(session.id)[-1].event == "identity_link_rejected"

    result = runner.invoke(app, ["identity", "clusters", session.id])
    assert result.exit_code == 0
    assert "No confirmed identity clusters yet." in _output(result)

    result = runner.invoke(app, ["identity", "list", session.id])
    assert result.exit_code == 0
    assert "No proposed identity links are awaiting review" in _output(result)
    assert link_id not in _output(result)

    result = runner.invoke(app, ["identity", "list", session.id, "--all"])
    assert result.exit_code == 0
    assert link_id in _output(result)
    assert "rejected" in _output(result)

    result = runner.invoke(app, ["identity", "confirm", "lnk_missing"])
    assert result.exit_code == 1
    assert "No identity link with id" in _output(result)


def test_remediation_cli_flow(cli_env: AppPaths, monkeypatch: pytest.MonkeyPatch) -> None:
    _patch_providers(monkeypatch, page=PAGE)
    monkeypatch.setenv("TAVILY_API_KEY", "tvly-dummy-key")

    result = runner.invoke(
        app,
        [
            "research",
            "--target",
            "Alice Example",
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
    assert "Remediation (privacy exposures)" in text

    storage = _db(cli_env)
    session = storage.list_sessions()[0]
    items = storage.list_remediation_items(session.id)
    assert len(items) == 2
    assert session.summary["remediation_items_created"] == 2
    item = items[0]

    result = runner.invoke(app, ["remediation", "list", session.id])
    text = _output(result)
    assert result.exit_code == 0, text
    assert item.id in text
    assert "identified" in text
    assert "https://example.com/alice" in text

    result = runner.invoke(app, ["remediation", "show", item.id])
    text = _output(result)
    assert result.exit_code == 0, text
    assert "Removal guidance" in text
    assert "Request draft" in text
    assert "https://example.com/alice" in text
    assert "remediation recheck" in text
    assert "alice@example.com" not in text  # drafts contain placeholders, not raw PII

    result = runner.invoke(
        app, ["remediation", "status", item.id, "submitted", "--note", "sent by email"]
    )
    text = _output(result)
    assert result.exit_code == 0, text
    assert "now 'submitted'" in text
    stored_item = storage.get_remediation_item(item.id)
    assert stored_item is not None
    assert stored_item.status == "submitted"
    assert stored_item.notes == "sent by email"
    assert stored_item.submitted_at is not None

    result = runner.invoke(app, ["remediation", "status", item.id, "verified_removed"])
    assert result.exit_code == 1
    assert "verified_removed can only be set" in _output(result)
    assert storage.get_remediation_item(item.id).status == "submitted"  # type: ignore[union-attr]

    class _FakeHttpExtractor:
        def __init__(self, settings) -> None:
            self.calls = 0

        async def extract(self, url: str) -> ExtractedDocument:
            self.calls += 1
            return ExtractedDocument(
                url=url,
                final_url=url,
                title="Page",
                author=None,
                published_at=None,
                site_name=None,
                description=None,
                text="This page no longer contains the contact details.",
                content_type="text/html",
                status_code=200,
                extraction_provider="http",
            )

        async def aclose(self) -> None:
            return None

    monkeypatch.setattr(
        remediation_mod, "DirectHttpExtractor", lambda settings: _FakeHttpExtractor(settings)
    )
    result = runner.invoke(app, ["remediation", "recheck", item.id])
    text = _output(result)
    assert result.exit_code == 0, text
    assert "verified_removed" in text
    assert "not a guarantee" in text
    rechecked = storage.get_remediation_item(item.id)
    assert rechecked is not None
    assert rechecked.status == "verified_removed"
    assert rechecked.last_checked_at is not None
    assert storage.list_audit_events(session.id)[-1].event == "remediation_rechecked"

    result = runner.invoke(app, ["remediation", "generate", session.id])
    assert result.exit_code == 0
    assert "No new remediation items" in _output(result)

    result = runner.invoke(app, ["remediation", "show", "rem_missing"])
    assert result.exit_code == 1
    assert "No remediation item" in _output(result)

    result = runner.invoke(app, ["remediation", "recheck", "rem_missing"])
    assert result.exit_code == 1


def test_research_interactive_llm_selection_without_egress_consent_needed(
    cli_env: AppPaths, monkeypatch: pytest.MonkeyPatch
) -> None:
    config = load_config(cli_env)
    config.providers["ollama"].model = "fake-model"
    save_config(config, cli_env)
    fake_llm = FakeLLMProvider(CLAIMS_JSON, name="ollama", external_egress=False)
    _patch_providers(monkeypatch, page=CLAIM_PAGE, llm=fake_llm)
    monkeypatch.setenv("TAVILY_API_KEY", "tvly-dummy-key")

    # target, target, blank context, purpose, relationship, NO consent, quick,
    # choose LLM 1 (ollama local), jurisdiction default
    result = runner.invoke(app, ["research"], input="1\nAlice Example\n\n1\n1\n2\n1\n1\n\n")
    text = _output(result)
    assert result.exit_code == 0, text
    assert "Use an LLM to extract evidence-quoted claims" in text
    assert "LLM: ollama" in text
    assert "Alice Example — works at — Example Corp" in text
    storage = _db(cli_env)
    session = storage.list_sessions()[0]
    assert session.llm_provider == "ollama"
    assert session.summary["claims_extracted"] == 2
    assert len([f for f in storage.list_findings(session.id) if f.extraction_method == "llm"]) == 2


def test_research_interactive_external_llm_asks_sensitive_egress_consent(
    cli_env: AppPaths, monkeypatch: pytest.MonkeyPatch
) -> None:
    config = load_config(cli_env)
    config.providers["openrouter"].model = "vendor/fake-model"
    save_config(config, cli_env)
    monkeypatch.setenv("OPENROUTER_API_KEY", "or-dummy-key")
    fake_llm = FakeLLMProvider(
        CLAIMS_JSON_PII, name="openrouter", external_egress=True, usage={"total_tokens": 23}
    )
    _patch_providers(monkeypatch, page=PAGE, llm=fake_llm)
    monkeypatch.setenv("TAVILY_API_KEY", "tvly-dummy-key")

    # target, target, blank context, purpose, relationship, YES consent, quick,
    # choose LLM 1 (openrouter external), answer y to egress consent, jurisdiction
    result = runner.invoke(
        app, ["research"], input="1\nAlice Example\n\n1\n1\n1\n1\n1\ny\n\n"
    )
    text = _output(result)
    assert result.exit_code == 0, text
    assert "Allow sending stored page text that may contain sensitive values" in text
    assert "External AI sensitive-data egress is enabled for this session only." in text
    assert "alice@example.com" in text  # full-scope local terminal view
    assert "LLM: openrouter" in text
    storage = _db(cli_env)
    session = storage.list_sessions()[0]
    assert session.llm_provider == "openrouter"
    assert session.summary["claims_extracted"] == 1
    assert session.summary["claims_rejected"] == 1
    assert session.summary["llm_calls"] == 1
    assert session.summary["llm_pages_skipped_egress"] == 0
    consent = storage.get_consent(session.id)
    assert consent is not None
    assert consent.external_llm_sensitive is True
    assert len(fake_llm.calls) == 1
    assert "alice@example.com" in fake_llm.calls[0]["messages"][1].content


def test_sessions_archive_verify_and_prune_snapshots_cli(
    cli_env: AppPaths, tmp_path: Path
) -> None:
    from datetime import UTC, datetime, timedelta

    from osint_scraper.domain.enums import (
        Depth,
        ResearchPurpose,
        SensitiveScope,
        SessionStatus,
        SourceStatus,
        SubjectRelationship,
        TargetKind,
    )
    from osint_scraper.storage.blobs import BlobStore
    from osint_scraper.storage.models import SessionRow, SourceRow

    blobs = BlobStore(cli_env.blobs_dir)
    storage = _db(cli_env)
    now = datetime.now(UTC)
    old_raw = blobs.put_text("<html><body>old raw snapshot</body></html>")
    old_text = blobs.put_text("Alice Example works at Example Corp.")
    storage.add_session(
        SessionRow(
            id="ses_cli_archive",
            target_kind=TargetKind.PERSON.value,
            target_value="Alice Example",
            purpose=ResearchPurpose.PERSONAL_AUDIT.value,
            relationship=SubjectRelationship.SELF.value,
            depth=Depth.QUICK.value,
            sensitive_consent=False,
            sensitive_scope=SensitiveScope.FULL.value,
            jurisdiction="GDPR",
            status=SessionStatus.COMPLETED.value,
            summary={"queries_run": 1},
        )
    )
    storage.add_source(
        SourceRow(
            id="src_cli_archive",
            session_id="ses_cli_archive",
            url="https://example.com/alice",
            canonical_url="https://example.com/alice",
            domain="example.com",
            status=SourceStatus.EXTRACTED.value,
            text_hash=old_text,
            raw_hash=old_raw,
            fetched_at=now - timedelta(days=60),
        )
    )
    storage.database.close()

    archive_path = tmp_path / "out" / "archive.zip"
    result = runner.invoke(
        app,
        ["sessions", "archive", "ses_cli_archive", "-o", str(archive_path)],
    )
    text = _output(result)
    assert result.exit_code == 0, text
    assert archive_path.is_file()
    assert stat.S_IMODE(archive_path.stat().st_mode) == 0o600
    # Full-scope evidence is omitted from a default archive.
    import io
    import zipfile

    with zipfile.ZipFile(io.BytesIO(archive_path.read_bytes())) as archive:
        assert set(archive.namelist()) == {"manifest.json", "report.json", "report.md"}

    result = runner.invoke(app, ["sessions", "verify-archive", str(archive_path)])
    text = _output(result)
    assert result.exit_code == 0, text
    assert "Archive verified" in text

    tampered = tmp_path / "tampered.zip"
    tampered.write_bytes(archive_path.read_bytes()[:40])
    result = runner.invoke(app, ["sessions", "verify-archive", str(tampered)])
    assert result.exit_code == 1
    assert "Verification error" in _output(result)

    result = runner.invoke(app, ["sessions", "verify-archive", str(tmp_path / "nope.zip")])
    assert result.exit_code == 1
    assert "Could not read archive" in _output(result)

    # Full-scope archive with explicit consent includes both evidence blobs.
    include_path = tmp_path / "full.zip"
    result = runner.invoke(
        app,
        ["sessions", "archive", "ses_cli_archive", "-o", str(include_path), "--include-sensitive"],
    )
    text = _output(result)
    assert result.exit_code == 0, text
    with zipfile.ZipFile(io.BytesIO(include_path.read_bytes())) as archive:
        assert f"evidence/{old_raw}.txt.gz" in archive.namelist()
        assert f"evidence/{old_text}.txt.gz" in archive.namelist()
    assert runner.invoke(app, ["sessions", "verify-archive", str(include_path)]).exit_code == 0

    result = runner.invoke(app, ["sessions", "archive", "ses_missing"])
    assert result.exit_code == 1
    assert "No research session" in _output(result)

    result = runner.invoke(app, ["sessions", "prune-snapshots", "--days", "30", "--dry-run"])
    text = _output(result)
    assert result.exit_code == 0, text
    assert "Dry run" in text and "1 source(s)" in text
    assert blobs.exists(old_raw)  # dry run leaves the blob in place

    result = runner.invoke(app, ["sessions", "prune-snapshots", "--days", "30"])
    text = _output(result)
    assert result.exit_code == 0, text
    assert "removed 1 unreferenced blob(s)" in text
    assert not blobs.exists(old_raw)
    assert blobs.exists(old_text)
    storage = _db(cli_env)
    source = storage.get_source("src_cli_archive")
    assert source is not None and source.raw_hash is None

    result = runner.invoke(app, ["sessions", "prune-snapshots", "--days", "0"])
    assert result.exit_code == 0
    assert "disabled" in _output(result)
    result = runner.invoke(app, ["sessions", "prune-snapshots", "--days", "-1"])
    assert result.exit_code == 2


def test_sessions_leads_cli_shows_statuses_and_full_scope_values(
    cli_env: AppPaths,
) -> None:
    from osint_scraper.domain.enums import (
        ResearchPurpose,
        SensitiveScope,
        SessionStatus,
        SubjectRelationship,
        TargetKind,
    )
    from osint_scraper.storage.models import LeadRow, SessionRow, SourceRow

    storage = _db(cli_env)
    storage.add_session(
        SessionRow(
            id="ses_cli_leads",
            target_kind=TargetKind.PERSON.value,
            target_value="Alice Example",
            purpose=ResearchPurpose.PERSONAL_AUDIT.value,
            relationship=SubjectRelationship.SELF.value,
            depth="standard",
            sensitive_consent=True,
            sensitive_scope=SensitiveScope.FULL.value,
            jurisdiction="GDPR",
            status=SessionStatus.COMPLETED.value,
        )
    )
    storage.add_source(
        SourceRow(
            id="src_cli_lead",
            session_id="ses_cli_leads",
            url="https://directory.example.net/alice",
            canonical_url="https://directory.example.net/alice",
            domain="example.net",
            status="extracted",
        )
    )
    storage.add_lead(
        LeadRow(
            id="led_public",
            session_id="ses_cli_leads",
            source_id="src_cli_lead",
            kind="domain",
            value_normalized="partner.org",
            value_display="partner.org",
            status="used",
        )
    )
    storage.add_lead(
        LeadRow(
            id="led_email",
            session_id="ses_cli_leads",
            source_id="src_cli_lead",
            kind="email",
            value_normalized="alice@example.org",
            value_display="alice@example.org",
            status="new",
        )
    )
    empty = SessionRow(
        id="ses_cli_noleads",
        target_kind=TargetKind.DOMAIN.value,
        target_value="example.com",
        purpose=ResearchPurpose.PUBLIC_COMPANY_RESEARCH.value,
        relationship=SubjectRelationship.THIRD_PARTY.value,
        depth="quick",
        sensitive_consent=False,
        sensitive_scope=SensitiveScope.NONE.value,
        jurisdiction="GDPR",
        status=SessionStatus.COMPLETED.value,
    )
    storage.add_session(empty)
    storage.database.close()

    result = runner.invoke(app, ["sessions", "leads", "ses_cli_leads"])
    text = _output(result)
    assert result.exit_code == 0, text
    assert "Discovered leads" in text
    assert "partner.org" in text and "domain" in text and "used" in text
    assert "alice@example.org" in text  # full-scope local terminal view
    assert "email" in text and "new" in text

    result = runner.invoke(app, ["sessions", "leads", "ses_cli_noleads"])
    assert result.exit_code == 0
    assert "No leads were discovered" in _output(result)

    result = runner.invoke(app, ["sessions", "leads", "ses_unknown"])
    assert result.exit_code == 1
    assert "No research session" in _output(result)


def test_sessions_lead_review_cli_dismiss_restore_and_filters(
    cli_env: AppPaths,
) -> None:
    from osint_scraper.domain.enums import (
        ResearchPurpose,
        SensitiveScope,
        SessionStatus,
        SubjectRelationship,
        TargetKind,
    )
    from osint_scraper.storage.models import LeadRow, SessionRow

    storage = _db(cli_env)
    storage.add_session(
        SessionRow(
            id="ses_cli_review",
            target_kind=TargetKind.PERSON.value,
            target_value="Alice Example",
            purpose=ResearchPurpose.PERSONAL_AUDIT.value,
            relationship=SubjectRelationship.SELF.value,
            depth="standard",
            sensitive_consent=False,
            sensitive_scope=SensitiveScope.NONE.value,
            jurisdiction="GDPR",
            status=SessionStatus.COMPLETED.value,
        )
    )
    for lead_id, kind, value, status in (
        ("led_new", "domain", "partner.org", "new"),
        ("led_used", "handle", "alice_dev", "used"),
        ("led_old", "organisation", "example corp", "dismissed"),
    ):
        storage.add_lead(
            LeadRow(
                id=lead_id,
                session_id="ses_cli_review",
                source_id=None,
                kind=kind,
                value_normalized=value,
                value_display=f"@{value}" if kind == "handle" else value,
                status=status,
            )
        )
    storage.database.close()

    result = runner.invoke(
        app, ["sessions", "dismiss-lead", "led_new", "--reason", "wrong  person"]
    )
    text = _output(result)
    assert result.exit_code == 0, text
    assert "Lead led_new dismissed" in text
    assert "status=dismissed" in text

    storage = _db(cli_env)
    dismissed = storage.get_lead("led_new")
    assert dismissed is not None
    assert dismissed.status == "dismissed"
    assert dismissed.reason == "wrong person"
    assert dismissed.reviewed_at is not None
    assert storage.list_audit_events("ses_cli_review")[-1].event == "lead_dismissed"
    storage.database.close()

    # Review filters and displays the dismissal reason.
    result = runner.invoke(app, ["sessions", "leads", "ses_cli_review", "--status", "dismissed"])
    text = _output(result)
    assert result.exit_code == 0, text
    assert "led_new" in text and "led_old" in text
    assert "wrong person" in text
    assert "led_used" not in text

    result = runner.invoke(app, ["sessions", "leads", "ses_cli_review", "--status", "used"])
    text = _output(result)
    assert result.exit_code == 0, text
    assert "led_used" in text and "led_new" not in text

    result = runner.invoke(app, ["sessions", "leads", "ses_cli_review", "-s", "new"])
    text = _output(result)
    assert result.exit_code == 0, text
    assert "No leads with status 'new'" in text

    result = runner.invoke(app, ["sessions", "leads", "ses_cli_review", "--status", "bogus"])
    assert result.exit_code == 2
    assert "--status must be one of" in _output(result)

    # Already dismissed without a new reason is idempotent and succeeds.
    result = runner.invoke(app, ["sessions", "dismiss-lead", "led_new"])
    assert result.exit_code == 0, _output(result)

    # Restore returns the lead to "new" and clears the reason.
    result = runner.invoke(app, ["sessions", "restore-lead", "led_new"])
    text = _output(result)
    assert result.exit_code == 0, text
    assert "restored to new" in text
    storage = _db(cli_env)
    restored = storage.get_lead("led_new")
    assert restored is not None
    assert restored.status == "new"
    assert restored.reason is None
    assert storage.list_audit_events("ses_cli_review")[-1].event == "lead_restored"

    result = runner.invoke(app, ["sessions", "leads", "ses_cli_review", "--status", "new"])
    text = _output(result)
    assert result.exit_code == 0, text
    assert "led_new" in text and "led_old" not in text

    # Negative paths: used lead cannot be dismissed, non-dismissed cannot be restored.
    result = runner.invoke(app, ["sessions", "dismiss-lead", "led_used"])
    assert result.exit_code == 1
    assert "already used" in _output(result)
    result = runner.invoke(app, ["sessions", "restore-lead", "led_used"])
    assert result.exit_code == 1
    assert "Only dismissed leads" in _output(result)
    result = runner.invoke(app, ["sessions", "dismiss-lead", "led_missing"])
    assert result.exit_code == 1
    assert "Unknown lead" in _output(result)
    result = runner.invoke(app, ["sessions", "restore-lead", "led_missing"])
    assert result.exit_code == 1
    assert "Unknown lead" in _output(result)
    result = runner.invoke(
        app, ["sessions", "dismiss-lead", "led_new", "--reason", "x" * 501]
    )
    assert result.exit_code == 1
    assert "500 characters" in _output(result)
