# SPDX-License-Identifier: AGPL-3.0-only
from __future__ import annotations

import io
import json

import pytest
from rich.console import Console

from osint_scraper.config.settings import AppConfig, ProviderPricing, ProviderSettings
from osint_scraper.domain.enums import (
    Depth,
    LeadStatus,
    ProviderKind,
    ResearchPurpose,
    SensitiveScope,
    SessionStatus,
    SubjectRelationship,
    TargetKind,
)
from osint_scraper.domain.models import SessionRequest, Target
from osint_scraper.engine.runner import ResearchRunner
from osint_scraper.providers.base import (
    ExtractedDocument,
    ProviderHealth,
    ProviderInfo,
    SearchHit,
)
from osint_scraper.providers.search.mock import MockSearchProvider
from osint_scraper.reporting.builder import build_report
from osint_scraper.reporting.jsonfmt import render_json
from osint_scraper.reporting.markdown import render_markdown
from osint_scraper.reporting.terminal import render_terminal
from osint_scraper.storage.blobs import BlobStore
from osint_scraper.storage.repository import Storage


class _MapExtractor:
    info = ProviderInfo(
        name="http",
        kind=ProviderKind.EXTRACTION,
        title="Map extractor",
        description="test",
        requires_api_key=False,
        external_egress=False,
    )

    def __init__(self, pages: dict[str, str]) -> None:
        self.pages = pages

    async def extract(self, url: str) -> ExtractedDocument:
        text = self.pages.get(url)
        if text is None:
            text = f"Unrelated placeholder page at {url}."
        return ExtractedDocument(
            url=url,
            final_url=url,
            title="Page",
            author=None,
            published_at=None,
            site_name=None,
            description=None,
            text=text,
            content_type="text/html",
            status_code=200,
            extraction_provider="http",
            raw_html=None,
        )

    async def health_check(self) -> ProviderHealth:
        return ProviderHealth(ok=True, message="ok")

    async def aclose(self) -> None:
        return None


def _config() -> AppConfig:
    config = AppConfig()
    config.research.http.per_host_delay_seconds = 0.0
    config.research.http.timeout_seconds = 2.0
    config.research.retry.max_attempts = 1
    return config


def _request(
    *,
    depth: Depth,
    consent: bool = False,
    target: Target | None = None,
) -> SessionRequest:
    return SessionRequest(
        target=target or Target(kind=TargetKind.PERSON, value="Alice Example"),
        purpose=ResearchPurpose.PERSONAL_AUDIT,
        relationship=SubjectRelationship.SELF,
        depth=depth,
        sensitive_consent=consent,
    )


def _search(routes: dict[str, list[SearchHit]]) -> MockSearchProvider:
    def responder(query: str, max_results: int) -> list[SearchHit]:
        return list(routes.get(query, []))[:max_results]

    return MockSearchProvider(responder=responder)


def _runner(
    storage: Storage,
    blobs: BlobStore,
    config: AppConfig,
    search: MockSearchProvider,
    extractor: _MapExtractor,
) -> ResearchRunner:
    return ResearchRunner(
        storage=storage,
        blobs=blobs,
        config=config,
        search_provider=search,
        extraction_provider=extractor,
    )


SEED_URL = "https://directory.example.net/alice"
# Final host -> example.net, partner.org domain mention, @alice_dev handle,
# deterministic "works at Example Corp" -> organisation lead, plus email/phone
# which must only become leads in full scope.
SEED_TEXT = (
    "Alice Example works at Example Corp. Partner site: partner.org. "
    "Follow @alice_dev. Contact alice@example.org or +44 20 7946 0958."
)
STANDARD_FIRST_QUERY = '"Alice Example"'


async def test_standard_round_expands_discovered_public_leads_under_caps(
    storage: Storage, blobs: BlobStore
) -> None:
    config = _config()
    search = _search(
        {STANDARD_FIRST_QUERY: [SearchHit(title="Profile", url=SEED_URL)]}
    )
    extractor = _MapExtractor({SEED_URL: SEED_TEXT})
    summary = await _runner(storage, blobs, config, search, extractor).run(
        _request(depth=Depth.STANDARD, consent=False)
    )

    assert summary.status is SessionStatus.COMPLETED
    assert summary.queries_planned == 8
    assert summary.queries_run == 12  # 8 initial + 4 expansion
    assert summary.expansion_rounds_run == 1
    assert summary.expansion_queries_run == 4
    assert summary.leads_discovered == 4
    assert summary.leads_used == 4
    assert summary.hit_limit is False

    leads = storage.list_leads(summary.session_id)
    assert {(lead.kind, lead.value_normalized, lead.status) for lead in leads} == {
        ("domain", "example.net", LeadStatus.USED.value),
        ("domain", "partner.org", LeadStatus.USED.value),
        ("handle", "alice_dev", LeadStatus.USED.value),
        ("organisation", "example corp", LeadStatus.USED.value),
    }
    # Limited scope: contacts never become leads.
    assert not any(lead.kind in {"email", "phone"} for lead in leads)
    assert all(lead.source_id is not None for lead in leads)

    queries = storage.list_queries(summary.session_id)
    expansion = [query for query in queries if query.family.startswith("expansion_")]
    assert len(expansion) == 4
    assert sorted(query.family for query in expansion) == [
        "expansion_domain",
        "expansion_domain",
        "expansion_handle",
        "expansion_organisation",
    ]
    assert all(query.status == "done" for query in expansion)
    expected_expansion_queries = {
        'site:example.net "Alice Example"',
        'site:partner.org "Alice Example"',
        '"@alice_dev" "Alice Example"',
        '"Alice Example" "Example Corp"',
    }
    assert expected_expansion_queries.issubset(set(search.queries))
    assert len(search.queries) == 12

    audit = storage.list_audit_events(summary.session_id)
    rounds = [event for event in audit if event.event == "lead_expansion_round"]
    assert len(rounds) == 1
    assert rounds[0].details == {
        "round": 1,
        "new_leads": 4,
        "queries": 4,
        "max_expansion_rounds": 1,
        "per_round_cap": 5,
    }

    report = build_report(storage, summary.session_id)
    payload = json.loads(render_json(report))
    assert len(payload["leads"]) == 4
    assert all(lead["redacted"] is False for lead in payload["leads"])
    assert payload["coverage"]["expansion_rounds"] == 1
    assert payload["coverage"]["expansion_queries"] == 4
    assert payload["session"]["summary"]["leads_discovered"] == 4
    assert payload["session"]["summary"]["leads_used"] == 4
    markdown = render_markdown(report)
    assert "## Leads" in markdown
    assert "Lead ID" in markdown
    assert "bounded follow-up queries" in markdown
    assert "partner.org" in markdown
    output = io.StringIO()
    render_terminal(report, console=Console(file=output, force_terminal=False, width=200))
    terminal_out = output.getvalue()
    assert "Leads (bounded expansion candidates" in terminal_out
    assert "organisation" in terminal_out


async def test_per_round_query_cap_leaves_remaining_leads_new(
    storage: Storage, blobs: BlobStore
) -> None:
    config = _config()
    config.research.max_expansion_queries_per_round = 2
    search = _search(
        {STANDARD_FIRST_QUERY: [SearchHit(title="Profile", url=SEED_URL)]}
    )
    extractor = _MapExtractor({SEED_URL: SEED_TEXT})
    summary = await _runner(storage, blobs, config, search, extractor).run(
        _request(depth=Depth.STANDARD, consent=False)
    )

    assert summary.status is SessionStatus.COMPLETED
    assert summary.queries_run == 10  # 8 initial + 2 capped expansion
    assert summary.expansion_rounds_run == 1
    assert summary.expansion_queries_run == 2
    assert summary.leads_discovered == 4
    assert summary.leads_used == 2
    leads = storage.list_leads(summary.session_id)
    statuses = {lead.kind + ":" + lead.value_normalized: lead.status for lead in leads}
    assert statuses == {
        "domain:example.net": LeadStatus.USED.value,
        "domain:partner.org": LeadStatus.USED.value,
        "handle:alice_dev": LeadStatus.NEW.value,
        "organisation:example corp": LeadStatus.NEW.value,
    }
    expansion_queries = [
        query.query_text
        for query in storage.list_queries(summary.session_id)
        if query.family.startswith("expansion_")
    ]
    assert expansion_queries == [
        'site:example.net "Alice Example"',
        'site:partner.org "Alice Example"',
    ]


async def test_quick_preset_has_zero_expansion_rounds_and_discovers_no_leads(
    storage: Storage, blobs: BlobStore
) -> None:
    config = _config()
    search = _search({STANDARD_FIRST_QUERY: [SearchHit(title="Profile", url=SEED_URL)]})
    extractor = _MapExtractor({SEED_URL: SEED_TEXT})
    summary = await _runner(storage, blobs, config, search, extractor).run(
        _request(depth=Depth.QUICK, consent=False)
    )
    assert summary.status is SessionStatus.COMPLETED
    assert summary.queries_run == 4
    assert summary.expansion_rounds_run == 0
    assert summary.expansion_queries_run == 0
    assert summary.leads_discovered == 0
    assert summary.leads_used == 0
    assert storage.list_leads(summary.session_id) == []
    assert not any(
        query.family.startswith("expansion_")
        for query in storage.list_queries(summary.session_id)
    )


async def test_zero_per_round_cap_disables_expansion(
    storage: Storage, blobs: BlobStore
) -> None:
    config = _config()
    config.research.max_expansion_queries_per_round = 0
    search = _search({STANDARD_FIRST_QUERY: [SearchHit(title="Profile", url=SEED_URL)]})
    extractor = _MapExtractor({SEED_URL: SEED_TEXT})
    summary = await _runner(storage, blobs, config, search, extractor).run(
        _request(depth=Depth.STANDARD, consent=False)
    )
    assert summary.status is SessionStatus.COMPLETED
    assert summary.queries_run == 8
    assert summary.expansion_rounds_run == 0
    assert summary.expansion_queries_run == 0
    assert summary.leads_discovered == 0
    assert storage.list_leads(summary.session_id) == []


async def test_deep_preset_runs_explicit_three_round_chain_and_stops(
    storage: Storage, blobs: BlobStore
) -> None:
    config = _config()
    target = Target(kind=TargetKind.DOMAIN, value="target.example")
    seed_url = "https://target.example/start"
    routes = {
        '"target.example"': [SearchHit(title="Start", url=seed_url)],
        'site:alpha.example "target.example"': [
            SearchHit(title="Alpha", url="https://alpha.example/page")
        ],
        'site:beta.example "target.example"': [
            SearchHit(title="Beta", url="https://beta.example/page")
        ],
        'site:gamma.example "target.example"': [
            SearchHit(title="Gamma", url="https://gamma.example/page")
        ],
    }
    pages = {
        seed_url: "Profile page for target.example. Partner site: alpha.example.",
        "https://alpha.example/page": "Alpha page for target.example. Next partner: beta.example.",
        "https://beta.example/page": "Beta page for target.example. Next partner: gamma.example.",
        "https://gamma.example/page": "Gamma page for target.example. Next partner: delta.example.",
    }
    search = _search(routes)
    extractor = _MapExtractor(pages)
    summary = await _runner(storage, blobs, config, search, extractor).run(
        _request(depth=Depth.DEEP, consent=False, target=target)
    )

    assert summary.status is SessionStatus.COMPLETED
    assert summary.hit_limit is False
    assert summary.queries_planned == 8
    assert summary.queries_run == 11  # 8 initial + 3 expansion rounds (one query each)
    assert summary.expansion_rounds_run == 3
    assert summary.expansion_queries_run == 3
    assert summary.leads_discovered == 4  # alpha, beta, gamma, delta
    assert summary.leads_used == 3  # delta stays new because rounds are exhausted
    leads = [
        (lead.value_normalized, lead.status, lead.kind)
        for lead in storage.list_leads(summary.session_id)
    ]
    assert leads == [
        ("alpha.example", LeadStatus.USED.value, "domain"),
        ("beta.example", LeadStatus.USED.value, "domain"),
        ("gamma.example", LeadStatus.USED.value, "domain"),
        ("delta.example", LeadStatus.NEW.value, "domain"),
    ]
    expansion_queries = [
        query.query_text
        for query in storage.list_queries(summary.session_id)
        if query.family == "expansion_domain"
    ]
    assert expansion_queries == [
        'site:alpha.example "target.example"',
        'site:beta.example "target.example"',
        'site:gamma.example "target.example"',
    ]
    # delta.example is never searched because max_expansion_rounds=3 for DEEP.
    assert 'site:delta.example "target.example"' not in search.queries
    rounds = [
        event.details
        for event in storage.list_audit_events(summary.session_id)
        if event.event == "lead_expansion_round"
    ]
    assert [details["round"] for details in rounds] == [1, 2, 3]
    # Each page's own host was already a known lead, so dedupe keeps one row each.
    assert len(storage.list_leads(summary.session_id)) == 4


async def test_query_budget_stops_expansion_and_marks_partial(
    storage: Storage, blobs: BlobStore
) -> None:
    config = _config()
    config.research.depth_presets["standard"].max_queries = 8
    search = _search({STANDARD_FIRST_QUERY: [SearchHit(title="Profile", url=SEED_URL)]})
    extractor = _MapExtractor({SEED_URL: SEED_TEXT})
    summary = await _runner(storage, blobs, config, search, extractor).run(
        _request(depth=Depth.STANDARD, consent=False)
    )
    assert summary.status is SessionStatus.PARTIAL
    assert summary.hit_limit is True
    assert summary.queries_run == 8
    assert summary.expansion_rounds_run == 0
    assert summary.expansion_queries_run == 0
    assert summary.leads_discovered == 4
    assert summary.leads_used == 0
    leads = storage.list_leads(summary.session_id)
    assert len(leads) == 4
    assert all(lead.status == LeadStatus.NEW.value for lead in leads)
    assert not any(
        query.family.startswith("expansion_")
        for query in storage.list_queries(summary.session_id)
    )


async def test_full_scope_sensitive_leads_are_expanded_and_redacted_by_default(
    storage: Storage, blobs: BlobStore
) -> None:
    config = _config()
    config.research.max_expansion_queries_per_round = 6
    search = _search({STANDARD_FIRST_QUERY: [SearchHit(title="Profile", url=SEED_URL)]})
    extractor = _MapExtractor({SEED_URL: SEED_TEXT})
    summary = await _runner(storage, blobs, config, search, extractor).run(
        _request(depth=Depth.STANDARD, consent=True)
    )

    assert summary.status is SessionStatus.COMPLETED
    assert summary.leads_discovered == 6  # 2 domains + handle + org + email + phone
    assert summary.leads_used == 6
    leads = storage.list_leads(summary.session_id)
    kinds = {(lead.kind, lead.value_normalized) for lead in leads}
    assert ("email", "alice@example.org") in kinds
    assert ("phone", "442079460958") in kinds
    assert ("domain", "example.net") in kinds
    assert ("domain", "partner.org") in kinds
    assert ("handle", "alice_dev") in kinds
    assert ("organisation", "example corp") in kinds
    assert all(lead.status == LeadStatus.USED.value for lead in leads)
    assert summary.leads_used == len(leads)
    queries = storage.list_queries(summary.session_id)
    sensitive_families = {
        query.family for query in queries if query.family in {"expansion_email", "expansion_phone"}
    }
    assert sensitive_families == {"expansion_email", "expansion_phone"}
    assert '"alice@example.org"' in search.queries

    # Default exports/terminal stay redacted for sensitive leads and the queries
    # derived from them, even though this is a full-scope session.
    default_report = build_report(storage, summary.session_id, include_sensitive=False)
    default_json = render_json(default_report)
    default_markdown = render_markdown(default_report)
    for secret in ("alice@example.org", "442079460958", "+44 20 7946 0958"):
        assert secret not in default_json
        assert secret not in default_markdown
    payload = json.loads(default_json)
    sensitive_leads = [
        lead for lead in payload["leads"] if lead["kind"] in {"email", "phone"}
    ]
    assert len(sensitive_leads) == 2
    assert all(lead["redacted"] is True for lead in sensitive_leads)
    assert all(lead["value_display"] == "[REDACTED:sensitive]" for lead in sensitive_leads)
    sensitive_queries = [
        query
        for query in payload["queries"]
        if query["family"] in {"expansion_email", "expansion_phone"}
    ]
    assert len(sensitive_queries) == 2
    assert all(query["redacted"] is True for query in sensitive_queries)
    assert all(query["query"] == "[REDACTED:sensitive]" for query in sensitive_queries)
    assert "Sensitive lead values" in default_markdown
    output = io.StringIO()
    render_terminal(
        default_report, console=Console(file=output, force_terminal=False, width=200)
    )
    assert "Sensitive lead values were redacted in this view." in output.getvalue()
    assert "alice@example.org" not in output.getvalue()

    # Audit trail carries counts only, never the sensitive lead values.
    audit_dump = json.dumps(
        [event.details for event in storage.list_audit_events(summary.session_id)],
        default=str,
    )
    assert "alice@example.org" not in audit_dump
    assert "442079460958" not in audit_dump

    # Explicit full-scope local/export view reveals them.
    full_report = build_report(storage, summary.session_id, include_sensitive=True)
    full_json = render_json(full_report)
    assert "alice@example.org" in full_json
    assert "+44 20 7946 0958" in full_json
    assert 'site:partner.org "Alice Example"' in search.queries


async def test_per_kind_and_total_discovery_caps_apply_before_expansion(
    storage: Storage, blobs: BlobStore
) -> None:
    config = _config()
    config.research.lead_caps.domain = 1
    config.research.lead_caps.organisation = 0
    search = _search({STANDARD_FIRST_QUERY: [SearchHit(title="Profile", url=SEED_URL)]})
    extractor = _MapExtractor({SEED_URL: SEED_TEXT})
    summary = await _runner(storage, blobs, config, search, extractor).run(
        _request(depth=Depth.STANDARD, consent=False)
    )
    assert summary.status is SessionStatus.COMPLETED
    assert summary.expansion_queries_run == 2  # one domain (of two) + handle; no org
    assert summary.leads_discovered == 2
    assert summary.leads_used == 2
    leads = storage.list_leads(summary.session_id)
    assert {(lead.kind, lead.value_normalized) for lead in leads} == {
        ("domain", "example.net"),
        ("handle", "alice_dev"),
    }
    # Second domain and the claim-derived organisation were suppressed by caps.
    assert 'site:partner.org "Alice Example"' not in search.queries
    assert '"Alice Example" "Example Corp"' not in search.queries

    # Total per-source cap applies across all kinds (first discovered lead wins).
    config2 = _config()
    config2.research.lead_caps.max_per_source = 1
    search2 = _search({STANDARD_FIRST_QUERY: [SearchHit(title="Profile", url=SEED_URL)]})
    summary2 = await _runner(storage, blobs, config2, search2, extractor).run(
        _request(depth=Depth.STANDARD, consent=False)
    )
    assert summary2.status is SessionStatus.COMPLETED
    assert summary2.leads_discovered == 1
    assert summary2.leads_used == 1
    leads2 = storage.list_leads(summary2.session_id)
    assert [(lead.kind, lead.value_normalized) for lead in leads2] == [
        ("domain", "example.net")
    ]
    expansion2 = [
        query.query_text
        for query in storage.list_queries(summary2.session_id)
        if query.family.startswith("expansion_")
    ]
    assert expansion2 == ['site:example.net "Alice Example"']


async def test_only_new_leads_are_selected_for_expansion(
    storage: Storage, blobs: BlobStore
) -> None:
    from osint_scraper.storage.models import LeadRow, SessionRow

    config = _config()
    search = _search({})
    runner = _runner(storage, blobs, config, search, _MapExtractor({}))
    storage.add_session(
        SessionRow(
            id="ses_lead_selection",
            target_kind=TargetKind.PERSON.value,
            target_value="Alice Example",
            purpose=ResearchPurpose.PERSONAL_AUDIT.value,
            relationship=SubjectRelationship.SELF.value,
            depth=Depth.STANDARD.value,
            sensitive_consent=False,
            sensitive_scope=SensitiveScope.NONE.value,
            jurisdiction="GDPR",
            status=SessionStatus.COMPLETED.value,
        )
    )
    for lead_id, status, domain in (
        ("led_new", LeadStatus.NEW.value, "partner.org"),
        ("led_dismissed", LeadStatus.DISMISSED.value, "dismissed.org"),
        ("led_used", LeadStatus.USED.value, "used.org"),
    ):
        storage.add_lead(
            LeadRow(
                id=lead_id,
                session_id="ses_lead_selection",
                source_id=None,
                kind="domain",
                value_normalized=domain,
                value_display=domain,
                status=status,
                reason="noise" if status == LeadStatus.DISMISSED.value else None,
            )
        )
    seen: set[str] = set()
    queries = runner._next_expansion_queries(
        session_id="ses_lead_selection",
        target=Target(kind=TargetKind.PERSON, value="Alice Example"),
        per_round_cap=5,
        round_number=1,
        seen_query_keys=seen,
    )
    assert [(query.text, query.lead_id, query.family) for query in queries] == [
        ('site:partner.org "Alice Example"', "led_new", "expansion_domain")
    ]


async def test_page_budget_interrupts_deep_expansion_chain_and_marks_partial(
    storage: Storage, blobs: BlobStore
) -> None:
    config = _config()
    # 2 pages are allowed: seed page (round 0) + alpha page (round 1). The beta hit
    # in round 2 cannot be fetched, so expansion stops and the session is partial.
    config.research.depth_presets["deep"].max_pages = 2
    target = Target(kind=TargetKind.DOMAIN, value="target.example")
    seed_url = "https://target.example/start"
    routes = {
        '"target.example"': [SearchHit(title="Start", url=seed_url)],
        'site:alpha.example "target.example"': [
            SearchHit(title="Alpha", url="https://alpha.example/page")
        ],
        'site:beta.example "target.example"': [
            SearchHit(title="Beta", url="https://beta.example/page")
        ],
        'site:gamma.example "target.example"': [
            SearchHit(title="Gamma", url="https://gamma.example/page")
        ],
    }
    pages = {
        seed_url: "Profile page for target.example. Partner site: alpha.example.",
        "https://alpha.example/page": "Alpha page for target.example. Next partner: beta.example.",
        "https://beta.example/page": "Beta page for target.example. Next partner: gamma.example.",
        "https://gamma.example/page": "Gamma page for target.example. Next partner: delta.example.",
    }
    search = _search(routes)
    summary = await _runner(
        storage, blobs, config, search, _MapExtractor(pages)
    ).run(_request(depth=Depth.DEEP, consent=False, target=target))

    assert summary.status is SessionStatus.PARTIAL
    assert summary.hit_limit is True
    assert summary.pages_attempted == 2
    assert summary.queries_run == 10  # 8 initial + site:alpha + site:beta
    assert summary.expansion_rounds_run == 2
    assert summary.expansion_queries_run == 2
    assert summary.leads_discovered == 2  # alpha + beta; beta page was never fetched
    assert summary.leads_used == 2
    assert summary.sources_extracted == 2
    leads = [
        (lead.value_normalized, lead.status)
        for lead in storage.list_leads(summary.session_id)
    ]
    assert leads == [
        ("alpha.example", LeadStatus.USED.value),
        ("beta.example", LeadStatus.USED.value),
    ]
    assert 'site:beta.example "target.example"' in search.queries
    assert 'site:gamma.example "target.example"' not in search.queries
    rounds = [
        event.details["round"]
        for event in storage.list_audit_events(summary.session_id)
        if event.event == "lead_expansion_round"
    ]
    assert rounds == [1, 2]


async def test_cost_cap_blocks_next_expansion_round_and_marks_partial(
    storage: Storage, blobs: BlobStore
) -> None:
    config = _config()
    config.providers["mock"] = ProviderSettings(
        enabled=True, pricing=ProviderPricing(per_call_usd=1.0)
    )
    config.budget.per_run_usd = 9.0  # 8 initial queries + 1 expansion query
    target = Target(kind=TargetKind.DOMAIN, value="target.example")
    seed_url = "https://target.example/start"
    routes = {
        '"target.example"': [SearchHit(title="Start", url=seed_url)],
        'site:alpha.example "target.example"': [
            SearchHit(title="Alpha", url="https://alpha.example/page")
        ],
        'site:beta.example "target.example"': [
            SearchHit(title="Beta", url="https://beta.example/page")
        ],
    }
    pages = {
        seed_url: "Profile page for target.example. Partner site: alpha.example.",
        "https://alpha.example/page": "Alpha page for target.example. Next partner: beta.example.",
        "https://beta.example/page": "Beta page for target.example. Next partner: gamma.example.",
    }
    search = _search(routes)
    summary = await _runner(
        storage, blobs, config, search, _MapExtractor(pages)
    ).run(_request(depth=Depth.DEEP, consent=False, target=target))

    assert summary.status is SessionStatus.PARTIAL
    assert summary.hit_limit is True
    assert summary.cost_limit_reached is True
    assert summary.cost_usd == pytest.approx(9.0)
    assert summary.max_cost_usd == pytest.approx(9.0)
    assert summary.cost_warnings == ()
    assert summary.queries_run == 9  # 8 initial + site:alpha; site:beta is not run
    assert summary.expansion_rounds_run == 1
    assert summary.expansion_queries_run == 1
    assert summary.leads_discovered == 2  # alpha used; beta discovered from round 1
    assert summary.leads_used == 1
    leads = [
        (lead.value_normalized, lead.status)
        for lead in storage.list_leads(summary.session_id)
    ]
    assert leads == [
        ("alpha.example", LeadStatus.USED.value),
        ("beta.example", LeadStatus.NEW.value),
    ]
    assert 'site:beta.example "target.example"' not in search.queries
    rounds = [
        event.details
        for event in storage.list_audit_events(summary.session_id)
        if event.event == "lead_expansion_round"
    ]
    assert len(rounds) == 1
    assert rounds[0]["round"] == 1
    assert rounds[0]["queries"] == 1
