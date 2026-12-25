# SPDX-License-Identifier: AGPL-3.0-only
from __future__ import annotations

import io
import json

from rich.console import Console

from osint_scraper.config.settings import AppConfig
from osint_scraper.domain.enums import (
    Depth,
    ResearchPurpose,
    SessionStatus,
    SubjectRelationship,
    TargetKind,
)
from osint_scraper.domain.models import SessionRequest, Target
from osint_scraper.engine.runner import ResearchRunner
from osint_scraper.providers.base import SearchHit
from osint_scraper.providers.errors import ProviderTransientError
from osint_scraper.providers.extract.http import DirectHttpExtractor
from osint_scraper.providers.search.mock import MockSearchProvider
from osint_scraper.reporting.builder import build_report
from osint_scraper.reporting.jsonfmt import render_json
from osint_scraper.reporting.markdown import render_markdown
from osint_scraper.reporting.terminal import render_terminal
from osint_scraper.storage.blobs import BlobStore
from osint_scraper.storage.repository import Storage
from tests.helpers import FakeLLMProvider, make_transport, resolver_for

SAFE_PAGE = (
    "<html><head><title>Alice Example | Example Corp</title></head><body><article>"
    "<h1>Alice Example</h1><p>Alice Example works at Example Corp as a research lead. "
    "She joined Example Corp in 2021 and has published several papers on privacy.</p>"
    "</article></body></html>"
)
PII_PAGE = (
    "<html><head><title>Alice Example | Example Corp</title></head><body><article>"
    "<h1>Alice Example</h1><p>Alice Example works at Example Corp as a research lead. "
    "She joined Example Corp in 2021. You can reach her at alice@example.com or "
    "+44 20 7946 0958 for more information about the public project.</p></article></body></html>"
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
                "predicate": "lives on",
                "object": "Mars",
                "category": "other",
                "quote": "Alice Example lives on Mars",
                "confidence": 0.9,
            },
            {
                "subject": "Alice Example",
                "predicate": "bad category",
                "object": "x",
                "category": "sensitive_personal",
                "quote": "Alice Example works at Example Corp",
                "confidence": 0.5,
            },
        ]
    }
)


def _config() -> AppConfig:
    config = AppConfig()
    config.research.http.per_host_delay_seconds = 0.0
    config.research.http.timeout_seconds = 2.0
    # Most tests here isolate claim behaviour from retry/backoff; dedicated
    # resilience tests configure retries explicitly.
    config.research.retry.max_attempts = 1
    return config


def _request(*, consent: bool, external_consent: bool = False) -> SessionRequest:
    return SessionRequest(
        target=Target(kind=TargetKind.PERSON, value="Alice Example"),
        purpose=ResearchPurpose.PERSONAL_AUDIT,
        relationship=SubjectRelationship.SELF,
        depth=Depth.QUICK,
        sensitive_consent=consent,
        external_llm_sensitive_consent=external_consent,
    )


def _runner(
    storage: Storage,
    blobs: BlobStore,
    config: AppConfig,
    llm: FakeLLMProvider,
    page: str,
) -> ResearchRunner:
    routes = {"https://example.com/alice": (200, "text/html", page)}
    transport, _calls = make_transport(routes)
    extractor = DirectHttpExtractor(
        config.research.http, resolver=resolver_for(), transport=transport
    )
    search = MockSearchProvider(
        hits=[SearchHit(title="Alice Example", url="https://example.com/alice")]
    )
    return ResearchRunner(
        storage=storage,
        blobs=blobs,
        config=config,
        search_provider=search,
        extraction_provider=extractor,
        llm_provider=llm,
    )


def _llm_calls(storage: Storage, session_id: str):
    return [c for c in storage.list_provider_calls(session_id) if c.kind == "llm"]


async def test_llm_claim_extraction_stores_only_verified_claims(
    storage: Storage, blobs: BlobStore
) -> None:
    llm = FakeLLMProvider(CLAIMS_JSON, name="fake-llm", usage={"total_tokens": 42})
    runner = _runner(storage, blobs, _config(), llm, SAFE_PAGE)
    summary = await runner.run(_request(consent=False))

    assert summary.status is SessionStatus.COMPLETED
    assert summary.sources_extracted == 1
    assert summary.claims_extracted == 2
    assert summary.claims_rejected == 2
    assert summary.llm_calls == 1
    assert summary.llm_errors == 0
    assert summary.llm_pages_skipped_egress == 0
    assert len(llm.calls) == 1
    call = llm.calls[0]
    assert call["json_schema"] is not None
    assert "Alice Example" in call["messages"][1].content
    assert "Alice Example works at Example Corp" in call["messages"][1].content

    session = storage.get_session(summary.session_id)
    assert session is not None
    assert session.llm_provider == "fake-llm"
    consent = storage.get_consent(summary.session_id)
    assert consent is not None
    assert consent.external_llm_sensitive is False

    findings = storage.list_findings(summary.session_id)
    assert len(findings) == 2
    assert all(f.extraction_method == "llm" for f in findings)
    assert all(f.verification_status == "single_source" for f in findings)
    assert summary.single_source_claims == 2
    assert summary.corroborated_claims == 0
    assert summary.conflicting_claims == 0
    assert all(f.sensitivity == "professional" for f in findings)
    assert all(f.category == "employment" for f in findings)
    assert {f.claim_predicate for f in findings} == {"works at", "joined"}
    assert all(f.claim_subject == "Alice Example" for f in findings)
    assert all(f.claim_object for f in findings)
    assert {f.evidence_quote for f in findings} == {
        "Alice Example works at Example Corp",
        "joined Example Corp in 2021",
    }

    alice_source = storage.list_sources(summary.session_id)[0]
    assert alice_source.text_hash is not None
    stored_text = blobs.get_text(alice_source.text_hash)
    for finding in findings:
        assert finding.evidence_quote is not None
        assert finding.evidence_span_start is not None
        assert finding.evidence_span_end is not None
        assert (
            stored_text[finding.evidence_span_start : finding.evidence_span_end]
            == finding.evidence_quote
        )
        assert finding.text == (
            f"{finding.claim_subject} — {finding.claim_predicate} — {finding.claim_object}"
        )

    calls = _llm_calls(storage, summary.session_id)
    assert len(calls) == 1
    assert calls[0].status == "ok"
    assert calls[0].provider == "fake-llm"
    assert calls[0].units == 42.0
    assert calls[0].latency_ms is not None

    report = build_report(storage, summary.session_id)
    markdown = render_markdown(report)
    assert "## Findings" in markdown
    assert "Alice Example — works at — Example Corp" in markdown
    assert "Alice Example works at Example Corp" in markdown
    assert "| llm |" in markdown
    assert "LLM-extracted claims are accepted only when their quote exists verbatim" in markdown
    payload = json.loads(render_json(report))
    assert payload["session"]["llm_provider"] == "fake-llm"
    assert payload["session"]["summary"]["claims_extracted"] == 2
    llm_findings = [f for f in payload["findings"] if f["extraction_method"] == "llm"]
    assert len(llm_findings) == 2
    assert llm_findings[0]["evidence_quote"]
    assert llm_findings[0]["claim_subject"] == "Alice Example"
    assert llm_findings[0]["claim_predicate"]
    assert llm_findings[0]["claim_object"]
    output = io.StringIO()
    render_terminal(report, console=Console(file=output, force_terminal=False, width=200))
    terminal_text = output.getvalue()
    assert "Findings" in terminal_text
    assert "Evidence quote" in terminal_text
    assert "Alice Example works at Example Corp" in terminal_text


async def test_full_scope_external_llm_skips_sensitive_page_without_consent(
    storage: Storage, blobs: BlobStore
) -> None:
    llm = FakeLLMProvider(CLAIMS_JSON, external_egress=True)
    summary = await _runner(storage, blobs, _config(), llm, PII_PAGE).run(
        _request(consent=True, external_consent=False)
    )
    assert summary.status is SessionStatus.COMPLETED
    assert summary.sensitive_findings >= 2
    assert summary.claims_extracted == 0
    assert summary.llm_calls == 0
    assert summary.llm_pages_skipped_egress == 1
    assert llm.calls == []
    consent = storage.get_consent(summary.session_id)
    assert consent is not None
    assert consent.external_llm_sensitive is False
    findings = storage.list_findings(summary.session_id)
    assert findings
    assert all(f.extraction_method == "sensitive_detector" for f in findings)
    assert _llm_calls(storage, summary.session_id) == []


async def test_full_scope_external_llm_skips_even_page_without_detected_pii(
    storage: Storage, blobs: BlobStore
) -> None:
    llm = FakeLLMProvider(CLAIMS_JSON, external_egress=True)
    summary = await _runner(storage, blobs, _config(), llm, SAFE_PAGE).run(
        _request(consent=True, external_consent=False)
    )
    assert summary.status is SessionStatus.COMPLETED
    assert summary.claims_extracted == 0
    assert summary.llm_calls == 0
    assert summary.llm_pages_skipped_egress == 1
    assert llm.calls == []
    report = build_report(storage, summary.session_id)
    assert "No findings were recorded" in render_markdown(report)


async def test_full_scope_external_llm_with_consent_sends_text(
    storage: Storage, blobs: BlobStore
) -> None:
    llm = FakeLLMProvider(CLAIMS_JSON, external_egress=True, usage={"total_tokens": 17})
    summary = await _runner(storage, blobs, _config(), llm, PII_PAGE).run(
        _request(consent=True, external_consent=True)
    )
    assert summary.claims_extracted == 2
    assert summary.claims_rejected == 2
    assert summary.llm_calls == 1
    assert summary.llm_pages_skipped_egress == 0
    assert summary.sensitive_findings >= 2
    assert len(llm.calls) == 1
    prompt_text = llm.calls[0]["messages"][1].content
    assert "alice@example.com" in prompt_text
    assert "+44 20 7946 0958" in prompt_text
    consent = storage.get_consent(summary.session_id)
    assert consent is not None
    assert consent.external_llm_sensitive is True
    findings = storage.list_findings(summary.session_id)
    methods = {f.extraction_method for f in findings}
    assert methods == {"sensitive_detector", "llm"}
    llm_calls = _llm_calls(storage, summary.session_id)
    assert len(llm_calls) == 1
    assert llm_calls[0].units == 17.0


async def test_full_scope_local_llm_does_not_need_external_consent(
    storage: Storage, blobs: BlobStore
) -> None:
    llm = FakeLLMProvider(CLAIMS_JSON, name="fake-local", external_egress=False)
    summary = await _runner(storage, blobs, _config(), llm, PII_PAGE).run(
        _request(consent=True, external_consent=False)
    )
    assert summary.llm_calls == 1
    assert summary.claims_extracted == 2
    assert summary.llm_pages_skipped_egress == 0
    assert len(llm.calls) == 1
    assert "alice@example.com" in llm.calls[0]["messages"][1].content
    consent = storage.get_consent(summary.session_id)
    assert consent is not None
    assert consent.external_llm_sensitive is False


async def test_external_llm_gets_redacted_text_when_not_full_scope(
    storage: Storage, blobs: BlobStore
) -> None:
    llm = FakeLLMProvider(CLAIMS_JSON, external_egress=True)
    summary = await _runner(storage, blobs, _config(), llm, PII_PAGE).run(
        _request(consent=False)
    )
    assert summary.status is SessionStatus.COMPLETED
    assert summary.claims_extracted == 2
    assert summary.llm_calls == 1
    assert summary.sensitive_findings == 0
    assert len(llm.calls) == 1
    prompt_text = llm.calls[0]["messages"][1].content
    assert "alice@example.com" not in prompt_text
    assert "+44 20 7946 0958" not in prompt_text
    assert "[REDACTED:personal_email]" in prompt_text
    assert "[REDACTED:phone]" in prompt_text
    report = build_report(storage, summary.session_id)
    markdown = render_markdown(report)
    assert "alice@example.com" not in markdown
    assert "Alice Example — works at — Example Corp" in markdown


async def test_company_audit_with_external_llm_receives_redacted_text(
    storage: Storage, blobs: BlobStore
) -> None:
    llm = FakeLLMProvider(CLAIMS_JSON, external_egress=True)
    request = SessionRequest(
        target=Target(kind=TargetKind.PERSON, value="Alice Example"),
        purpose=ResearchPurpose.COMPANY_AUDIT,
        relationship=SubjectRelationship.THIRD_PARTY,
        depth=Depth.QUICK,
        sensitive_consent=True,
        external_llm_sensitive_consent=True,  # not valid outside full scope
    )
    summary = await _runner(storage, blobs, _config(), llm, PII_PAGE).run(request)
    assert summary.claims_extracted == 2
    assert summary.llm_calls == 1
    assert summary.sensitive_findings == 0
    prompt_text = llm.calls[0]["messages"][1].content
    assert "alice@example.com" not in prompt_text
    assert "[REDACTED:personal_email]" in prompt_text
    consent = storage.get_consent(summary.session_id)
    assert consent is not None
    assert consent.scope == "professional_only"
    assert consent.external_llm_sensitive is False


async def test_llm_bad_payload_records_error_but_run_completes(
    storage: Storage, blobs: BlobStore
) -> None:
    llm = FakeLLMProvider("this is not JSON", external_egress=False)
    summary = await _runner(storage, blobs, _config(), llm, SAFE_PAGE).run(
        _request(consent=False)
    )
    assert summary.status is SessionStatus.COMPLETED
    assert summary.sources_extracted == 1
    assert summary.claims_extracted == 0
    assert summary.llm_calls == 0
    assert summary.llm_errors == 1
    calls = _llm_calls(storage, summary.session_id)
    assert len(calls) == 1
    assert calls[0].status == "failed"
    assert calls[0].error and "invalid claim payload" in calls[0].error
    assert storage.list_findings(summary.session_id) == []


async def test_llm_provider_error_records_error_but_run_completes(
    storage: Storage, blobs: BlobStore
) -> None:
    llm = FakeLLMProvider(
        fail_with=ProviderTransientError("LLM temporarily unavailable"),
        external_egress=False,
    )
    summary = await _runner(storage, blobs, _config(), llm, SAFE_PAGE).run(
        _request(consent=False)
    )
    assert summary.status is SessionStatus.COMPLETED
    assert summary.sources_extracted == 1
    assert summary.claims_extracted == 0
    assert summary.llm_calls == 0
    assert summary.llm_errors == 1
    calls = _llm_calls(storage, summary.session_id)
    assert len(calls) == 1
    assert calls[0].status == "failed"
    assert "LLM temporarily unavailable" in (calls[0].error or "")


async def test_llm_unexpected_exception_records_error_but_run_completes(
    storage: Storage, blobs: BlobStore
) -> None:
    llm = FakeLLMProvider(fail_with=RuntimeError("unexpected boom"), external_egress=False)
    summary = await _runner(storage, blobs, _config(), llm, SAFE_PAGE).run(
        _request(consent=False)
    )
    assert summary.status is SessionStatus.COMPLETED
    assert summary.sources_extracted == 1
    assert summary.claims_extracted == 0
    assert summary.llm_errors == 1
    calls = _llm_calls(storage, summary.session_id)
    assert len(calls) == 1
    assert calls[0].status == "failed"
    assert "RuntimeError" in (calls[0].error or "")


class _FlakyLLM(FakeLLMProvider):
    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self.attempts = 0

    async def complete(self, messages, **kwargs):  # type: ignore[no-untyped-def]
        self.attempts += 1
        if self.attempts == 1:
            raise ProviderTransientError("LLM busy")
        return await super().complete(messages, **kwargs)


async def test_transient_llm_error_is_retried_then_succeeds(
    storage: Storage, blobs: BlobStore
) -> None:
    config = _config()
    config.research.retry.max_attempts = 3
    config.research.retry.base_delay_seconds = 0.4
    config.research.retry.jitter = 0.0
    sleeps: list[float] = []

    async def fake_sleep(delay: float) -> None:
        sleeps.append(delay)

    llm = _FlakyLLM(CLAIMS_JSON, name="fake-llm")
    routes = {"https://example.com/alice": (200, "text/html", SAFE_PAGE)}
    transport, _calls = make_transport(routes)
    extractor = DirectHttpExtractor(
        config.research.http, resolver=resolver_for(), transport=transport
    )
    search = MockSearchProvider(
        hits=[SearchHit(title="Alice Example", url="https://example.com/alice")]
    )
    runner = ResearchRunner(
        storage=storage,
        blobs=blobs,
        config=config,
        search_provider=search,
        extraction_provider=extractor,
        llm_provider=llm,
        sleep=fake_sleep,
        rng=lambda: 0.5,
    )
    summary = await runner.run(_request(consent=False))
    assert summary.status is SessionStatus.COMPLETED
    assert summary.claims_extracted == 2
    assert summary.llm_calls == 1
    assert summary.llm_errors == 0
    assert llm.attempts == 2
    assert sleeps == [0.4]
    llm_calls = _llm_calls(storage, summary.session_id)
    assert [c.status for c in llm_calls] == ["failed", "ok"]
    assert llm_calls[0].error == "LLM busy"


async def test_max_claims_per_page_is_respected(storage: Storage, blobs: BlobStore) -> None:
    config = _config()
    config.llm.max_claims_per_page = 1
    llm = FakeLLMProvider(CLAIMS_JSON)
    summary = await _runner(storage, blobs, config, llm, SAFE_PAGE).run(_request(consent=False))
    assert summary.claims_extracted == 1
    assert summary.claims_rejected == 3  # 2 malformed + 1 over the cap
    assert len(storage.list_findings(summary.session_id)) == 1
