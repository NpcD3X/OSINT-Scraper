# SPDX-License-Identifier: AGPL-3.0-only
from __future__ import annotations

import json

from osint_scraper.config.settings import AppConfig
from osint_scraper.domain.enums import (
    Depth,
    ProviderKind,
    ResearchPurpose,
    Sensitivity,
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
from osint_scraper.storage.blobs import BlobStore
from osint_scraper.storage.repository import Storage

TEXT_SECRET = "S3cret!Pass"
AWS_SECRET = "AKIAABCDEFGHIJKLMNOP"
RAW_SECRET = "rawsecret12345"

PAGE_TEXT = (
    "Alice Example works at Example Corp. Contact alice@example.com.\n"
    "Date of birth: 12 March 1990\n"
    "Address: 123 Main Street, Springfield, IL 62704\n"
    "SSN: 123-45-6789\n"
    "Passport Number: A1234567\n"
    f"password: {TEXT_SECRET}\n"
    f"aws key {AWS_SECRET}\n"
)
RAW_HTML = (
    "<html><body><article><p>Alice Example</p></article>"
    f"<script>api_key = \"{RAW_SECRET}\";</script></body></html>"
)


class _StaticExtractor:
    info = ProviderInfo(
        name="http",
        kind=ProviderKind.EXTRACTION,
        title="Static test extractor",
        description="test",
        requires_api_key=False,
        external_egress=False,
    )

    async def extract(self, url: str) -> ExtractedDocument:
        return ExtractedDocument(
            url=url,
            final_url=url,
            title="Alice Example profile",
            author=None,
            published_at=None,
            site_name=None,
            description=None,
            text=PAGE_TEXT,
            content_type="text/html",
            status_code=200,
            extraction_provider="http",
            raw_html=RAW_HTML,
        )

    async def health_check(self) -> ProviderHealth:
        return ProviderHealth(ok=True, message="ok")

    async def aclose(self) -> None:
        return None


def _config(*, raw_snapshots: bool = False) -> AppConfig:
    config = AppConfig()
    config.research.http.per_host_delay_seconds = 0.0
    config.research.retry.max_attempts = 1
    config.reporting.include_raw_snapshots = raw_snapshots
    return config


def _search() -> MockSearchProvider:
    def responder(query: str, max_results: int) -> list[SearchHit]:
        if query == '"Alice Example"':
            return [SearchHit(title="Profile", url="https://example.com/alice")]
        return []

    return MockSearchProvider(responder=responder)


def _request(*, consent: bool) -> SessionRequest:
    return SessionRequest(
        target=Target(kind=TargetKind.PERSON, value="Alice Example"),
        purpose=ResearchPurpose.PERSONAL_AUDIT,
        relationship=SubjectRelationship.SELF,
        depth=Depth.QUICK,
        sensitive_consent=consent,
    )


async def test_full_scope_stores_new_pii_but_never_credentials(
    storage: Storage, blobs: BlobStore
) -> None:
    config = _config(raw_snapshots=True)
    runner = ResearchRunner(
        storage=storage,
        blobs=blobs,
        config=config,
        search_provider=_search(),
        extraction_provider=_StaticExtractor(),
    )
    summary = await runner.run(_request(consent=True))

    assert summary.sources_extracted == 1
    assert summary.sensitive_findings == 5
    assert summary.credentials_redacted == 3  # 2 in text + 1 in raw HTML snapshot
    assert summary.redactions == 2  # text credential spans
    findings = storage.list_findings(summary.session_id)
    sensitive = [f for f in findings if f.sensitivity == Sensitivity.RESTRICTED.value]
    assert len(sensitive) == 5
    assert any(f.text == "12 March 1990" for f in sensitive)
    assert any(f.text == "123 Main Street, Springfield, IL 62704" for f in sensitive)
    assert any(f.text == "123-45-6789" for f in sensitive)
    assert any(f.text == "alice@example.com" for f in sensitive)
    values = [f.text for f in findings]
    assert all(TEXT_SECRET not in value for value in values)
    assert all(AWS_SECRET not in value for value in values)

    source = storage.list_sources(summary.session_id)[0]
    assert source.text_hash is not None and source.raw_hash is not None
    stored_text = blobs.get_text(source.text_hash)
    stored_raw = blobs.get_text(source.raw_hash)
    # Full-scope stored text keeps PII and period; credentials are always removed.
    assert "alice@example.com" in stored_text
    assert "12 March 1990" in stored_text
    assert "123 Main Street" in stored_text
    assert TEXT_SECRET not in stored_text
    assert AWS_SECRET not in stored_text
    assert "[REDACTED:credential]" in stored_text
    assert RAW_SECRET not in stored_raw
    assert "[REDACTED:credential]" in stored_raw

    report = build_report(storage, summary.session_id, include_sensitive=True)
    payload_text = render_json(report)
    for secret in (TEXT_SECRET, AWS_SECRET, RAW_SECRET):
        assert secret not in payload_text
    payload = json.loads(payload_text)
    assert payload["session"]["summary"]["credentials_redacted"] == 3
    assert payload["session"]["summary"]["raw_snapshots_pruned"] == 0
    markdown = render_markdown(report)
    assert "Credential-like content was detected and redacted" in markdown
    assert TEXT_SECRET not in markdown

    audit = storage.list_audit_events(summary.session_id)
    credential_events = [event for event in audit if event.event == "credentials_redacted"]
    assert len(credential_events) == 1
    assert credential_events[0].details == {"spans_redacted": 3, "values_stored": False}
    assert all(secret not in json.dumps(e.details) for e in audit for secret in (
        TEXT_SECRET, AWS_SECRET, RAW_SECRET
    ))


async def test_limited_scope_redacts_new_pii_and_credentials_before_storage(
    storage: Storage, blobs: BlobStore
) -> None:
    config = _config(raw_snapshots=True)
    runner = ResearchRunner(
        storage=storage,
        blobs=blobs,
        config=config,
        search_provider=_search(),
        extraction_provider=_StaticExtractor(),
    )
    summary = await runner.run(_request(consent=False))

    assert summary.sources_extracted == 1
    assert summary.sensitive_findings == 0
    assert summary.credentials_redacted == 2
    assert summary.redactions == 7  # 5 PII detections + 2 credential spans
    assert all(
        finding.sensitivity not in {"personal", "restricted"}
        for finding in storage.list_findings(summary.session_id)
    )
    source = storage.list_sources(summary.session_id)[0]
    assert source.raw_hash is None  # raw snapshots only in full scope
    assert source.redaction_count == 7
    assert source.text_hash is not None
    stored_text = blobs.get_text(source.text_hash)
    for category in (
        "personal_email",
        "date_of_birth",
        "postal_address",
        "national_id",
        "credential",
    ):
        assert f"[REDACTED:{category}]" in stored_text
    for raw_value in (
        "alice@example.com",
        "12 March 1990",
        "123 Main Street",
        "123-45-6789",
        "A1234567",
        TEXT_SECRET,
        AWS_SECRET,
    ):
        assert raw_value not in stored_text
    report = build_report(storage, summary.session_id)
    assert report.include_sensitive is False
    assert TEXT_SECRET not in render_json(report)
