# SPDX-License-Identifier: AGPL-3.0-only
from __future__ import annotations

from datetime import UTC, datetime

import pytest

from osint_scraper.config.settings import AppConfig
from osint_scraper.content.fetcher import FetchFailed
from osint_scraper.domain.enums import (
    Depth,
    ProviderKind,
    RemediationStatus,
    ResearchPurpose,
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
from osint_scraper.providers.extract.http import DirectHttpExtractor
from osint_scraper.providers.search.mock import MockSearchProvider
from osint_scraper.remediation.service import (
    exposure_type_for_finding,
    exposure_value_present,
    generate_remediation_items,
    recheck_remediation_item,
    update_remediation_status,
)
from osint_scraper.remediation.templates import (
    exposure_label,
    guidance_for,
    render_request_draft,
)
from osint_scraper.reporting.builder import build_report
from osint_scraper.reporting.jsonfmt import render_json
from osint_scraper.reporting.markdown import render_markdown
from osint_scraper.storage.blobs import BlobStore
from osint_scraper.storage.models import FindingRow, SessionRow, SourceRow
from osint_scraper.storage.repository import Storage
from tests.helpers import make_transport, resolver_for

SOURCE_URL = "https://example.com/alice"


def _seed(storage: Storage, *, jurisdiction: str = "GDPR") -> tuple[str, str, str]:
    session_id, source_id, finding_id = "ses_rem", "src_rem", "fnd_rem"
    storage.add_session(
        SessionRow(
            id=session_id,
            target_kind="person",
            target_value="Alice Example",
            purpose="personal_audit",
            relationship="self",
            depth="quick",
            sensitive_consent=True,
            sensitive_scope="full",
            jurisdiction=jurisdiction,
            status="completed",
        )
    )
    storage.add_source(
        SourceRow(
            id=source_id,
            session_id=session_id,
            url=SOURCE_URL,
            canonical_url=SOURCE_URL,
            domain="example.com",
            title="Alice Example profile",
            status="extracted",
        )
    )
    storage.add_finding(
        FindingRow(
            id=finding_id,
            session_id=session_id,
            source_id=source_id,
            category="sensitive_personal",
            sensitivity="restricted",
            text="alice@example.com",
            verification_status="directly_supported",
            extraction_method="sensitive_detector",
        )
    )
    return session_id, source_id, finding_id


def test_templates_and_guidance() -> None:
    draft = render_request_draft(
        source_url=SOURCE_URL, exposure_type="email", jurisdiction="GDPR"
    )
    assert SOURCE_URL in draft
    assert "personal email address" in draft
    assert "Article 17" in draft
    assert "[your full name]" in draft
    assert "alice@example.com" not in draft  # no raw exposed value in the draft
    generic = render_request_draft(
        source_url=SOURCE_URL, exposure_type="phone", jurisdiction="other"
    )
    assert "applicable data-protection and privacy law" in generic
    assert "personal phone number" in generic
    assert exposure_label("email") == "personal email address"
    assert exposure_label("personal_data") == "personal information"
    steps = guidance_for(SOURCE_URL, "email")
    assert len(steps) >= 5
    assert any("remediation recheck" in step for step in steps)
    assert any("Automated" in step or "not performed" in step for step in steps)


def test_exposure_types_and_value_presence() -> None:
    email = FindingRow(
        id="f1", session_id="s", category="sensitive_personal", sensitivity="restricted",
        text="alice@example.com", verification_status="directly_supported",
    )
    phone = FindingRow(
        id="f2", session_id="s", category="sensitive_personal", sensitivity="restricted",
        text="+44 20 7946 0958", verification_status="directly_supported",
    )
    other = FindingRow(
        id="f3", session_id="s", category="sensitive_personal", sensitivity="restricted",
        text="some identifier", verification_status="directly_supported",
    )
    assert exposure_type_for_finding(email) == "email"
    assert exposure_type_for_finding(phone) == "phone"
    assert exposure_type_for_finding(other) == "personal_data"

    assert exposure_value_present("alice@example.com", "Contact ALICE@example.com now") is True
    assert exposure_value_present("alice@example.com", "Nothing here") is False
    assert exposure_value_present("+44 20 7946 0958", "Call +442079460958 today") is True
    assert exposure_value_present("+44 20 7946 0958", "No number") is False
    assert exposure_value_present("some identifier", "Some Identifier appears") is True
    assert exposure_value_present("", "text") is False


def test_generate_remediation_items_is_idempotent(storage: Storage) -> None:
    session_id, _, finding_id = _seed(storage)
    # A non-sensitive finding must not produce an item.
    storage.add_finding(
        FindingRow(
            id="fnd_claim",
            session_id=session_id,
            source_id="src_rem",
            category="employment",
            sensitivity="professional",
            text="claim",
            verification_status="single_source",
            extraction_method="deterministic",
        )
    )
    created = generate_remediation_items(storage, session_id)
    assert len(created) == 1
    item = created[0]
    assert item.finding_id == finding_id
    assert item.source_id == "src_rem"
    assert item.exposure_type == "email"
    assert item.status == "identified"
    assert item.request_draft and SOURCE_URL in item.request_draft
    assert "alice@example.com" not in item.request_draft
    assert generate_remediation_items(storage, session_id) == []
    assert len(storage.list_remediation_items(session_id)) == 1
    assert storage.get_remediation_item(item.id) is not None


def test_manual_status_updates_never_set_verified_removed(storage: Storage) -> None:
    session_id, _, _ = _seed(storage)
    item = generate_remediation_items(storage, session_id)[0]
    now = datetime(2026, 12, 25, 12, 0, tzinfo=UTC)
    updated = update_remediation_status(
        storage, item.id, "submitted", note="sent by email, ref 42", now=now
    )
    assert updated.status == "submitted"
    assert updated.notes == "sent by email, ref 42"
    assert updated.submitted_at is not None
    assert storage.list_audit_events(session_id)[-1].event == "remediation_status_changed"

    with pytest.raises(ValueError, match="verified_removed"):
        update_remediation_status(storage, item.id, "verified_removed")
    assert storage.get_remediation_item(item.id).status == "submitted"  # type: ignore[union-attr]
    with pytest.raises(ValueError, match="Unknown remediation status"):
        update_remediation_status(storage, item.id, "not_a_status")
    with pytest.raises(KeyError):
        update_remediation_status(storage, "rem_missing", "submitted")

    acknowledged = update_remediation_status(storage, item.id, "acknowledged")
    assert acknowledged.status == "acknowledged"
    assert acknowledged.notes == "sent by email, ref 42"  # preserved when no new note


class _FakeExtractor:
    info = ProviderInfo(
        name="fake-extract",
        kind=ProviderKind.EXTRACTION,
        title="Fake",
        description="test",
        requires_api_key=False,
        external_egress=False,
    )

    def __init__(self, text: str | None = None, error: Exception | None = None) -> None:
        self._text = text
        self._error = error
        self.calls = 0

    async def extract(self, url: str) -> ExtractedDocument:
        self.calls += 1
        if self._error is not None:
            raise self._error
        return ExtractedDocument(
            url=url,
            final_url=url,
            title="Page",
            author=None,
            published_at=None,
            site_name=None,
            description=None,
            text=self._text or "",
            content_type="text/html",
            status_code=200,
            extraction_provider="fake-extract",
        )

    async def health_check(self) -> ProviderHealth:
        return ProviderHealth(ok=True, message="ok")

    async def aclose(self) -> None:
        return None


async def test_recheck_sets_still_public_or_verified_removed_only_on_success(
    storage: Storage,
) -> None:
    session_id, _, _ = _seed(storage)
    item = generate_remediation_items(storage, session_id)[0]

    still = await recheck_remediation_item(
        storage, item.id, _FakeExtractor(text="Contact alice@example.com for details")
    )
    assert still.status is RemediationStatus.STILL_PUBLIC
    assert still.found is True
    assert storage.get_remediation_item(item.id).status == "still_public"  # type: ignore[union-attr]
    assert storage.list_audit_events(session_id)[-1].event == "remediation_rechecked"

    removed = await recheck_remediation_item(
        storage, item.id, _FakeExtractor(text="This page no longer lists the address.")
    )
    assert removed.status is RemediationStatus.VERIFIED_REMOVED
    assert removed.found is False
    assert "not a guarantee" in removed.note
    assert storage.get_remediation_item(item.id).status == "verified_removed"  # type: ignore[union-attr]
    assert storage.get_remediation_item(item.id).last_checked_at is not None  # type: ignore[union-attr]

    failed = await recheck_remediation_item(
        storage, item.id, _FakeExtractor(error=FetchFailed("HTTP 403", status_code=403))
    )
    assert failed.status is RemediationStatus.CANNOT_VERIFY
    assert failed.found is None
    assert storage.get_remediation_item(item.id).status == "cannot_verify"  # type: ignore[union-attr]


async def test_runner_creates_remediation_items_and_reports_them(
    storage: Storage, blobs: BlobStore
) -> None:
    page = (
        "<html><head><title>Alice Example profile</title></head><body><article>"
        "<h1>Alice Example</h1><p>Alice Example works at Example Corp. Contact her at "
        "alice@example.com or +44 20 7946 0958 for project details.</p>"
        "</article></body></html>"
    )
    config = AppConfig()
    config.research.http.per_host_delay_seconds = 0.0
    config.research.retry.max_attempts = 1
    transport, _calls = make_transport({SOURCE_URL: (200, "text/html", page)})
    extractor = DirectHttpExtractor(
        config.research.http, resolver=resolver_for(), transport=transport
    )
    search = MockSearchProvider(hits=[SearchHit(title="Alice Example", url=SOURCE_URL)])
    runner = ResearchRunner(
        storage=storage,
        blobs=blobs,
        config=config,
        search_provider=search,
        extraction_provider=extractor,
    )
    request = SessionRequest(
        target=Target(kind=TargetKind.PERSON, value="Alice Example"),
        purpose=ResearchPurpose.PERSONAL_AUDIT,
        relationship=SubjectRelationship.SELF,
        depth=Depth.QUICK,
        sensitive_consent=True,
    )
    summary = await runner.run(request)

    assert summary.status is SessionStatus.COMPLETED
    assert summary.sensitive_findings >= 2
    assert summary.remediation_items_created == summary.sensitive_findings
    items = storage.list_remediation_items(summary.session_id)
    assert len(items) == summary.sensitive_findings
    assert {item.exposure_type for item in items} >= {"email", "phone"}
    assert all(item.status == "identified" for item in items)
    assert all(item.request_draft and SOURCE_URL in item.request_draft for item in items)

    report = build_report(storage, summary.session_id)
    assert len(report.remediation_items) == len(items)
    markdown = render_markdown(report)
    assert "## Remediation" in markdown
    assert items[0].id in markdown
    assert "not proof of removal" in markdown
    import json

    payload = json.loads(render_json(report))
    assert payload["session"]["summary"]["remediation_items_created"] == len(items)
    assert len(payload["remediation"]) == len(items)
    assert payload["remediation"][0]["request_draft"]

    # Session deletion cascades remediation items.
    assert storage.delete_session(summary.session_id) is True
    assert storage.list_remediation_items(summary.session_id) == []
