# SPDX-License-Identifier: AGPL-3.0-only
from __future__ import annotations

from collections import Counter
from datetime import UTC, datetime

import pytest

from osint_scraper.domain.enums import (
    FindingCategory,
    LeadKind,
    LeadStatus,
    SensitiveScope,
    Sensitivity,
    TargetKind,
    VerificationStatus,
)
from osint_scraper.domain.models import Target
from osint_scraper.engine.leads import (
    LeadCaps,
    discover_leads_from_text,
    discover_org_leads,
    dismiss_lead,
    expansion_query_for_lead,
    normalize_query_key,
    restore_lead,
)
from osint_scraper.storage.models import FindingRow, LeadRow, SessionRow
from osint_scraper.storage.repository import Storage

TARGET = Target(kind=TargetKind.PERSON, value="Alice Example")


def _kinds_and_values(leads: list) -> set[tuple[str, str]]:
    return {(lead.kind, lead.value_normalized) for lead in leads}


def test_discover_public_identifiers_from_text_and_final_url() -> None:
    text = (
        "Alice Example works with partners. Visit https://www.example.org/team for details "
        "or read report.pdf. Follow @alice_dev on social media. Code lives at "
        "https://github.com/alice-dev/project and the profile is at "
        "https://linkedin.com/in/alice-example. Also linkedin.com/company/example, "
        "github.com/about and x.com/home are navigation links. Contact press@example.org "
        "or +44 20 7946 0958."
    )
    leads = discover_leads_from_text(
        text,
        source_id="src_1",
        final_url="https://profiles.example.net/alice",
        target=TARGET,
        scope=SensitiveScope.NONE,
    )
    found = _kinds_and_values(leads)
    # Source host and mentioned domain are reduced to registrable domains.
    assert ("domain", "example.net") in found
    assert ("domain", "example.org") in found
    assert ("handle", "alice_dev") in found
    assert ("handle", "alice-dev") in found
    assert ("handle", "alice-example") in found
    # File-like strings, platform domains and reserved profile paths produce nothing.
    assert not any(value.endswith(".pdf") for _kind, value in found)
    assert not any(
        value in {"linkedin.com", "github.com", "x.com"} and kind == "domain"
        for kind, value in found
    )
    assert ("handle", "about") not in found
    assert ("handle", "home") not in found
    assert ("handle", "company") not in found
    # Sensitive contact identifiers are not discovered outside full scope.
    assert not any(kind in {"email", "phone"} for kind, _value in found)
    assert len(leads) <= 12
    assert all(lead.source_id == "src_1" for lead in leads)


def test_contact_leads_require_full_scope_and_never_come_from_redacted_text() -> None:
    raw = (
        "Reach Alice at alice@example.org or +44 20 7946 0958. "
        "Alice Example works at Example Corp and @alice_dev writes here."
    )
    limited = discover_leads_from_text(
        raw, source_id="s", final_url=None, target=TARGET, scope=SensitiveScope.PROFESSIONAL_ONLY
    )
    assert not any(lead.kind in {"email", "phone"} for lead in limited)
    assert ("handle", "alice_dev") in _kinds_and_values(limited)

    full = discover_leads_from_text(
        raw, source_id="s", final_url=None, target=TARGET, scope=SensitiveScope.FULL
    )
    full_pairs = _kinds_and_values(full)
    assert ("email", "alice@example.org") in full_pairs
    assert ("phone", "442079460958") in full_pairs
    email_lead = next(lead for lead in full if lead.kind == "email")
    phone_lead = next(lead for lead in full if lead.kind == "phone")
    assert email_lead.value_display == "alice@example.org"
    assert phone_lead.value_display == "+44 20 7946 0958"

    # Stored text in limited scope has [REDACTED:*] markers; even if full scope is
    # passed with such text no email/phone values can be discovered.
    redacted = (
        "Reach Alice at [REDACTED:personal_email] or [REDACTED:phone]. "
        "Alice Example works at Example Corp."
    )
    assert discover_leads_from_text(
        redacted, source_id="s", final_url=None, target=TARGET, scope=SensitiveScope.FULL
    ) == []
    # Credential placeholders or raw credential-like assignments never become leads.
    credential_text = "password: SuperSecret!42 api_key = abcd1234efgh alice@example.org"
    credential_leads = discover_leads_from_text(
        credential_text, source_id="s", final_url=None, target=TARGET, scope=SensitiveScope.FULL
    )
    assert not any("SuperSecret" in lead.value_normalized for lead in credential_leads)
    assert not any("abcd1234" in lead.value_normalized for lead in credential_leads)


def test_domain_leads_skip_target_domains_and_handles_skip_target_username() -> None:
    domain_target = Target(kind=TargetKind.DOMAIN, value="Example.COM")
    leads = discover_leads_from_text(
        "See example.com, blog.example.com and partner.org. Also example.com's @example.",
        source_id="s",
        final_url="https://example.com/profile",
        target=domain_target,
        scope=SensitiveScope.NONE,
    )
    assert _kinds_and_values(leads) == {("domain", "partner.org")}

    user_target = Target(kind=TargetKind.USERNAME, value="Alice")
    user_leads = discover_leads_from_text(
        "Profile @alice and @alice_dev, mirror at github.com/alice and github.com/alice-dev.",
        source_id="s",
        final_url="https://github.com/alice",
        target=user_target,
        scope=SensitiveScope.NONE,
    )
    handles = {lead.value_normalized for lead in user_leads if lead.kind == "handle"}
    assert handles == {"alice_dev", "alice-dev"}
    assert [lead.value_display for lead in user_leads if lead.kind == "handle"] == [
        "@alice_dev",
        "@alice-dev",
    ]


def test_discover_org_leads_only_from_selected_claim_predicates() -> None:
    def finding(
        finding_id: str,
        source_id: str,
        predicate: str,
        obj: str,
        *,
        method: str = "deterministic",
    ) -> FindingRow:
        return FindingRow(
            id=finding_id,
            session_id="ses",
            source_id=source_id,
            category=FindingCategory.EMPLOYMENT.value,
            sensitivity=Sensitivity.PROFESSIONAL.value,
            text=f"Alice Example — {predicate} — {obj}",
            confidence=0.7,
            verification_status=VerificationStatus.DIRECTLY_SUPPORTED.value,
            extraction_method=method,
            claim_subject="Alice Example",
            claim_predicate=predicate,
            claim_object=obj,
        )

    findings = [
        finding("f1", "s1", "works at", "Example Corp"),
        finding("f2", "s1", "joined", "  Example Corp  "),
        finding("f3", "s1", "graduated from", "Example University", method="llm"),
        finding("f4", "s1", "acquired", "Beta Holdings"),
        finding("f5", "s1", "founded in", "1999"),  # predicate not expanded
        finding("f6", "s1", "published", "A Paper About Things"),  # predicate not expanded
        finding("f7", "s1", "works at", "Alice Example"),  # equals target
        finding("f8", "s1", "works at", "[REDACTED:credential]"),  # redaction marker
        finding("f9", "s1", "works at", "info@example.org"),  # email, not an org lead
        finding("f10", "s2", "works at", "Other Org"),  # not this round's source
        finding("f11", "s1", "works at", "Ignored Detector", method="sensitive_detector"),
        finding("f12", "s1", "director of", "Example Corp"),  # duplicate
        finding("f13", "s1", "works at", "1234567890"),  # no letters
    ]
    leads = discover_org_leads(findings, target=TARGET, source_ids={"s1"})
    assert [(lead.kind, lead.value_display) for lead in leads] == [
        (LeadKind.ORGANISATION.value, "Example Corp"),
        (LeadKind.ORGANISATION.value, "Example University"),
        (LeadKind.ORGANISATION.value, "Beta Holdings"),
    ]
    assert all(lead.kind == "organisation" and lead.source_id == "s1" for lead in leads)


def _lead(kind: str, normalized: str, display: str | None = None, lead_id: str = "led_1") -> LeadRow:
    return LeadRow(
        id=lead_id,
        session_id="ses",
        source_id="src",
        kind=kind,
        value_normalized=normalized,
        value_display=display or normalized,
        status="new",
    )


def test_expansion_query_templates_and_invalid_leads() -> None:
    target = Target(kind=TargetKind.PERSON, value="Alice Example")
    cases = [
        (_lead("domain", "partner.org"), 'site:partner.org "Alice Example"', "expansion_domain"),
        (_lead("handle", "alice_dev", "@alice_dev"), '"@alice_dev" "Alice Example"', "expansion_handle"),
        (_lead("email", "alice@example.org"), '"alice@example.org"', "expansion_email"),
        (_lead("phone", "442079460958", "+44 20 7946 0958"), '"+44 20 7946 0958"', "expansion_phone"),
        (
            _lead("organisation", "example corp", "Example Corp"),
            '"Alice Example" "Example Corp"',
            "expansion_organisation",
        ),
    ]
    for lead, expected_text, expected_family in cases:
        query = expansion_query_for_lead(lead, target, round_number=2)
        assert query is not None
        assert query.text == expected_text
        assert query.family == expected_family
        assert query.lead_id == "led_1"
        assert query.expansion_round == 2

    for bad in (
        _lead("domain", "not a domain"),
        _lead("domain", "file.pdf"),
        _lead("handle", "[REDACTED:credential]", "@[REDACTED:credential]"),
        _lead("email", "not-an-email"),
        _lead("phone", "123"),
        _lead("unknown", "value"),
        _lead("organisation", "Example Corp", "[REDACTED:sensitive]"),
    ):
        assert expansion_query_for_lead(bad, target, round_number=1) is None
    assert normalize_query_key('  "Alice   Example" ') == '"alice example"'


def test_per_kind_and_total_discovery_caps_are_enforced() -> None:
    text = (
        "Domains: one.example, two.example, three.example. "
        "Handles: @alpha_dev, @beta_dev, @gamma_dev. "
        "Emails: alice@example.org, bob@example.org, carol@example.org. "
        "Phone: +44 20 7946 0958. "
    )
    limited = discover_leads_from_text(
        text,
        source_id="s",
        final_url=None,
        target=TARGET,
        scope=SensitiveScope.FULL,
        caps=LeadCaps(domain=2, handle=1, email=1, phone=0, max_per_source=20),
    )
    counts = Counter(lead.kind for lead in limited)
    assert counts == {"domain": 2, "handle": 1, "email": 1}
    # Equal-frequency domains are ordered alphabetically before the cap is applied.
    assert [lead.value_normalized for lead in limited if lead.kind == "domain"] == [
        "one.example",
        "three.example",
    ]
    assert [lead.value_normalized for lead in limited if lead.kind == "handle"] == [
        "alpha_dev",
    ]
    assert [lead.value_normalized for lead in limited if lead.kind == "email"] == [
        "alice@example.org",
    ]

    no_kinds = discover_leads_from_text(
        text,
        source_id="s",
        final_url=None,
        target=TARGET,
        scope=SensitiveScope.FULL,
        caps=LeadCaps(domain=0, handle=0, email=0, phone=0, max_per_source=20),
    )
    assert no_kinds == []

    total_capped = discover_leads_from_text(
        text,
        source_id="s",
        final_url=None,
        target=TARGET,
        scope=SensitiveScope.FULL,
        caps=LeadCaps(max_per_source=2),
    )
    assert len(total_capped) == 2
    assert all(lead.kind == "domain" for lead in total_capped)

    phone_capped = discover_leads_from_text(
        "Call +44 20 7946 0958 or +44 20 7946 0957. Reach alice@example.org.",
        source_id="s",
        final_url=None,
        target=TARGET,
        scope=SensitiveScope.FULL,
        caps=LeadCaps(email=0, phone=1),
    )
    assert Counter(lead.kind for lead in phone_capped) == {"phone": 1}

    def org_finding(finding_id: str, obj: str) -> FindingRow:
        return FindingRow(
            id=finding_id,
            session_id="ses",
            source_id="s1",
            category=FindingCategory.EMPLOYMENT.value,
            sensitivity=Sensitivity.PROFESSIONAL.value,
            text="Alice Example — works at — " + obj,
            confidence=0.7,
            verification_status=VerificationStatus.DIRECTLY_SUPPORTED.value,
            extraction_method="deterministic",
            claim_subject="Alice Example",
            claim_predicate="works at",
            claim_object=obj,
        )

    org_findings = [
        org_finding("f1", "Org One"),
        org_finding("f2", "Org Two"),
        org_finding("f3", "Org Three"),
    ]
    capped_orgs = discover_org_leads(
        org_findings,
        target=TARGET,
        source_ids={"s1"},
        caps=LeadCaps(organisation=1),
    )
    assert [lead.value_display for lead in capped_orgs] == ["Org One"]
    assert (
        discover_org_leads(
            org_findings,
            target=TARGET,
            source_ids={"s1"},
            caps=LeadCaps(organisation=0),
        )
        == []
    )


def _seed_review_lead(
    storage: Storage,
    lead_id: str = "led_review",
    *,
    status: str = LeadStatus.NEW.value,
    value: str = "partner.org",
    kind: str = "domain",
    session_id: str = "ses_review",
) -> LeadRow:
    storage.add_session(
        SessionRow(
            id=session_id,
            target_kind=TargetKind.PERSON.value,
            target_value="Alice Example",
            purpose="personal_audit",
            relationship="self",
            depth="standard",
            sensitive_consent=False,
            sensitive_scope=SensitiveScope.NONE.value,
            jurisdiction="GDPR",
            status="completed",
        )
    )
    lead = LeadRow(
        id=lead_id,
        session_id=session_id,
        source_id=None,
        kind=kind,
        value_normalized=value,
        value_display=value,
        status=status,
    )
    storage.add_lead(lead)
    return lead


def test_dismiss_and_restore_lead_lifecycle_with_audit(storage: Storage) -> None:
    _seed_review_lead(storage)
    first_time = datetime(2026, 12, 26, 10, 0, tzinfo=UTC)

    dismissed = dismiss_lead(
        storage, "led_review", reason="  wrong   person ", now=first_time
    )
    assert dismissed.status == LeadStatus.DISMISSED.value
    assert dismissed.reason == "wrong person"
    assert dismissed.reviewed_at is not None
    events = storage.list_audit_events("ses_review")
    assert events[-1].event == "lead_dismissed"
    assert events[-1].details == {
        "lead_id": "led_review",
        "kind": "domain",
        "from_status": "new",
        "reason": "wrong person",
    }
    # The lead value is never copied into audit details.
    assert "partner.org" not in str(events[-1].details)
    event_count = len(events)

    # Repeating the same dismissal is idempotent and writes no new audit event.
    again = dismiss_lead(storage, "led_review")
    assert again.status == LeadStatus.DISMISSED.value
    assert again.reason == "wrong person"
    assert len(storage.list_audit_events("ses_review")) == event_count

    # A new reason updates the existing dismissal and is audited.
    updated = dismiss_lead(storage, "led_review", reason="different person")
    assert updated.reason == "different person"
    assert len(storage.list_audit_events("ses_review")) == event_count + 1

    restored = restore_lead(storage, "led_review", now=first_time)
    assert restored.status == LeadStatus.NEW.value
    assert restored.reason is None
    assert restored.reviewed_at is not None
    restore_event = storage.list_audit_events("ses_review")[-1]
    assert restore_event.event == "lead_restored"
    assert restore_event.details == {
        "lead_id": "led_review",
        "kind": "domain",
        "previous_reason": "different person",
    }
    assert "partner.org" not in str(restore_event.details)

    with pytest.raises(ValueError, match="Only dismissed leads"):
        restore_lead(storage, "led_review")
    with pytest.raises(ValueError, match="500 characters"):
        dismiss_lead(storage, "led_review", reason="x" * 501)
    assert storage.get_lead("led_review").status == LeadStatus.NEW.value  # type: ignore[union-attr]


def test_used_leads_cannot_be_dismissed_and_missing_leads_fail(storage: Storage) -> None:
    _seed_review_lead(storage, "led_used", status=LeadStatus.USED.value)
    with pytest.raises(ValueError, match="already used"):
        dismiss_lead(storage, "led_used", reason="too late")
    with pytest.raises(ValueError, match="Only dismissed leads"):
        restore_lead(storage, "led_used")
    with pytest.raises(KeyError, match="Unknown lead"):
        dismiss_lead(storage, "led_missing")
    with pytest.raises(KeyError, match="Unknown lead"):
        restore_lead(storage, "led_missing")
