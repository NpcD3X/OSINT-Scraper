# SPDX-License-Identifier: AGPL-3.0-only
from __future__ import annotations

import pytest

from osint_scraper.domain.enums import (
    ResearchPurpose,
    SensitiveScope,
    SubjectRelationship,
)
from osint_scraper.privacy.policy import (
    may_send_text_to_external_llm,
    may_store_raw_snapshot,
    may_store_sensitive_findings,
    resolve_external_llm_sensitive_consent,
    resolve_sensitive_scope,
)


@pytest.mark.parametrize(
    ("purpose", "relationship", "consent", "expected"),
    [
        (ResearchPurpose.PERSONAL_AUDIT, SubjectRelationship.SELF, False, SensitiveScope.NONE),
        (
            ResearchPurpose.PERSONAL_AUDIT,
            SubjectRelationship.SELF,
            True,
            SensitiveScope.FULL,
        ),
        (
            ResearchPurpose.PERSONAL_AUDIT,
            SubjectRelationship.AUTHORISED,
            True,
            SensitiveScope.FULL,
        ),
        (
            ResearchPurpose.PERSONAL_AUDIT,
            SubjectRelationship.THIRD_PARTY,
            True,
            SensitiveScope.PROFESSIONAL_ONLY,
        ),
        (ResearchPurpose.COMPANY_AUDIT, SubjectRelationship.SELF, True, SensitiveScope.PROFESSIONAL_ONLY),
        (
            ResearchPurpose.PUBLIC_COMPANY_RESEARCH,
            SubjectRelationship.SELF,
            True,
            SensitiveScope.PROFESSIONAL_ONLY,
        ),
        (ResearchPurpose.OTHER, SubjectRelationship.AUTHORISED, True, SensitiveScope.PROFESSIONAL_ONLY),
        (ResearchPurpose.COMPANY_AUDIT, SubjectRelationship.THIRD_PARTY, False, SensitiveScope.NONE),
    ],
)
def test_scope_matrix(
    purpose: ResearchPurpose,
    relationship: SubjectRelationship,
    consent: bool,
    expected: SensitiveScope,
) -> None:
    assert resolve_sensitive_scope(purpose, relationship, consent) is expected


def test_sensitive_storage_and_snapshot_policy() -> None:
    assert may_store_sensitive_findings(SensitiveScope.FULL) is True
    assert may_store_sensitive_findings(SensitiveScope.PROFESSIONAL_ONLY) is False
    assert may_store_sensitive_findings(SensitiveScope.NONE) is False
    assert may_store_raw_snapshot(SensitiveScope.FULL, True) is True
    assert may_store_raw_snapshot(SensitiveScope.FULL, False) is False
    assert may_store_raw_snapshot(SensitiveScope.PROFESSIONAL_ONLY, True) is False
    assert may_store_raw_snapshot(SensitiveScope.NONE, True) is False


def test_external_llm_sensitive_consent_only_valid_in_full_scope() -> None:
    assert resolve_external_llm_sensitive_consent(SensitiveScope.FULL, True) is True
    assert resolve_external_llm_sensitive_consent(SensitiveScope.FULL, False) is False
    assert resolve_external_llm_sensitive_consent(SensitiveScope.PROFESSIONAL_ONLY, True) is False
    assert resolve_external_llm_sensitive_consent(SensitiveScope.NONE, True) is False


def test_may_send_text_to_external_llm_matrix() -> None:
    # Full scope keeps raw stored text, so external egress needs explicit consent
    # for every page, regardless of whether the detectors found anything.
    assert (
        may_send_text_to_external_llm(
            SensitiveScope.FULL, external_llm_sensitive_consent=False
        )
        is False
    )
    assert (
        may_send_text_to_external_llm(
            SensitiveScope.FULL, external_llm_sensitive_consent=True
        )
        is True
    )
    # Non-full scopes store only redacted text, so the redacted text may be sent.
    assert (
        may_send_text_to_external_llm(
            SensitiveScope.NONE, external_llm_sensitive_consent=False
        )
        is True
    )
    assert (
        may_send_text_to_external_llm(
            SensitiveScope.PROFESSIONAL_ONLY, external_llm_sensitive_consent=False
        )
        is True
    )
