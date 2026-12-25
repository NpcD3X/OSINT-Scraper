# SPDX-License-Identifier: AGPL-3.0-only
from __future__ import annotations

import pytest

from osint_scraper.domain.enums import (
    ResearchPurpose,
    SensitiveScope,
    SubjectRelationship,
)
from osint_scraper.privacy.policy import (
    may_store_raw_snapshot,
    may_store_sensitive_findings,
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
