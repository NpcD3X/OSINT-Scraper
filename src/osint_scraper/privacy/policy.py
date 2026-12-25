# SPDX-License-Identifier: AGPL-3.0-only
"""Consent and sensitive-data policy.

The project follows a strict-by-default policy:

* Nothing sensitive is persisted without explicit session consent.
* Full personal-sensitive discovery is only available for a personal
  digital-footprint audit of the user or an authorised subject.
* Every other purpose/relationship combination is limited to
  professional/business information.
* Credentials/authentication secrets are never stored, in any scope.

These rules are pure functions and constants so they can be audited and tested
without touching the database or network.
"""

from __future__ import annotations

from osint_scraper.domain.enums import (
    ResearchPurpose,
    SensitiveScope,
    SubjectRelationship,
)

POLICY_PROFILE = "strict"
DEFAULT_JURISDICTION = "GDPR"


def resolve_sensitive_scope(
    purpose: ResearchPurpose,
    relationship: SubjectRelationship,
    sensitive_consent: bool,
) -> SensitiveScope:
    """Resolve the session's sensitive-data scope from consent and purpose."""
    if not sensitive_consent:
        return SensitiveScope.NONE
    if purpose is ResearchPurpose.PERSONAL_AUDIT and relationship in {
        SubjectRelationship.SELF,
        SubjectRelationship.AUTHORISED,
    }:
        return SensitiveScope.FULL
    return SensitiveScope.PROFESSIONAL_ONLY


def may_store_sensitive_findings(scope: SensitiveScope) -> bool:
    """Sensitive findings are only stored locally in a full-scope session."""
    return scope is SensitiveScope.FULL


def may_store_raw_snapshot(scope: SensitiveScope, include_raw_snapshots: bool) -> bool:
    """Raw page snapshots risk carrying unredacted sensitive data.

    They are disabled by default and only permitted under full scope.
    """
    return include_raw_snapshots and scope is SensitiveScope.FULL


def export_includes_sensitive_by_default() -> bool:
    """Exports are redacted unless the user explicitly opts in per export."""
    return False


def resolve_external_llm_sensitive_consent(
    scope: SensitiveScope, requested: bool
) -> bool:
    """External-LLM consent for sensitive spans is only meaningful in full scope."""
    return bool(requested and scope is SensitiveScope.FULL)


def may_send_text_to_external_llm(
    scope: SensitiveScope,
    *,
    external_llm_sensitive_consent: bool,
) -> bool:
    """Decide whether stored page text may be sent to an external LLM.

    Outside full scope the stored text is already redacted, so the redacted
    text may be sent. In full scope the stored text can contain raw sensitive
    spans (and detectors may miss some), so *no* page text may be sent to an
    external provider without explicit per-session consent. That consent is
    itself only valid in full scope. Local providers do not use this check.
    """
    if scope is not SensitiveScope.FULL:
        return True
    return bool(external_llm_sensitive_consent)
