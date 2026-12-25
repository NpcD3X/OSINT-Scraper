# SPDX-License-Identifier: AGPL-3.0-only
"""Core enumerations.

Values are stored in SQLite as lower-case strings and are part of the on-disk
format, so treat renames as schema migrations.
"""

from enum import StrEnum


class TargetKind(StrEnum):
    PERSON = "person"
    COMPANY = "company"
    USERNAME = "username"
    EMAIL = "email"
    PHONE = "phone"
    DOMAIN = "domain"
    ADDRESS = "address"


class ResearchPurpose(StrEnum):
    PERSONAL_AUDIT = "personal_audit"
    COMPANY_AUDIT = "company_audit"
    PUBLIC_COMPANY_RESEARCH = "public_company_research"
    OTHER = "other"


class SubjectRelationship(StrEnum):
    SELF = "self"
    AUTHORISED = "authorised"
    THIRD_PARTY = "third_party"


class Depth(StrEnum):
    QUICK = "quick"
    STANDARD = "standard"
    DEEP = "deep"


class SensitiveScope(StrEnum):
    """How sensitive findings may be handled in a session."""

    NONE = "none"
    PROFESSIONAL_ONLY = "professional_only"
    FULL = "full"


class SessionStatus(StrEnum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    PARTIAL = "partial"
    FAILED = "failed"
    CANCELLED = "cancelled"


class QueryStatus(StrEnum):
    PENDING = "pending"
    DONE = "done"
    FAILED = "failed"
    SKIPPED = "skipped"


class SourceStatus(StrEnum):
    EXTRACTED = "extracted"
    FETCH_FAILED = "fetch_failed"
    BLOCKED_ROBOTS = "blocked_robots"
    BLOCKED_POLICY = "blocked_policy"
    UNSUPPORTED = "unsupported"
    EXTRACTION_FAILED = "extraction_failed"
    DUPLICATE = "duplicate"


class FindingCategory(StrEnum):
    PROFESSIONAL = "professional"
    EMPLOYMENT = "employment"
    AFFILIATION = "affiliation"
    SOCIAL_PROFILE = "social_profile"
    CONTACT = "contact"
    PUBLICATION = "publication"
    BUSINESS = "business"
    CORPORATE_REGISTRY = "corporate_registry"
    MEDIA = "media"
    REGULATORY = "regulatory"
    PHOTOGRAPH = "photograph"
    SENSITIVE_PERSONAL = "sensitive_personal"
    OTHER = "other"


class Sensitivity(StrEnum):
    PUBLIC = "public"
    PROFESSIONAL = "professional"
    PERSONAL = "personal"
    RESTRICTED = "restricted"


class VerificationStatus(StrEnum):
    DIRECTLY_SUPPORTED = "directly_supported"
    CORROBORATED = "corroborated"
    SINGLE_SOURCE = "single_source"
    POSSIBLE_MATCH = "possible_match"
    UNVERIFIED = "unverified"
    CONFLICTING = "conflicting"


class MatchLevel(StrEnum):
    CONFIRMED = "confirmed"
    STRONG_POSSIBLE = "strong_possible"
    WEAK_POSSIBLE = "weak_possible"
    UNRELATED = "unrelated"
    INSUFFICIENT = "insufficient_evidence"


class PiiCategory(StrEnum):
    PERSONAL_EMAIL = "personal_email"
    PHONE = "phone"


class ProviderKind(StrEnum):
    SEARCH = "search"
    EXTRACTION = "extraction"
    LLM = "llm"


class LeadStatus(StrEnum):
    NEW = "new"
    USED = "used"
    DISMISSED = "dismissed"


class IdentityLinkStatus(StrEnum):
    PROPOSED = "proposed"
    CONFIRMED = "confirmed"
    REJECTED = "rejected"
