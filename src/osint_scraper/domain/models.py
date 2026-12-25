# SPDX-License-Identifier: AGPL-3.0-only
"""Domain models used between the CLI, engine, providers and storage."""

from __future__ import annotations

import re
import uuid
from datetime import UTC, datetime

from pydantic import BaseModel, ConfigDict, Field, field_validator

from osint_scraper.domain.enums import (
    Depth,
    ResearchPurpose,
    SubjectRelationship,
    TargetKind,
)


def utcnow() -> datetime:
    """Timezone-aware UTC timestamp."""
    return datetime.now(UTC)


def new_id(prefix: str) -> str:
    """Generate a short, prefixed, URL-safe identifier."""
    return f"{prefix}_{uuid.uuid4().hex[:20]}"


class Target(BaseModel):
    """A research seed."""

    model_config = ConfigDict(frozen=True)

    kind: TargetKind
    value: str = Field(min_length=1, max_length=512)
    context: str | None = Field(default=None, max_length=512)

    @field_validator("value")
    @classmethod
    def _strip_value(cls, value: str) -> str:
        cleaned = " ".join(value.split())
        if not cleaned:
            raise ValueError("target value must not be blank")
        return cleaned

    @property
    def normalized(self) -> str:
        value = self.value.strip()
        if self.kind in {
            TargetKind.USERNAME,
            TargetKind.EMAIL,
            TargetKind.DOMAIN,
        }:
            return value.lower()
        return value


class SessionRequest(BaseModel):
    """Everything needed to start a research session."""

    model_config = ConfigDict(frozen=True)

    target: Target
    purpose: ResearchPurpose
    relationship: SubjectRelationship = SubjectRelationship.SELF
    depth: Depth = Depth.STANDARD
    sensitive_consent: bool
    external_llm_sensitive_consent: bool = False
    jurisdiction: str = "GDPR"
    search_provider: str | None = None
    llm_provider: str | None = None


_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


def normalize_domain(value: str) -> str:
    """Normalise a domain for comparison."""
    cleaned = value.strip().lower().rstrip(".")
    if cleaned.startswith("www."):
        cleaned = cleaned[4:]
    return cleaned


def is_valid_domain(value: str) -> bool:
    return bool(_DOMAIN_RE.match(normalize_domain(value)))
