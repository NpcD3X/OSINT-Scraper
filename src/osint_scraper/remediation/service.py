# SPDX-License-Identifier: AGPL-3.0-only
"""Remediation item lifecycle: generation, manual status updates and rechecks."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime

from osint_scraper.content.extract import ExtractionError
from osint_scraper.content.fetcher import FetchError
from osint_scraper.domain.enums import (
    REMEDIATION_MANUAL_STATUSES,
    FindingCategory,
    RemediationStatus,
    Sensitivity,
)
from osint_scraper.domain.models import new_id, utcnow
from osint_scraper.providers.base import ExtractionProvider
from osint_scraper.providers.errors import ProviderError
from osint_scraper.remediation.templates import render_request_draft
from osint_scraper.storage.models import FindingRow, RemediationRow
from osint_scraper.storage.repository import Storage


def exposure_type_for_finding(finding: FindingRow) -> str:
    text = (finding.text or "").strip()
    if "@" in text and "." in text.rsplit("@", 1)[-1]:
        return "email"
    if len(re.sub(r"\D", "", text)) >= 7 and not re.search(r"[A-Za-z]", text):
        return "phone"
    return "personal_data"


def exposure_value_present(value: str, text: str) -> bool:
    """Heuristic membership check for a recheck (case-insensitive; digits for phones)."""
    if not value or not text:
        return False
    if "@" in value:
        return value.casefold() in text.casefold()
    digits = re.sub(r"\D", "", value)
    if len(digits) >= 7 and not re.search(r"[A-Za-z]", value):
        return digits in re.sub(r"\D", "", text)
    return value.casefold() in text.casefold()


def generate_remediation_items(storage: Storage, session_id: str) -> list[RemediationRow]:
    """Create remediation tracker items for sensitive findings that lack one yet."""
    session = storage.get_session(session_id)
    if session is None:
        raise KeyError(f"Unknown session: {session_id}")
    existing = {
        item.finding_id for item in storage.list_remediation_items(session_id)
    }
    findings = storage.list_findings(session_id)
    created: list[RemediationRow] = []
    for finding in findings:
        if finding.id in existing:
            continue
        is_sensitive = finding.sensitivity in {
            Sensitivity.PERSONAL.value,
            Sensitivity.RESTRICTED.value,
        } or finding.category == FindingCategory.SENSITIVE_PERSONAL.value
        if not is_sensitive or finding.source_id is None:
            continue
        source = storage.get_source(finding.source_id)
        if source is None:
            continue
        exposure_type = exposure_type_for_finding(finding)
        now = utcnow()
        item = RemediationRow(
            id=new_id("rem"),
            session_id=session_id,
            finding_id=finding.id,
            source_id=source.id,
            exposure_type=exposure_type,
            status=RemediationStatus.IDENTIFIED.value,
            notes=None,
            request_draft=render_request_draft(
                source_url=source.url,
                exposure_type=exposure_type,
                jurisdiction=session.jurisdiction,
            ),
            created_at=now,
            updated_at=now,
        )
        storage.add_remediation_item(item)
        existing.add(finding.id)
        created.append(item)
    return created


def update_remediation_status(
    storage: Storage,
    item_id: str,
    new_status: str,
    *,
    note: str | None = None,
    now: datetime | None = None,
) -> RemediationRow:
    """Apply a manual status change. ``verified_removed`` is reserved for recheck."""
    item = storage.get_remediation_item(item_id)
    if item is None:
        raise KeyError(f"Unknown remediation item: {item_id}")
    if new_status == RemediationStatus.VERIFIED_REMOVED.value:
        raise ValueError(
            "verified_removed can only be set by `remediation recheck` after a successful "
            "re-check; a manual status change or submitted request is not proof of removal."
        )
    if new_status not in REMEDIATION_MANUAL_STATUSES:
        valid = ", ".join(sorted(REMEDIATION_MANUAL_STATUSES))
        raise ValueError(f"Unknown remediation status {new_status!r}. Valid: {valid}.")
    timestamp = now or utcnow()
    fields: dict[str, object] = {
        "status": new_status,
        "updated_at": timestamp,
    }
    if note is not None:
        fields["notes"] = note
    if (
        new_status == RemediationStatus.SUBMITTED.value
        and item.submitted_at is None
    ):
        fields["submitted_at"] = timestamp
    storage.update_remediation_item(item_id, **fields)
    storage.add_audit_event(
        "remediation_status_changed",
        session_id=item.session_id,
        details={
            "item_id": item_id,
            "from": item.status,
            "to": new_status,
            "note": note,
        },
    )
    updated = storage.get_remediation_item(item_id)
    assert updated is not None  # pragma: no cover - row exists (update succeeded)
    return updated


@dataclass(frozen=True)
class RecheckOutcome:
    status: RemediationStatus
    note: str
    found: bool | None


async def recheck_remediation_item(
    storage: Storage,
    item_id: str,
    extractor: ExtractionProvider,
    *,
    now: datetime | None = None,
) -> RecheckOutcome:
    """Refetch the source URL under normal policy and check for the exposed value.

    ``verified_removed`` is only set when the fetch succeeds and the value is not
    found at that source URL. Network/policy/extraction failures set
    ``cannot_verify`` (never treated as removed).
    """
    item = storage.get_remediation_item(item_id)
    if item is None:
        raise KeyError(f"Unknown remediation item: {item_id}")
    timestamp = now or utcnow()
    finding = storage.get_finding(item.finding_id)
    source = storage.get_source(item.source_id) if item.source_id else None
    found: bool | None = None

    if finding is None or source is None:
        status = RemediationStatus.CANNOT_VERIFY
        note = "Recheck impossible: the linked finding or source URL is missing."
    else:
        try:
            document = await extractor.extract(source.url)
        except (FetchError, ExtractionError, ProviderError) as exc:
            status = RemediationStatus.CANNOT_VERIFY
            note = f"Recheck could not fetch/parse the source URL: {exc}"
        else:
            found = exposure_value_present(finding.text, document.text)
            if found:
                status = RemediationStatus.STILL_PUBLIC
                note = (
                    "Recheck at "
                    f"{timestamp.isoformat()}: the exposed value was still found at the "
                    "source URL."
                )
            else:
                status = RemediationStatus.VERIFIED_REMOVED
                note = (
                    "Recheck at "
                    f"{timestamp.isoformat()}: the exposed value was not found at the "
                    "source URL. This verifies only this URL at this time and is not a "
                    "guarantee that the information is removed elsewhere."
                )

    storage.update_remediation_item(
        item.id,
        status=status.value,
        notes=note,
        last_checked_at=timestamp,
        updated_at=timestamp,
    )
    storage.add_audit_event(
        "remediation_rechecked",
        session_id=item.session_id,
        details={
            "item_id": item.id,
            "status": status.value,
            "found": found,
        },
    )
    return RecheckOutcome(status=status, note=note, found=found)
