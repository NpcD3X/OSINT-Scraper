# SPDX-License-Identifier: AGPL-3.0-only
"""Removal-request draft and guidance templates.

Drafts are intentionally generic and contain placeholders for the requester to
complete; they never embed the exposed sensitive value itself. This is not
legal advice — users should adapt wording to their situation and applicable law.
"""

from __future__ import annotations

EXPOSURE_LABELS: dict[str, str] = {
    "email": "personal email address",
    "phone": "personal phone number",
    "personal_data": "personal information",
}


def exposure_label(exposure_type: str) -> str:
    return EXPOSURE_LABELS.get(exposure_type, "personal information")


def render_request_draft(
    *, source_url: str, exposure_type: str, jurisdiction: str
) -> str:
    """Create a removal/erasure request draft with placeholders (no raw PII)."""
    law = (
        "Article 17 of the EU General Data Protection Regulation (GDPR)"
        if "gdpr" in (jurisdiction or "").casefold()
        else "applicable data-protection and privacy law"
    )
    label = exposure_label(exposure_type)
    return (
        "Subject: Request to remove my personal information from your site\n\n"
        "To whom it may concern,\n\n"
        "I am requesting the removal of my personal information that appears at the "
        "following URL:\n"
        f"{source_url}\n\n"
        f"Type of information: {label}.\n"
        "Specific information: [describe or quote the information; attach a screenshot "
        "if helpful]\n\n"
        "Please treat this as a request under "
        f"{law} to erase the personal information identified above, and confirm in "
        "writing once it has been removed or explain why you cannot remove it.\n\n"
        "Requester details:\n"
        "  Full name: [your full name]\n"
        "  Contact: [your email or postal address]\n"
        "  Relationship to the information: [data subject / authorised representative]\n"
        "  Date: [date]\n\n"
        "This draft was generated locally by OSINT-Scraper. Review it before sending.\n"
    )


def guidance_for(source_url: str, exposure_type: str) -> list[str]:
    """Generic, non-jurisdiction-specific removal guidance steps."""
    label = exposure_label(exposure_type)
    return [
        f"Open the source page ({source_url}) and check for a 'Privacy', 'Remove my "
        "information', 'Opt out', 'Data subject request' or 'Contact' link.",
        "If a privacy policy or contact page exists, use its contact details and include "
        f"the source URL and the {label} you want removed.",
        "If the page is a search-engine result or cache, use that search engine's personal "
        "information removal tool for the specific result URL instead of the source site.",
        "Review and complete the request draft in this item; send it yourself. Automated "
        "sending is not performed by OSINT-Scraper.",
        "After sending, mark the item 'submitted' and keep any response/reference number in "
        "the notes (use `remediation status <item-id> submitted --note \"...\"`).",
        "After the publisher responds or the waiting period passes, run "
        "`remediation recheck <item-id>`. Only a successful recheck that no longer finds "
        "the value at the source URL sets 'verified_removed'; a submitted request alone "
        "never proves removal.",
        "If the publisher does not respond or refuses without a valid reason, consider the "
        "complaint or escalation process of your local data-protection authority.",
    ]
