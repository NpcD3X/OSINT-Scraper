# SPDX-License-Identifier: AGPL-3.0-only
"""Lead discovery and bounded expansion-query generation.

After each research round, public identifiers found in freshly extracted,
stored page text (and organisation-like claim objects) become *leads*. Leads
are persisted in the ``leads`` table with status ``new`` and only become
expansion search queries within explicit caps:

* ``max_expansion_rounds`` from the depth preset (QUICK 0, STANDARD 1, DEEP 3);
* ``research.max_expansion_queries_per_round`` leads per expansion round;
* the normal run budgets (queries, pages, time, soft cost cap).

Policy rules:

* Lead discovery reads the *stored* text blob, so in limited/no sensitive scope
  emails/phones are already redacted and cannot be discovered. As defence in
  depth, email and phone lead discovery is additionally gated to full scope.
* Credential-like spans are redacted before storage and are never leads.
* DOB/national-ID/address detections are not turned into leads.
* Expansion produces ordinary search queries; it never contacts anyone and
  never bypasses the policy gate. Leads are proposals for more searching, not
  identity confirmations.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import datetime
from urllib.parse import unquote, urlsplit

from osint_scraper.content.canonical import registered_domain
from osint_scraper.content.detectors.pii import detect_pii
from osint_scraper.domain.enums import (
    LeadKind,
    LeadStatus,
    PiiCategory,
    SensitiveScope,
    TargetKind,
)
from osint_scraper.domain.models import Target, utcnow
from osint_scraper.engine.queries import PlannedQuery, _quote
from osint_scraper.extraction.claims import REDACTED_MARKER
from osint_scraper.storage.models import FindingRow, LeadRow
from osint_scraper.storage.repository import Storage

# TLD-like file extensions that appear in text ("report.pdf", "main.py") and
# should not be mistaken for domains even when the suffix is a real ccTLD.
_NON_DOMAIN_TLDS = frozenset(
    {
        "pdf", "html", "htm", "shtml", "xhtml", "txt", "md", "csv", "json", "xml",
        "yaml", "yml", "js", "mjs", "cjs", "css", "scss", "png", "jpg", "jpeg",
        "gif", "svg", "webp", "ico", "bmp", "mp3", "mp4", "wav", "avi", "mov",
        "zip", "gz", "tar", "rar", "7z", "exe", "dll", "so", "php", "asp",
        "aspx", "jsp", "py", "rb", "go", "rs", "java", "c", "h", "cpp", "sh",
        "log", "conf", "ini", "toml", "lock", "doc", "docx", "xls", "xlsx",
        "ppt", "pptx", "odt", "ods", "rtf",
    }
)

# Platforms/aggregators that are poor site: expansion targets; profile URLs on
# several of them are converted into handle leads instead.
_DOMAIN_DENYLIST = frozenset(
    {
        "linkedin.com", "facebook.com", "twitter.com", "x.com", "instagram.com",
        "github.com", "gitlab.com", "reddit.com", "youtube.com", "youtu.be",
        "tiktok.com", "pinterest.com", "medium.com", "wikipedia.org",
        "wikimedia.org", "google.com", "google-analytics.com",
        "googletagmanager.com", "gstatic.com", "schema.org", "w3.org",
        "cloudflare.com", "amazonaws.com", "apple.com", "microsoft.com",
        "wordpress.org", "wordpress.com", "blogspot.com", "substack.com",
        "tumblr.com", "threads.net", "whatsapp.com", "telegram.org", "t.me",
        "bit.ly", "tinyurl.com", "archive.org",
    }
)

# Claims predicates whose objects tend to be organisations/affiliations worth
# one bounded follow-up query. Objects from other predicates (dates, free-text
# publications, product slogans) are not expanded.
_ORG_PREDICATES = frozenset(
    {
        "works at", "worked at", "joined", "graduated from", "studied at",
        "acquired", "founded", "founded by", "director of", "ceo of", "cto of",
        "cfo of", "coo of", "board member of", "member of", "partner at",
        "parent organization", "subsidiary", "subsidiaries", "owned by", "owns",
        "affiliated with", "employment",
    }
)

_DOMAIN_RE = re.compile(
    r"(?<![\w@.-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24}(?![\w-])"
)
_HANDLE_RE = re.compile(
    r"(?<![\w@./])@([A-Za-z][A-Za-z0-9_-]{2,29})(?!\w|\.[A-Za-z]{2,})"
)
_URL_RE = re.compile(r"https?://[^\s<>\"')\]]+")
_PROFILE_URL_RE = re.compile(
    r"(?<![\w.-])(?:https?://)?(?:www\.)?"
    r"(?:github\.com|gitlab\.com|x\.com|twitter\.com|instagram\.com|reddit\.com|linkedin\.com)"
    r"/[^\s<>\"')\]]+",
    re.IGNORECASE,
)
_HANDLE_RESERVED = frozenset(
    {
        "admin", "info", "contact", "support", "example", "test", "import",
        "media", "charset", "viewport", "license", "param", "returns", "see",
    }
)
_URL_RESERVED = {
    "github.com": frozenset(
        {
            "about", "features", "pricing", "login", "signup", "explore", "topics",
            "settings", "orgs", "users", "search", "sponsors", "marketplace",
            "notifications", "new", "organizations", "collections", "events",
            "site", "security", "enterprise", "team",
        }
    ),
    "gitlab.com": frozenset(
        {"explore", "users", "help", "dashboard", "projects", "groups", "search", "admin"}
    ),
    "x.com": frozenset(
        {
            "home", "explore", "search", "i", "settings", "login", "signup",
            "intent", "share", "hashtag", "notifications", "messages",
        }
    ),
    "instagram.com": frozenset(
        {"explore", "reels", "stories", "accounts", "direct", "p", "reel", "tv"}
    ),
}
_URL_RESERVED["twitter.com"] = _URL_RESERVED["x.com"]

_ORG_WORD_RE = re.compile(r"[A-Za-z][A-Za-z&'.-]*")


@dataclass(frozen=True)
class LeadCaps:
    """Per-source discovery caps (config mirrors these in ``research.lead_caps``)."""

    max_per_source: int = 20
    domain: int = 4
    handle: int = 4
    organisation: int = 4
    email: int = 3
    phone: int = 3


@dataclass(frozen=True)
class DiscoveredLead:
    kind: str
    value_normalized: str
    value_display: str
    source_id: str


def _registrable(host: str) -> str:
    """Registrable domain for a bare host or URL (``registered_domain`` needs a URL)."""
    cleaned = host.strip().strip(".").lower()
    if not cleaned or " " in cleaned:
        return ""
    if "://" not in cleaned:
        cleaned = f"https://{cleaned}/"
    return registered_domain(cleaned)


def _target_domains(target: Target) -> set[str]:
    domains: set[str] = set()
    if target.kind is TargetKind.DOMAIN:
        reg = _registrable(target.value)
        if reg:
            domains.add(reg)
    elif target.kind is TargetKind.EMAIL and "@" in target.value:
        reg = _registrable(target.value.rsplit("@", 1)[-1])
        if reg:
            domains.add(reg)
    return domains


def _valid_lead_domain(domain: str) -> bool:
    if not domain or len(domain) > 253 or "." not in domain:
        return False
    label, tld = domain.rsplit(".", 1)
    if not label or tld.lower() in _NON_DOMAIN_TLDS or not tld.isalpha():
        return False
    return not any(not part for part in domain.split("."))


def _normalize_domain(raw: str) -> str | None:
    cleaned = raw.strip().strip(".,;:()[]{}<>\"'").lower()
    if cleaned.startswith("www."):
        cleaned = cleaned[4:]
    if "@" in cleaned or "/" in cleaned or not _valid_lead_domain(cleaned):
        return None
    reg = _registrable(cleaned)
    if not reg or not _valid_lead_domain(reg):
        return None
    return reg


def _handles_from_url(url: str) -> list[str]:
    try:
        parts = urlsplit(url)
    except ValueError:
        return []
    host = (parts.hostname or "").lower()
    if host.startswith("www."):
        host = host[4:]
    segments = [unquote(part) for part in parts.path.split("/") if part]
    if not segments:
        return []
    reserved = _URL_RESERVED.get(host)
    if reserved is not None:
        candidate = segments[0]
        if candidate.lower() in reserved or not re.fullmatch(r"[A-Za-z0-9_.-]{3,40}", candidate):
            return []
        return [candidate]
    if host == "reddit.com" and len(segments) >= 2 and segments[0].lower() in {"user", "u"}:
        candidate = segments[1]
        if re.fullmatch(r"[A-Za-z0-9_-]{3,30}", candidate):
            return [candidate]
    if host == "linkedin.com" and len(segments) >= 2 and segments[0].lower() == "in":
        candidate = segments[1]
        if re.fullmatch(r"[A-Za-z0-9_-]{3,60}", candidate):
            return [candidate]
    return []


def _normalize_handle(raw: str) -> str | None:
    cleaned = raw.strip().lstrip("@").strip().lower()
    if not re.fullmatch(r"[a-z][a-z0-9_.-]{2,39}", cleaned):
        return None
    if cleaned in _HANDLE_RESERVED:
        return None
    return cleaned


def discover_leads_from_text(
    text: str,
    *,
    source_id: str,
    final_url: str | None,
    target: Target,
    scope: SensitiveScope,
    caps: LeadCaps | None = None,
) -> list[DiscoveredLead]:
    """Find bounded public leads (and full-scope email/phone leads) in one page."""
    if not text:
        return []
    limits = caps or LeadCaps()
    if limits.max_per_source <= 0:
        return []
    leads: list[DiscoveredLead] = []
    seen: set[tuple[str, str]] = set()

    def add(kind: str, normalized: str, display: str) -> bool:
        key = (kind, normalized)
        if key in seen:
            return False
        seen.add(key)
        leads.append(
            DiscoveredLead(
                kind=kind,
                value_normalized=normalized,
                value_display=display,
                source_id=source_id,
            )
        )
        return True

    target_value = target.normalized.casefold().strip()
    target_handle = target_value.lstrip("@") if target.kind is TargetKind.USERNAME else ""
    target_domains = _target_domains(target)

    # Domains: the page's own host first, then domains mentioned in the text by
    # frequency. Platform/file-like/target domains are skipped.
    domain_counts: Counter[str] = Counter()
    for match in _DOMAIN_RE.finditer(text):
        normalized = _normalize_domain(match.group(0))
        if normalized is not None:
            domain_counts[normalized] += 1
    domain_candidates: list[str] = []
    if final_url:
        try:
            host = (urlsplit(final_url).hostname or "").lower()
        except ValueError:
            host = ""
        host_domain = _normalize_domain(host)
        if host_domain is not None:
            domain_candidates.append(host_domain)
    domain_candidates.extend(
        domain for domain, _count in sorted(domain_counts.items(), key=lambda item: (-item[1], item[0]))
    )
    added_domains = 0
    for domain in domain_candidates:
        if added_domains >= limits.domain:
            break
        if domain in target_domains or domain in _DOMAIN_DENYLIST:
            continue
        if add(LeadKind.DOMAIN.value, domain, domain):
            added_domains += 1

    # Handles from @mentions and social profile URLs.
    handle_candidates: list[str] = []
    for match in _HANDLE_RE.finditer(text):
        normalized = _normalize_handle(match.group(1))
        if normalized is not None:
            handle_candidates.append(normalized)
    if final_url:
        for raw_handle in _handles_from_url(final_url):
            normalized_handle = _normalize_handle(raw_handle)
            if normalized_handle is not None:
                handle_candidates.append(normalized_handle)
    for pattern in (_URL_RE, _PROFILE_URL_RE):
        for url_match in pattern.finditer(text):
            url_text = url_match.group(0).rstrip(".,;:!?)")
            if "://" not in url_text:
                url_text = f"https://{url_text}"
            for raw_handle in _handles_from_url(url_text):
                normalized_handle = _normalize_handle(raw_handle)
                if normalized_handle is not None:
                    handle_candidates.append(normalized_handle)
    added_handles = 0
    for handle in handle_candidates:
        if added_handles >= limits.handle:
            break
        if handle in (target_handle, target_value):
            continue
        if add(LeadKind.HANDLE.value, handle, f"@{handle}"):
            added_handles += 1

    # Sensitive contact identifiers are only expanded in full sensitive scope.
    # Outside full scope stored text is redacted, and this explicit gate keeps
    # the policy invariant even if a caller passes unredacted text by mistake.
    if scope is SensitiveScope.FULL:
        emails = 0
        phones = 0
        for detection in detect_pii(text):
            if detection.category is PiiCategory.PERSONAL_EMAIL:
                if emails >= limits.email:
                    continue
                normalized_email = detection.value.strip().lower()
                if normalized_email == target_value:
                    continue
                if add(LeadKind.EMAIL.value, normalized_email, normalized_email):
                    emails += 1
            elif detection.category is PiiCategory.PHONE:
                if phones >= limits.phone:
                    continue
                digits = re.sub(r"\D", "", detection.value)
                if len(digits) < 7:
                    continue
                if add(LeadKind.PHONE.value, digits, detection.value):
                    phones += 1

    return leads[: limits.max_per_source]


def discover_org_leads(
    findings: Sequence[FindingRow],
    *,
    target: Target,
    source_ids: Iterable[str],
    caps: LeadCaps | None = None,
) -> list[DiscoveredLead]:
    """Derive organisation leads from claim objects for selected predicates."""
    limits = caps or LeadCaps()
    if limits.max_per_source <= 0 or limits.organisation <= 0:
        return []
    allowed_sources = set(source_ids)
    target_norm = " ".join(target.normalized.split()).casefold()
    leads: list[DiscoveredLead] = []
    seen: set[str] = set()
    per_source: Counter[str] = Counter()
    for finding in findings:
        if finding.source_id is None or finding.source_id not in allowed_sources:
            continue
        if finding.extraction_method not in {"deterministic", "llm"}:
            continue
        predicate = " ".join((finding.claim_predicate or "").split()).casefold()
        if predicate not in _ORG_PREDICATES:
            continue
        raw_object = finding.claim_object or ""
        if REDACTED_MARKER in raw_object:
            continue
        cleaned = " ".join(raw_object.split()).strip("\"' ").strip(".,;:")
        if not (2 <= len(cleaned) <= 80):
            continue
        words = cleaned.split()
        if len(words) > 8:
            continue
        if "@" in cleaned or "http://" in cleaned.lower() or "https://" in cleaned.lower():
            continue
        if len(_ORG_WORD_RE.findall(cleaned)) < 1 or sum(ch.isalpha() for ch in cleaned) < 2:
            continue
        if cleaned.casefold() == target_norm:
            continue
        normalized = cleaned.casefold()
        if normalized in seen:
            continue
        if per_source[finding.source_id] >= limits.organisation:
            continue
        seen.add(normalized)
        per_source[finding.source_id] += 1
        leads.append(
            DiscoveredLead(
                kind=LeadKind.ORGANISATION.value,
                value_normalized=normalized,
                value_display=cleaned,
                source_id=finding.source_id,
            )
        )
    return leads


def normalize_query_key(text: str) -> str:
    """Case/whitespace-insensitive key used to dedupe planned and expansion queries."""
    return " ".join(text.casefold().split())


def expansion_query_for_lead(
    lead: LeadRow, target: Target, *, round_number: int
) -> PlannedQuery | None:
    """Turn one lead into a single bounded follow-up search query.

    Returns ``None`` when the lead cannot safely produce a query (unknown kind,
    redacted/empty value, invalid domain).
    """
    kind = lead.kind
    normalized = (lead.value_normalized or "").strip()
    display = (lead.value_display or normalized).strip()
    if not normalized or REDACTED_MARKER in normalized or REDACTED_MARKER in display:
        return None
    target_quote = _quote(target.normalized)
    if kind == LeadKind.DOMAIN.value:
        if not _valid_lead_domain(normalized):
            return None
        text = f"site:{normalized} {target_quote}"
    elif kind == LeadKind.HANDLE.value:
        text = f"{_quote(f'@{normalized}')} {target_quote}"
    elif kind == LeadKind.EMAIL.value:
        if "@" not in normalized:
            return None
        text = _quote(normalized)
    elif kind == LeadKind.PHONE.value:
        digits = re.sub(r"\D", "", normalized)
        if len(digits) < 7:
            return None
        text = _quote(display)
    elif kind == LeadKind.ORGANISATION.value:
        text = f"{target_quote} {_quote(display)}"
    else:
        return None
    if REDACTED_MARKER in text:
        return None
    return PlannedQuery(
        text=text,
        family=f"expansion_{kind}",
        lead_id=lead.id,
        expansion_round=round_number,
    )


def _clean_review_reason(reason: str | None) -> str | None:
    if reason is None:
        return None
    cleaned = " ".join(reason.split())
    if not cleaned:
        return None
    if len(cleaned) > 500:
        raise ValueError("Lead review reason must be 500 characters or fewer.")
    return cleaned


def dismiss_lead(
    storage: Storage,
    lead_id: str,
    *,
    reason: str | None = None,
    now: datetime | None = None,
) -> LeadRow:
    """Dismiss an unused (``new``) lead so it is excluded from future expansion.

    Used leads already produced expansion queries and cannot be dismissed (the
    query history stays truthful). Audit events record identifiers and the
    user-supplied review reason only — never the lead value.
    """
    lead = storage.get_lead(lead_id)
    if lead is None:
        raise KeyError(f"Unknown lead: {lead_id}")
    if lead.status == LeadStatus.USED.value:
        raise ValueError(
            "Lead already used for an expansion query; only unused 'new' or dismissed "
            "leads can be dismissed."
        )
    cleaned = _clean_review_reason(reason)
    if lead.status == LeadStatus.DISMISSED.value and (
        cleaned is None or cleaned == lead.reason
    ):
        return lead
    previous = lead.status
    timestamp = now or utcnow()
    fields: dict[str, object] = {
        "status": LeadStatus.DISMISSED.value,
        "reviewed_at": timestamp,
    }
    if cleaned is not None:
        fields["reason"] = cleaned
    storage.update_lead(lead_id, **fields)
    storage.add_audit_event(
        "lead_dismissed",
        session_id=lead.session_id,
        details={
            "lead_id": lead_id,
            "kind": lead.kind,
            "from_status": previous,
            "reason": cleaned,
        },
    )
    updated = storage.get_lead(lead_id)
    assert updated is not None  # pragma: no cover - row exists (update succeeded)
    return updated


def restore_lead(
    storage: Storage,
    lead_id: str,
    *,
    now: datetime | None = None,
) -> LeadRow:
    """Return a dismissed lead to ``new`` so it is eligible for future expansion."""
    lead = storage.get_lead(lead_id)
    if lead is None:
        raise KeyError(f"Unknown lead: {lead_id}")
    if lead.status != LeadStatus.DISMISSED.value:
        raise ValueError(
            f"Only dismissed leads can be restored (lead {lead_id} is '{lead.status}')."
        )
    timestamp = now or utcnow()
    storage.update_lead(
        lead_id,
        status=LeadStatus.NEW.value,
        reason=None,
        reviewed_at=timestamp,
    )
    storage.add_audit_event(
        "lead_restored",
        session_id=lead.session_id,
        details={
            "lead_id": lead_id,
            "kind": lead.kind,
            "previous_reason": lead.reason,
        },
    )
    updated = storage.get_lead(lead_id)
    assert updated is not None  # pragma: no cover - row exists (update succeeded)
    return updated
