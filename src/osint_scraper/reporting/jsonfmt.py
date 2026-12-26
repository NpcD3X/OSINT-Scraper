# SPDX-License-Identifier: AGPL-3.0-only
"""Versioned JSON report rendering."""

from __future__ import annotations

import json
from dataclasses import asdict
from typing import Any

from osint_scraper import __version__
from osint_scraper.reporting.builder import ReportData

REPORT_SCHEMA_VERSION = "report-v1"


def _iso(value: object) -> str | None:
    if value is None:
        return None
    if hasattr(value, "isoformat"):
        return str(value.isoformat())
    return str(value)


def report_to_dict(report: ReportData) -> dict[str, Any]:
    session = report.session
    consent = report.consent
    return {
        "schema_version": REPORT_SCHEMA_VERSION,
        "tool": {"name": "osint-scraper", "version": __version__},
        "generated_at": report.generated_at.isoformat(),
        "include_sensitive": report.include_sensitive,
        "methodology": asdict(report.methodology),
        "coverage": asdict(report.coverage),
        "session": {
            "id": session.id,
            "target_kind": session.target_kind,
            "target_value": session.target_value,
            "target_context": session.target_context,
            "purpose": session.purpose,
            "relationship": session.relationship,
            "depth": session.depth,
            "status": session.status,
            "jurisdiction": session.jurisdiction,
            "sensitive_consent": session.sensitive_consent,
            "sensitive_scope": session.sensitive_scope,
            "search_provider": session.search_provider,
            "llm_provider": session.llm_provider,
            "created_at": _iso(session.created_at),
            "started_at": _iso(session.started_at),
            "finished_at": _iso(session.finished_at),
            "error": session.error,
            "summary": session.summary or {},
            "budget": session.budget_snapshot or {},
        },
        "consent": None
        if consent is None
        else {
            "id": consent.id,
            "sensitive_discovery": consent.sensitive_discovery,
            "scope": consent.scope,
            "external_llm_sensitive": consent.external_llm_sensitive,
            "jurisdiction": consent.jurisdiction,
            "policy_profile": consent.policy_profile,
            "created_at": _iso(consent.created_at),
        },
        "queries": [
            {
                "id": q.id,
                "query": q.query_text,
                "family": q.family,
                "status": q.status,
                "provider": q.provider,
                "result_count": q.result_count,
                "error": q.error,
                "created_at": _iso(q.created_at),
                "finished_at": _iso(q.finished_at),
                "redacted": q.redacted,
            }
            for q in report.queries
        ],
        "leads": [
            {
                "id": lead.id,
                "session_id": lead.session_id,
                "source_id": lead.source_id,
                "kind": lead.kind,
                "value_normalized": lead.value_normalized,
                "value_display": lead.value_display,
                "status": lead.status,
                "reason": lead.reason,
                "redacted": lead.redacted,
                "created_at": _iso(lead.created_at),
                "reviewed_at": _iso(lead.reviewed_at),
            }
            for lead in report.leads
        ],
        "sources": [
            {
                "id": s.id,
                "url": s.url,
                "canonical_url": s.canonical_url,
                "final_url": s.final_url,
                "domain": s.domain,
                "title": s.title,
                "author": s.author,
                "published_at": s.published_at,
                "site_name": s.site_name,
                "status": s.status,
                "status_code": s.status_code,
                "error": s.error,
                "extraction_provider": s.extraction_provider,
                "content_type": s.content_type,
                "text_hash": s.text_hash,
                "raw_hash": s.raw_hash,
                "byte_size": s.byte_size,
                "redaction_count": s.redaction_count,
                "reliability": (
                    report.source_reliability[s.id].as_dict()
                    if s.id in report.source_reliability
                    else None
                ),
                "fetched_at": _iso(s.fetched_at),
            }
            for s in report.sources
        ],
        "findings": [
            {
                "id": f.id,
                "source_id": f.source_id,
                "category": f.category,
                "sensitivity": f.sensitivity,
                "text": f.text,
                "evidence_quote": f.evidence_quote,
                "redacted": f.redacted,
                "confidence": f.confidence,
                "verification_status": f.verification_status,
                "extraction_method": f.extraction_method,
                "claim_subject": f.claim_subject,
                "claim_predicate": f.claim_predicate,
                "claim_object": f.claim_object,
                "evidence_span_start": f.evidence_span_start,
                "evidence_span_end": f.evidence_span_end,
            }
            for f in report.findings
        ],
        "identity": {
            "links": [
                {
                    "id": link.id,
                    "session_id": link.session_id,
                    "left_source_id": link.left_source_id,
                    "right_source_id": link.right_source_id,
                    "score": link.score,
                    "level": link.level,
                    "signals": link.signals,
                    "status": link.status,
                    "reason": link.reason,
                    "created_at": _iso(link.created_at),
                    "reviewed_at": _iso(link.reviewed_at),
                }
                for link in report.identity_links
            ],
            "clusters": [
                {"member_source_ids": list(cluster.member_source_ids)}
                for cluster in report.identity_clusters
            ],
        },
        "verification": {
            "contradictions": [
                contradiction.as_dict() for contradiction in report.contradictions
            ],
            "claim_summary": asdict(report.claim_summary),
        },
        "privacy_exposure": asdict(report.privacy_exposure),
        "remediation": [
            {
                "id": item.id,
                "session_id": item.session_id,
                "finding_id": item.finding_id,
                "source_id": item.source_id,
                "exposure_type": item.exposure_type,
                "status": item.status,
                "notes": item.notes,
                "request_draft": item.request_draft,
                "created_at": _iso(item.created_at),
                "updated_at": _iso(item.updated_at),
                "submitted_at": _iso(item.submitted_at),
                "last_checked_at": _iso(item.last_checked_at),
            }
            for item in report.remediation_items
        ],
    }


def render_json(report: ReportData) -> str:
    return json.dumps(report_to_dict(report), indent=2, ensure_ascii=False) + "\n"
