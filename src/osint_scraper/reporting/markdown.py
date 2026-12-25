# SPDX-License-Identifier: AGPL-3.0-only
"""Markdown report rendering."""

from __future__ import annotations

from osint_scraper import __version__
from osint_scraper.reporting.builder import ReportData


def _cell(value: object) -> str:
    if value is None:
        return "-"
    text = " ".join(str(value).split())
    return text.replace("|", "\\|")


def _iso(value: object) -> str:
    if value is None:
        return "-"
    if hasattr(value, "isoformat"):
        return str(value.isoformat())
    return str(value)


def render_markdown(report: ReportData) -> str:
    session = report.session
    lines: list[str] = []
    lines.append(f"# OSINT research report — {_cell(session.target_value)}")
    lines.append("")
    lines.append(
        f"_Generated {report.generated_at.isoformat()} by OSINT-Scraper {__version__}._"
    )
    lines.append("")
    lines.append("## Session")
    lines.append("")
    lines.append("| Field | Value |")
    lines.append("| --- | --- |")
    rows = [
        ("Session ID", session.id),
        ("Target kind", session.target_kind),
        ("Target", session.target_value),
        ("Context", session.target_context),
        ("Purpose", session.purpose),
        ("Relationship", session.relationship),
        ("Depth", session.depth),
        ("Status", session.status),
        ("Jurisdiction", session.jurisdiction),
        ("Sensitive consent", "yes" if session.sensitive_consent else "no"),
        ("Sensitive scope", session.sensitive_scope),
        ("Policy profile", (report.consent.policy_profile if report.consent else "-")),
        ("Search provider", session.search_provider),
        ("LLM provider", session.llm_provider),
        ("Created", _iso(session.created_at)),
        ("Finished", _iso(session.finished_at)),
    ]
    for key, value in rows:
        lines.append(f"| {key} | {_cell(value)} |")
    if session.error:
        lines.append("")
        lines.append(f"**Error:** {_cell(session.error)}")
    lines.append("")

    summary = session.summary or {}
    if summary:
        lines.append("## Summary")
        lines.append("")
        lines.append("| Metric | Value |")
        lines.append("| --- | --- |")
        for key in (
            "queries_planned",
            "queries_run",
            "search_hits",
            "pages_attempted",
            "sources_extracted",
            "sources_blocked_robots",
            "sources_blocked_policy",
            "sources_failed",
            "sensitive_findings",
            "redactions",
            "claims_extracted",
            "claims_rejected",
            "llm_calls",
            "llm_errors",
            "llm_pages_skipped_egress",
            "llm_skipped_budget",
            "cost_usd",
            "max_cost_usd",
            "cost_unknown_calls",
            "cost_limit_reached",
            "identity_links_proposed",
            "single_source_claims",
            "corroborated_claims",
            "conflicting_claims",
            "remediation_items_created",
            "raw_snapshots_pruned",
            "credentials_redacted",
            "hit_limit",
        ):
            if key in summary and summary[key] is not None:
                lines.append(f"| {key} | {_cell(summary[key])} |")
        lines.append("")

    lines.append("## Queries")
    lines.append("")
    if report.queries:
        lines.append("| # | Query | Family | Status | Results |")
        lines.append("| --- | --- | --- | --- | --- |")
        for index, query in enumerate(report.queries, start=1):
            lines.append(
                f"| {index} | {_cell(query.query_text)} | {_cell(query.family)} | "
                f"{_cell(query.status)} | {query.result_count} |"
            )
    else:
        lines.append("_No queries were run._")
    lines.append("")

    lines.append("## Sources examined")
    lines.append("")
    if report.sources:
        lines.append("| Status | Domain | Reliability | Title | URL | Redacted spans |")
        lines.append("| --- | --- | --- | --- | --- | --- |")
        for source in report.sources:
            reliability = report.source_reliability.get(source.id)
            lines.append(
                f"| {_cell(source.status)} | {_cell(source.domain)} | "
                f"{_cell(reliability.tier if reliability is not None else '-')} | "
                f"{_cell(source.title)} | {_cell(source.url)} | {source.redaction_count} |"
            )
    else:
        lines.append("_No sources were examined._")
    lines.append("")

    lines.append("## Findings")
    lines.append("")
    if report.findings:
        if not report.include_sensitive and any(f.redacted for f in report.findings):
            lines.append(
                "_Sensitive values are redacted in this export. Use `--include-sensitive` "
                "with a full-scope session to include them._"
            )
            lines.append("")
        lines.append(
            "| Category | Sensitivity | Claim / text | Evidence quote | Verification | Method | Source |"
        )
        lines.append("| --- | --- | --- | --- | --- | --- | --- |")
        for finding in report.findings:
            lines.append(
                f"| {_cell(finding.category)} | {_cell(finding.sensitivity)} | "
                f"{_cell(finding.text)} | {_cell(finding.evidence_quote)} | "
                f"{_cell(finding.verification_status)} | {_cell(finding.extraction_method)} | "
                f"{_cell(finding.source_id)} |"
            )
    else:
        lines.append("_No findings were recorded._")
    lines.append("")

    lines.append("## Contradictions")
    lines.append("")
    if report.contradictions:
        lines.append("| Subject | Predicate | Conflicting values | Source IDs |")
        lines.append("| --- | --- | --- | --- |")
        for contradiction in report.contradictions:
            lines.append(
                f"| {_cell(contradiction.subject)} | {_cell(contradiction.predicate)} | "
                f"{_cell(' | '.join(contradiction.objects))} | "
                f"{_cell(', '.join(contradiction.source_ids))} |"
            )
    else:
        lines.append("_No contradictions detected._")
    lines.append("")
    lines.append(
        "_Claims are marked `corroborated` only when the same subject, predicate and object "
        "appear on at least two independent registrable domains; differing objects for the "
        "same subject/predicate are marked `conflicting`. This is a heuristic comparison of "
        "extracted claims, not fact-checking._"
    )
    lines.append("")

    sources_by_id = {source.id: source for source in report.sources}

    def source_label(source_id: str) -> str:
        source = sources_by_id.get(source_id)
        if source is None:
            return source_id
        title = source.title or source.domain or source.url
        return f"{title} ({source.domain})" if source.domain else title

    lines.append("## Identity")
    lines.append("")
    lines.append(
        "_Identity links are never auto-merged. Only links a user explicitly confirms form "
        "clusters; proposed links require review with `osint-scraper identity confirm|reject "
        "<link-id>`._"
    )
    lines.append("")
    lines.append("### Confirmed clusters")
    lines.append("")
    if report.identity_clusters:
        lines.append("| Cluster | Sources |")
        lines.append("| --- | --- |")
        for index, cluster in enumerate(report.identity_clusters, start=1):
            members = "; ".join(source_label(sid) for sid in cluster.member_source_ids)
            lines.append(f"| {index} | {_cell(members)} |")
    else:
        lines.append("_No confirmed identity clusters yet._")
    lines.append("")
    lines.append("### Proposed links for review")
    lines.append("")
    if report.identity_links:
        lines.append("| Link ID | Status | Level | Score | Source A | Source B | Signals |")
        lines.append("| --- | --- | --- | --- | --- | --- | --- |")
        for link in report.identity_links:
            signals = "; ".join(
                f"{signal.get('name', '?')} ({signal.get('weight', 0)}): {signal.get('detail', '')}"
                for signal in link.signals
                if isinstance(signal, dict)
            )
            lines.append(
                f"| {_cell(link.id)} | {_cell(link.status)} | {_cell(link.level)} | "
                f"{link.score:.2f} | {_cell(source_label(link.left_source_id))} | "
                f"{_cell(source_label(link.right_source_id))} | {_cell(signals)} |"
            )
    else:
        lines.append("_No identity links were proposed._")
    lines.append("")

    lines.append("## Remediation")
    lines.append("")
    if report.remediation_items:
        lines.append(
            "_Removal requests are drafts only; OSINT-Scraper does not send them. A "
            "submitted request is not proof of removal — only `remediation recheck` can set "
            "`verified_removed` for the checked source URL._"
        )
        lines.append("")
        lines.append("| Item ID | Status | Exposure | Source URL | Notes |")
        lines.append("| --- | --- | --- | --- | --- |")
        for item in report.remediation_items:
            rem_source = sources_by_id.get(item.source_id or "")
            lines.append(
                f"| {_cell(item.id)} | {_cell(item.status)} | {_cell(item.exposure_type)} | "
                f"{_cell(rem_source.url if rem_source is not None else '-')} | {_cell(item.notes)} |"
            )
    else:
        lines.append("_No remediation items._")
    lines.append("")

    lines.append("## Notes and limitations")
    lines.append("")
    lines.append(
        "- This report covers only the queries and sources examined in this session. "
        "It is not a claim of completeness."
    )
    lines.append(
        "- Blocked, failed and unsupported sources are listed above; no access controls "
        "were bypassed."
    )
    lines.append(
        "- Findings are extracted automatically and should be checked against the linked "
        "source before being relied on."
    )
    lines.append(
        "- LLM-extracted claims are accepted only when their quote exists verbatim in the "
        "stored page text. Verification proves the quote exists, not that the claim is "
        "true or complete; treat claims as machine-extracted leads."
    )
    if summary.get("credentials_redacted"):
        lines.append(
            f"- Credential-like content was detected and redacted before storage "
            f"({_cell(summary['credentials_redacted'])} span(s)). Credential values are "
            "never stored in findings, reports or archives."
        )
    for warning in summary.get("cost_warnings", []) or []:
        lines.append(f"- **Cost warning:** {_cell(warning)}")
    lines.append("")
    return "\n".join(lines)
