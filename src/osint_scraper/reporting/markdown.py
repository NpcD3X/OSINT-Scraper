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
        lines.append("| Status | Domain | Title | URL | Redacted spans |")
        lines.append("| --- | --- | --- | --- | --- |")
        for source in report.sources:
            lines.append(
                f"| {_cell(source.status)} | {_cell(source.domain)} | {_cell(source.title)} | "
                f"{_cell(source.url)} | {source.redaction_count} |"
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
    for warning in summary.get("cost_warnings", []) or []:
        lines.append(f"- **Cost warning:** {_cell(warning)}")
    lines.append("")
    return "\n".join(lines)
