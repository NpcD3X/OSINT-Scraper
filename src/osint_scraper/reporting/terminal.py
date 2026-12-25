# SPDX-License-Identifier: AGPL-3.0-only
"""Rich terminal rendering of a research report."""

from __future__ import annotations

from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table

from osint_scraper import __version__
from osint_scraper.reporting.builder import ReportData


def _iso(value: object) -> str:
    if value is None:
        return "-"
    if hasattr(value, "isoformat"):
        return str(value.isoformat())
    return str(value)


def render_terminal(report: ReportData, *, console: Console | None = None) -> None:
    console = console or Console()
    session = report.session
    title = f"OSINT research report — {session.target_value}"
    console.print(Panel(escape(title), subtitle=f"session {session.id} · OSINT-Scraper {__version__}"))

    meta = Table.grid(padding=(0, 2))
    meta.add_column(style="bold")
    meta.add_column()
    rows = [
        ("Target", f"{session.target_kind}: {session.target_value}"),
        ("Purpose", session.purpose),
        ("Relationship", session.relationship),
        ("Depth", session.depth),
        ("Status", session.status),
        ("Jurisdiction", session.jurisdiction),
        ("Sensitive consent", "yes" if session.sensitive_consent else "no"),
        ("Sensitive scope", session.sensitive_scope),
        ("Search provider", session.search_provider or "-"),
        ("Created", _iso(session.created_at)),
        ("Finished", _iso(session.finished_at)),
    ]
    for key, value in rows:
        meta.add_row(escape(key), escape(str(value)))
    console.print(meta)
    if session.error:
        console.print(f"[red]Error:[/red] {escape(session.error)}")
    if any(finding.redacted for finding in report.findings):
        console.print(
            "[yellow]Sensitive findings were redacted in this view.[/yellow]"
        )

    summary = session.summary or {}
    if summary:
        summary_table = Table(title="Summary", show_header=False)
        summary_table.add_column("Metric", style="bold")
        summary_table.add_column("Value", justify="right")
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
                summary_table.add_row(escape(key.replace("_", " ")), escape(str(summary[key])))
        console.print(summary_table)
        for warning in summary.get("cost_warnings", []) or []:
            console.print(f"[yellow]Cost warning:[/yellow] {escape(str(warning))}")

    if report.queries:
        qtable = Table(title="Queries", show_lines=False)
        qtable.add_column("#", justify="right")
        qtable.add_column("Query")
        qtable.add_column("Family")
        qtable.add_column("Status")
        qtable.add_column("Results", justify="right")
        for index, query in enumerate(report.queries, start=1):
            qtable.add_row(
                str(index),
                escape(query.query_text),
                escape(query.family),
                escape(query.status),
                str(query.result_count),
            )
        console.print(qtable)

    if report.sources:
        stable = Table(title="Sources examined")
        stable.add_column("Status")
        stable.add_column("Domain")
        stable.add_column("Title")
        stable.add_column("URL")
        for source in report.sources:
            title_text = source.title or "-"
            if source.redaction_count:
                title_text = f"{title_text} ({source.redaction_count} redacted span(s))"
            stable.add_row(
                escape(source.status),
                escape(source.domain or "-"),
                escape(title_text),
                escape(source.url),
            )
        console.print(stable)
    else:
        console.print("No sources were examined.")

    if report.findings:
        ftable = Table(title="Findings")
        ftable.add_column("Category")
        ftable.add_column("Sensitivity")
        ftable.add_column("Claim / text")
        ftable.add_column("Evidence quote")
        ftable.add_column("Method")
        ftable.add_column("Verification")
        for finding in report.findings:
            ftable.add_row(
                escape(finding.category),
                escape(finding.sensitivity),
                escape(finding.text),
                escape(finding.evidence_quote or "-"),
                escape(finding.extraction_method),
                escape(finding.verification_status),
            )
        console.print(ftable)
    else:
        console.print("No findings were recorded.")
