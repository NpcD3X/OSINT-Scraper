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
            "sources_duplicate",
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
            "leads_discovered",
            "leads_used",
            "expansion_queries_run",
            "expansion_rounds_run",
            "hit_limit",
        ):
            if key in summary and summary[key] is not None:
                summary_table.add_row(escape(key.replace("_", " ")), escape(str(summary[key])))
        console.print(summary_table)
        if summary.get("credentials_redacted"):
            console.print(
                f"[dim]Credential-like spans redacted before storage: "
                f"{escape(str(summary['credentials_redacted']))} (values are never stored)."
                f"[/dim]"
            )
        for warning in summary.get("cost_warnings", []) or []:
            console.print(f"[yellow]Cost warning:[/yellow] {escape(str(warning))}")

    methodology = report.methodology
    method_table = Table(title="Methodology", show_header=False)
    method_table.add_column("Aspect", style="bold")
    method_table.add_column("Value")
    method_rows = [
        ("Policy profile", methodology.policy_profile),
        ("Sensitive scope", methodology.sensitive_scope),
        (
            "Claim extraction",
            f"llm ({methodology.llm_provider})"
            if methodology.claim_extraction_mode == "llm"
            else "deterministic rule-based (no LLM)",
        ),
        (
            "External-AI sensitive egress consent",
            "yes" if methodology.external_llm_sensitive_consent else "no",
        ),
        (
            "Search provider / fallbacks",
            f"{methodology.search_provider or '-'} / "
            f"{', '.join(methodology.fallback_search_providers) or '-'}",
        ),
        (
            "Concurrency / retry attempts",
            f"{methodology.concurrency} / {methodology.retry_max_attempts}",
        ),
    ]
    for key, value in method_rows:
        method_table.add_row(escape(key), escape(str(value)))
    console.print(method_table)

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

    if report.leads:
        ltable = Table(title="Leads (bounded expansion candidates; not confirmed identities)")
        ltable.add_column("Lead ID")
        ltable.add_column("Kind")
        ltable.add_column("Status")
        ltable.add_column("Value")
        ltable.add_column("Source ID")
        ltable.add_column("Review reason")
        for lead in report.leads:
            ltable.add_row(
                escape(lead.id),
                escape(lead.kind),
                escape(lead.status),
                escape(lead.value_display),
                escape(lead.source_id or "-"),
                escape(lead.reason or "-"),
            )
        console.print(ltable)
        if any(lead.redacted for lead in report.leads):
            console.print(
                "[yellow]Sensitive lead values were redacted in this view.[/yellow]"
            )
    else:
        console.print("No leads were discovered (expansion requires a depth preset with rounds).")

    if report.sources:
        stable = Table(title="Sources examined")
        stable.add_column("Status")
        stable.add_column("Domain")
        stable.add_column("Reliability")
        stable.add_column("Title")
        stable.add_column("URL")
        for source in report.sources:
            title_text = source.title or "-"
            if source.redaction_count:
                title_text = f"{title_text} ({source.redaction_count} redacted span(s))"
            reliability = report.source_reliability.get(source.id)
            stable.add_row(
                escape(source.status),
                escape(source.domain or "-"),
                escape(reliability.tier if reliability is not None else "-"),
                escape(title_text),
                escape(source.url),
            )
        console.print(stable)
    else:
        console.print("No sources were examined.")

    coverage = report.coverage
    cov_table = Table(title="Coverage and gaps", show_header=False)
    cov_table.add_column("Metric", style="bold")
    cov_table.add_column("Value", justify="right")
    for cov_key, cov_value in (
        ("queries planned", coverage.queries_planned),
        ("queries run", coverage.queries_run),
        ("queries failed", coverage.queries_failed),
        ("search hits", coverage.search_hits),
        ("sources attempted", coverage.sources_attempted),
        ("sources extracted", coverage.sources_extracted),
        ("blocked by robots.txt", coverage.sources_blocked_robots),
        ("blocked by policy", coverage.sources_blocked_policy),
        ("sources failed", coverage.sources_failed),
        ("sources near-duplicates skipped", coverage.sources_duplicate),
        ("distinct extracted domains", coverage.distinct_domains),
        ("expansion rounds run", coverage.expansion_rounds),
        ("expansion queries run", coverage.expansion_queries),
        ("leads discovered", coverage.leads_discovered),
        ("leads used for expansion", coverage.leads_used),
    ):
        cov_table.add_row(escape(cov_key), str(cov_value))
    console.print(cov_table)
    for gap in coverage.gaps:
        console.print(f"[yellow]Coverage gap:[/yellow] {escape(gap)}")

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

    claims_summary = report.claim_summary
    if claims_summary.total:
        claim_table = Table(title="Claim verification summary", show_header=False)
        claim_table.add_column("Status", style="bold")
        claim_table.add_column("Claims", justify="right")
        claim_table.add_row("corroborated", str(claims_summary.corroborated))
        claim_table.add_row("single_source", str(claims_summary.single_source))
        claim_table.add_row("conflicting", str(claims_summary.conflicting))
        claim_table.add_row("other / unverified", str(claims_summary.other))
        console.print(claim_table)
        console.print(
            f"[dim]Unconfirmed claims (not corroborated): "
            f"{len(claims_summary.unconfirmed_claim_ids)} of {claims_summary.total}. "
            "Single-source claims are leads, not verified facts.[/dim]"
        )
    else:
        console.print("No claim findings were extracted in this session.")

    if report.contradictions:
        ctable = Table(title="Contradictions (conflicting objects for the same subject/predicate)")
        ctable.add_column("Subject")
        ctable.add_column("Predicate")
        ctable.add_column("Conflicting values")
        ctable.add_column("Source IDs")
        for contradiction in report.contradictions:
            ctable.add_row(
                escape(contradiction.subject),
                escape(contradiction.predicate),
                escape(" | ".join(contradiction.objects)),
                escape(", ".join(contradiction.source_ids)),
            )
        console.print(ctable)

    def source_label(source_id: str) -> str:
        source = sources_by_id.get(source_id)
        if source is None:
            return source_id
        label = source.title or source.domain or source.url
        if source.domain:
            label = f"{label} ({source.domain})"
        return label

    sources_by_id = {source.id: source for source in report.sources}
    if report.identity_clusters:
        ctable = Table(title="Confirmed identity clusters (user-confirmed)")
        ctable.add_column("#", justify="right")
        ctable.add_column("Sources")
        for index, cluster in enumerate(report.identity_clusters, start=1):
            members = "; ".join(source_label(sid) for sid in cluster.member_source_ids)
            ctable.add_row(str(index), escape(members))
        console.print(ctable)
    if report.identity_links:
        itable = Table(title="Identity links (never auto-merged)")
        itable.add_column("Link ID")
        itable.add_column("Status")
        itable.add_column("Level")
        itable.add_column("Score", justify="right")
        itable.add_column("Source A")
        itable.add_column("Source B")
        itable.add_column("Signals")
        for link in report.identity_links:
            signal_text = "; ".join(
                f"{signal.get('name', '?')}: {signal.get('detail', '')}"
                for signal in link.signals
                if isinstance(signal, dict)
            )
            itable.add_row(
                escape(link.id),
                escape(link.status),
                escape(link.level),
                f"{link.score:.2f}",
                escape(source_label(link.left_source_id)),
                escape(source_label(link.right_source_id)),
                escape(signal_text or "-"),
            )
        console.print(itable)
        console.print(
            "[dim]Review with: osint-scraper identity confirm|reject <link-id>. "
            "Only confirmed links form clusters.[/dim]"
        )
    else:
        console.print("No identity links were proposed (name-only matches are not linked).")

    if report.remediation_items:
        rtable = Table(title="Remediation (privacy exposures)")
        rtable.add_column("Item ID")
        rtable.add_column("Status")
        rtable.add_column("Exposure")
        rtable.add_column("Source URL")
        rtable.add_column("Notes")
        for item in report.remediation_items:
            rem_source = sources_by_id.get(item.source_id or "")
            rtable.add_row(
                escape(item.id),
                escape(item.status),
                escape(item.exposure_type),
                escape(rem_source.url if rem_source is not None else "-"),
                escape(item.notes or "-"),
            )
        console.print(rtable)
        console.print(
            "[dim]Draft/guidance: osint-scraper remediation show <item-id>; update status: "
            "remediation status <item-id> <status>; verify: remediation recheck <item-id>.[/dim]"
        )

    exposure = report.privacy_exposure
    if exposure.sensitive_findings or exposure.remediation_total:
        exp_table = Table(title="Privacy exposure summary", show_header=False)
        exp_table.add_column("Metric", style="bold")
        exp_table.add_column("Value", justify="right")
        exp_table.add_row("sensitive findings", str(exposure.sensitive_findings))
        exp_table.add_row("remediation items", str(exposure.remediation_total))
        exp_table.add_row("open remediation items", str(exposure.open_items))
        exp_table.add_row("verified removed (recheck only)", str(exposure.verified_removed))
        exp_table.add_row(
            "sensitive values shown", "yes" if exposure.unredacted_in_this_report else "no (redacted)"
        )
        console.print(exp_table)
