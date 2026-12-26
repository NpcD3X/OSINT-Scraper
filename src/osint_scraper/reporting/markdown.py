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
                lines.append(f"| {key} | {_cell(summary[key])} |")
        lines.append("")

    methodology = report.methodology
    lines.append("## Methodology")
    lines.append("")
    lines.append("| Aspect | Value |")
    lines.append("| --- | --- |")
    methodology_rows = [
        ("Policy profile", methodology.policy_profile),
        ("Sensitive scope", methodology.sensitive_scope),
        ("Purpose", methodology.purpose),
        ("Relationship", methodology.relationship),
        ("Search provider", methodology.search_provider or "-"),
        (
            "Search fallback providers",
            ", ".join(methodology.fallback_search_providers) or "-",
        ),
        (
            "Claim extraction mode",
            (
                f"llm ({methodology.llm_provider})"
                if methodology.claim_extraction_mode == "llm"
                else "deterministic rule-based (no LLM)"
            ),
        ),
        (
            "External-AI sensitive egress consent",
            "yes" if methodology.external_llm_sensitive_consent else "no",
        ),
        ("Page concurrency", methodology.concurrency),
        ("Provider retry attempts", methodology.retry_max_attempts),
        (
            "Extraction fallback min chars",
            methodology.extraction_fallback_min_chars
            if methodology.extraction_fallback_min_chars is not None
            else "-",
        ),
        ("Pipeline steps", " → ".join(methodology.pipeline_steps)),
    ]
    for method_key, method_value in methodology_rows:
        lines.append(f"| {method_key} | {_cell(method_value)} |")
    lines.append("")
    lines.append(
        "_This section records how the session was run. Claim verification proves exact-quote "
        "existence and cross-source consistency, not truth; identity links are never "
        "auto-merged; remediation status is tracked manually except `verified_removed`, which "
        "only a successful recheck can set._"
    )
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

    lines.append("## Leads")
    lines.append("")
    if report.leads:
        if any(lead.redacted for lead in report.leads):
            lines.append(
                "_Sensitive lead values (email/phone) are redacted in this export. Use "
                "`--include-sensitive` with a full-scope session to include them._"
            )
            lines.append("")
        lines.append(
            "_Leads are discovered identifiers used for bounded follow-up queries within "
            "the depth preset's expansion-round and per-round caps. They are search "
            "candidates, not confirmed identities; no automated contact is performed._"
        )
        lines.append("")
        lines.append("| Lead ID | Kind | Status | Value | Source ID | Review reason |")
        lines.append("| --- | --- | --- | --- | --- | --- |")
        for lead in report.leads:
            lines.append(
                f"| {_cell(lead.id)} | {_cell(lead.kind)} | {_cell(lead.status)} | "
                f"{_cell(lead.value_display)} | {_cell(lead.source_id)} | "
                f"{_cell(lead.reason)} |"
            )
    else:
        lines.append("_No leads were discovered (lead expansion runs only when the depth preset allows it)._")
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

    coverage = report.coverage
    lines.append("## Coverage and gaps")
    lines.append("")
    lines.append(
        "_Coverage reflects only the queries and sources examined in this session; it is not "
        "evidence of absence elsewhere._"
    )
    lines.append("")
    lines.append("| Coverage metric | Value |")
    lines.append("| --- | --- |")
    for cov_key, cov_value in (
        ("queries planned", coverage.queries_planned),
        ("queries run", coverage.queries_run),
        ("queries failed", coverage.queries_failed),
        ("search hits", coverage.search_hits),
        ("sources attempted", coverage.sources_attempted),
        ("sources extracted", coverage.sources_extracted),
        ("sources blocked by robots.txt", coverage.sources_blocked_robots),
        ("sources blocked by policy", coverage.sources_blocked_policy),
        ("sources failed", coverage.sources_failed),
        ("sources near-duplicates skipped", coverage.sources_duplicate),
        ("distinct extracted domains", coverage.distinct_domains),
        ("expansion rounds run", coverage.expansion_rounds),
        ("expansion queries run", coverage.expansion_queries),
        ("leads discovered", coverage.leads_discovered),
        ("leads used for expansion", coverage.leads_used),
    ):
        lines.append(f"| {cov_key} | {cov_value} |")
    if coverage.source_status_counts:
        status_line = ", ".join(
            f"{status}: {count}" for status, count in coverage.source_status_counts.items()
        )
        lines.append(f"| source status counts | {_cell(status_line)} |")
    lines.append("")
    if coverage.gaps:
        lines.append("**Coverage gaps and limitations:**")
        lines.append("")
        for gap in coverage.gaps:
            lines.append(f"- {_cell(gap)}")
    else:
        lines.append("_No specific coverage gaps were recorded for this session._")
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

    claims_summary = report.claim_summary
    lines.append("## Claim verification summary")
    lines.append("")
    if claims_summary.total:
        lines.append("| Verification status | Claims |")
        lines.append("| --- | --- |")
        for label, count in (
            ("corroborated (≥2 independent registrable domains)", claims_summary.corroborated),
            ("single_source", claims_summary.single_source),
            ("conflicting", claims_summary.conflicting),
            ("other / unverified", claims_summary.other),
        ):
            lines.append(f"| {_cell(label)} | {count} |")
        lines.append("")
        lines.append(
            f"**Unconfirmed claims (not corroborated):** {len(claims_summary.unconfirmed_claim_ids)} "
            f"of {claims_summary.total} claim(s). Single-source claims are leads, not verified "
            "facts; conflicting claims are listed under Contradictions."
        )
        if claims_summary.unconfirmed_claim_ids:
            findings_by_id = {finding.id: finding for finding in report.findings}
            lines.append("")
            lines.append("| Claim ID | Status | Claim | Source |")
            lines.append("| --- | --- | --- | --- |")
            for finding_id in claims_summary.unconfirmed_claim_ids:
                claim_finding = findings_by_id.get(finding_id)
                if claim_finding is None:
                    continue
                lines.append(
                    f"| {_cell(claim_finding.id)} | {_cell(claim_finding.verification_status)} | "
                    f"{_cell(claim_finding.text)} | {_cell(claim_finding.source_id)} |"
                )
    else:
        lines.append("_No claim findings were extracted in this session._")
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

    exposure = report.privacy_exposure
    lines.append("## Privacy exposure summary")
    lines.append("")
    if exposure.sensitive_findings or exposure.remediation_total:
        lines.append("| Exposure metric | Value |")
        lines.append("| --- | --- |")
        lines.append(f"| sensitive findings stored | {exposure.sensitive_findings} |")
        lines.append(f"| remediation items | {exposure.remediation_total} |")
        lines.append(f"| open remediation items | {exposure.open_items} |")
        lines.append(f"| verified removed (recheck only) | {exposure.verified_removed} |")
        if exposure.remediation_by_status:
            lines.append(
                f"| by remediation status | {_cell(', '.join(f'{k}: {v}' for k, v in exposure.remediation_by_status.items()))} |"
            )
        if exposure.remediation_by_exposure_type:
            lines.append(
                f"| by exposure type | {_cell(', '.join(f'{k}: {v}' for k, v in exposure.remediation_by_exposure_type.items()))} |"
            )
        lines.append(
            f"| sensitive values shown in this report | {'yes (full-scope export requested)' if exposure.unredacted_in_this_report else 'no (redacted)'} |"
        )
        lines.append("")
        lines.append(
            "_Only a successful `remediation recheck` sets `verified_removed`, and only for the "
            "checked source URL at that time. A submitted request is not proof of removal._"
        )
    else:
        lines.append("_No sensitive findings or remediation items were recorded in this session._")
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
