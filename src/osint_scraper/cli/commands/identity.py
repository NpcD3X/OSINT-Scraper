# SPDX-License-Identifier: AGPL-3.0-only
"""`identity` command group: review proposed identity links and clusters."""

from __future__ import annotations

from typing import Annotated

import typer
from rich.console import Console
from rich.markup import escape
from rich.table import Table

from osint_scraper.cli.commands.common import fail
from osint_scraper.cli.runtime import build_runtime
from osint_scraper.domain.enums import IdentityLinkStatus, SourceStatus
from osint_scraper.domain.models import utcnow
from osint_scraper.errors import OsintScraperError
from osint_scraper.identity.resolution import confirmed_clusters
from osint_scraper.storage.models import IdentityLinkRow, SourceRow

identity_app = typer.Typer(
    help=(
        "Review proposed identity links (never auto-merged). Confirming a link is "
        "the only way sources join a confirmed cluster."
    ),
    no_args_is_help=True,
)


def _source_label(source: SourceRow | None, source_id: str) -> str:
    if source is None:
        return source_id
    title = source.title or source.domain or source.url
    if source.domain:
        return f"{title} ({source.domain})"
    return title


def _signal_text(link: IdentityLinkRow) -> str:
    parts: list[str] = []
    for signal in link.signals or []:
        if isinstance(signal, dict):
            name = signal.get("name", "?")
            detail = signal.get("detail", "")
            parts.append(f"{name}: {detail}" if detail else str(name))
    return "; ".join(parts) or "-"


@identity_app.command("list")
def list_links(
    session_id: str = typer.Argument(..., help="Session ID."),
    all_: Annotated[
        bool,
        typer.Option("--all", help="Include confirmed and rejected links too."),
    ] = False,
) -> None:
    """List proposed identity links for a session (or all links with --all)."""
    try:
        runtime = build_runtime()
    except OsintScraperError as exc:
        fail(str(exc))
    if runtime.storage.get_session(session_id) is None:
        fail(f"No research session with id {session_id!r}.")
    if all_:
        links = runtime.storage.list_identity_links(session_id)
    else:
        links = runtime.storage.list_identity_links(
            session_id, statuses={IdentityLinkStatus.PROPOSED.value}
        )
    console = Console()
    if not links:
        if all_:
            console.print("No identity links were recorded for this session.")
        else:
            console.print(
                "No proposed identity links are awaiting review. Use --all to include "
                "confirmed/rejected links."
            )
        return
    sources = {source.id: source for source in runtime.storage.list_sources(session_id)}
    table = Table(title=f"Identity links for {session_id}")
    table.add_column("Link ID", style="bold")
    table.add_column("Status")
    table.add_column("Level")
    table.add_column("Score", justify="right")
    table.add_column("Source A")
    table.add_column("Source B")
    table.add_column("Signals")
    for link in links:
        table.add_row(
            escape(link.id),
            escape(link.status),
            escape(link.level),
            f"{link.score:.2f}",
            escape(_source_label(sources.get(link.left_source_id), link.left_source_id)),
            escape(_source_label(sources.get(link.right_source_id), link.right_source_id)),
            escape(_signal_text(link)),
        )
    console.print(table)
    console.print(
        "[dim]Confirm or reject with: osint-scraper identity confirm|reject <link-id> "
        "[--reason \"...\"][/dim]"
    )


@identity_app.command("clusters")
def show_clusters(
    session_id: str = typer.Argument(..., help="Session ID."),
) -> None:
    """Show clusters formed only from user-confirmed links, plus unmerged sources."""
    try:
        runtime = build_runtime()
    except OsintScraperError as exc:
        fail(str(exc))
    if runtime.storage.get_session(session_id) is None:
        fail(f"No research session with id {session_id!r}.")
    console = Console()
    sources = runtime.storage.list_sources(session_id)
    extracted = [s for s in sources if s.status == SourceStatus.EXTRACTED.value]
    links = runtime.storage.list_identity_links(session_id)
    clusters = confirmed_clusters(extracted, links)
    sources_by_id = {s.id: s for s in sources}
    if clusters:
        table = Table(title="Confirmed identity clusters (user-confirmed only)")
        table.add_column("#", justify="right")
        table.add_column("Sources")
        for index, cluster in enumerate(clusters, start=1):
            members = "; ".join(
                _source_label(sources_by_id.get(sid), sid)
                for sid in cluster.member_source_ids
            )
            table.add_row(str(index), escape(members))
        console.print(table)
    else:
        console.print("No confirmed identity clusters yet.")
    in_cluster = {
        sid for cluster in clusters for sid in cluster.member_source_ids
    }
    unmerged = [source for source in extracted if source.id not in in_cluster]
    if unmerged:
        utable = Table(title="Extracted sources not in a confirmed cluster")
        utable.add_column("Source ID")
        utable.add_column("Title")
        utable.add_column("Domain")
        utable.add_column("URL")
        for source in unmerged:
            utable.add_row(
                escape(source.id),
                escape(source.title or "-"),
                escape(source.domain or "-"),
                escape(source.url),
            )
        console.print(utable)
    proposed = [link for link in links if link.status == IdentityLinkStatus.PROPOSED.value]
    if proposed:
        console.print(
            f"[yellow]{len(proposed)} proposed link(s) awaiting review. Run "
            f"`osint-scraper identity list {session_id}`.[/yellow]"
        )


def _set_status(link_id: str, status: IdentityLinkStatus, reason: str | None) -> None:
    try:
        runtime = build_runtime()
    except OsintScraperError as exc:
        fail(str(exc))
    link = runtime.storage.get_identity_link(link_id)
    if link is None:
        fail(f"No identity link with id {link_id!r}.")
    previous = link.status
    reviewed_at = utcnow()
    runtime.storage.update_identity_link(
        link_id,
        status=status.value,
        reason=reason if reason is not None else link.reason,
        reviewed_at=reviewed_at,
    )
    runtime.storage.add_audit_event(
        f"identity_link_{status.value}",
        session_id=link.session_id,
        details={
            "link_id": link_id,
            "previous_status": previous,
            "level": link.level,
            "score": link.score,
            "reason": reason,
        },
    )
    console = Console()
    if status is IdentityLinkStatus.CONFIRMED:
        console.print(
            f"[green]Confirmed link {escape(link_id)}[/green] "
            f"({escape(link.level)}, score {link.score:.2f}). Its sources now share a "
            "confirmed identity cluster."
        )
    else:
        console.print(
            f"[yellow]Rejected link {escape(link_id)}[/yellow]. Its sources are not "
            "merged by this link; any confirmed cluster recalculates without it."
        )
    console.print(f"[dim]Session: {escape(link.session_id)}[/dim]")


@identity_app.command("confirm")
def confirm_link(
    link_id: str = typer.Argument(..., help="Identity link ID."),
    reason: Annotated[
        str | None,
        typer.Option("--reason", help="Optional review note stored with the decision."),
    ] = None,
) -> None:
    """Confirm a proposed link, merging its sources into a confirmed cluster."""
    _set_status(link_id, IdentityLinkStatus.CONFIRMED, reason)


@identity_app.command("reject")
def reject_link(
    link_id: str = typer.Argument(..., help="Identity link ID."),
    reason: Annotated[
        str | None,
        typer.Option("--reason", help="Optional review note stored with the decision."),
    ] = None,
) -> None:
    """Reject a link; its sources remain separate (or split if previously merged)."""
    _set_status(link_id, IdentityLinkStatus.REJECTED, reason)
