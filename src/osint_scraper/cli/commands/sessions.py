# SPDX-License-Identifier: AGPL-3.0-only
"""`sessions` command group: list, show, export and delete sessions."""

from __future__ import annotations

import hashlib
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.markup import escape
from rich.table import Table

from osint_scraper.cli.commands.common import fail, print_terminal_report
from osint_scraper.cli.io import write_private_bytes, write_private_file
from osint_scraper.cli.runtime import build_runtime
from osint_scraper.engine.leads import dismiss_lead, restore_lead
from osint_scraper.errors import OsintScraperError
from osint_scraper.evidence.archive import export_session_archive, verify_session_archive
from osint_scraper.reporting.builder import build_report
from osint_scraper.reporting.jsonfmt import render_json
from osint_scraper.reporting.markdown import render_markdown
from osint_scraper.reporting.terminal import render_terminal
from osint_scraper.storage.retention import prune_expired_raw_snapshots

sessions_app = typer.Typer(
    help="List, inspect, export and delete local research sessions.",
    no_args_is_help=True,
)


@sessions_app.command("list")
def list_sessions(
    limit: Annotated[int, typer.Option("--limit", "-n", help="Maximum sessions to show.")] = 20,
) -> None:
    """List recent research sessions."""
    if limit < 1:
        fail("--limit must be at least 1.", code=2)
    try:
        runtime = build_runtime()
    except OsintScraperError as exc:
        fail(str(exc))
    sessions = runtime.storage.list_sessions(limit=limit)
    console = Console()
    if not sessions:
        console.print("No research sessions yet. Run `osint-scraper research` to start one.")
        return
    table = Table(title="Research sessions")
    table.add_column("ID", style="bold")
    table.add_column("Created")
    table.add_column("Status")
    table.add_column("Target")
    table.add_column("Depth")
    table.add_column("Scope")
    for session in sessions:
        created = session.created_at.strftime("%Y-%m-%d %H:%M") if session.created_at else "-"
        target = f"{session.target_kind}: {session.target_value}"
        table.add_row(
            escape(session.id),
            escape(created),
            escape(session.status),
            escape(target),
            escape(session.depth),
            escape(session.sensitive_scope),
        )
    console.print(table)


@sessions_app.command("show")
def show_session(
    session_id: str = typer.Argument(..., help="Session ID."),
) -> None:
    """Show the terminal report for a session (full local view when permitted)."""
    try:
        runtime = build_runtime()
    except OsintScraperError as exc:
        fail(str(exc))
    session = runtime.storage.get_session(session_id)
    if session is None:
        fail(f"No research session with id {session_id!r}.")
    print_terminal_report(
        runtime.storage,
        session_id,
        include_sensitive=session.sensitive_scope == "full",
        console=Console(),
    )


@sessions_app.command("report")
def export_report(
    session_id: str = typer.Argument(..., help="Session ID."),
    format_: Annotated[
        str,
        typer.Option("--format", "-f", help="markdown (default), json, or terminal."),
    ] = "markdown",
    output: Annotated[
        str | None,
        typer.Option("--output", "-o", help="Write the report to this file (0600 permissions)."),
    ] = None,
    include_sensitive: Annotated[
        bool,
        typer.Option(
            "--include-sensitive",
            help="Include sensitive values. Only effective for full-scope sessions.",
        ),
    ] = False,
) -> None:
    """Export a session report as Markdown, JSON or terminal output."""
    fmt = format_.strip().lower()
    if fmt not in {"markdown", "json", "terminal"}:
        fail("--format must be one of: markdown, json, terminal.", code=2)
    try:
        runtime = build_runtime()
    except OsintScraperError as exc:
        fail(str(exc))
    session = runtime.storage.get_session(session_id)
    if session is None:
        fail(f"No research session with id {session_id!r}.")
    console = Console()
    if fmt == "terminal":
        if output:
            fail("--output is not supported with --format terminal.", code=2)
        report = build_report(
            runtime.storage, session_id, include_sensitive=include_sensitive
        )
        render_terminal(report, console=console)
        return
    if include_sensitive and session.sensitive_scope != "full":
        console.print(
            "[yellow]Note: --include-sensitive was ignored because this session does not "
            "have full sensitive scope; the export stays redacted.[/yellow]"
        )
    report = build_report(runtime.storage, session_id, include_sensitive=include_sensitive)
    rendered = render_json(report) if fmt == "json" else render_markdown(report)
    if output:
        try:
            path = write_private_file(output, rendered)
        except OSError as exc:
            fail(f"Could not write export: {exc}")
        console.print(f"[green]Wrote {fmt} report to {path}[/green]")
    else:
        sys.stdout.write(rendered)


@sessions_app.command("archive")
def archive_session(
    session_id: str = typer.Argument(..., help="Session ID."),
    output: Annotated[
        str | None,
        typer.Option(
            "--output",
            "-o",
            help="Write the ZIP archive to this path (default: ./osint-scraper-<session>-archive.zip).",
        ),
    ] = None,
    include_sensitive: Annotated[
        bool,
        typer.Option(
            "--include-sensitive",
            help=(
                "Include full-scope evidence blobs (unredacted text/raw snapshots). "
                "Only effective for full-scope sessions."
            ),
        ),
    ] = False,
) -> None:
    """Export a verifiable ZIP archive (report + manifest + evidence blobs)."""
    try:
        runtime = build_runtime()
    except OsintScraperError as exc:
        fail(str(exc))
    try:
        session = runtime.storage.get_session(session_id)
        if session is None:
            fail(f"No research session with id {session_id!r}.")
        console = Console()
        if include_sensitive and session.sensitive_scope != "full":
            console.print(
                "[yellow]Note: --include-sensitive was ignored because this session does "
                "not have full sensitive scope; the archive stays redacted.[/yellow]"
            )
        try:
            data = export_session_archive(
                runtime.storage,
                runtime.blobs,
                session_id,
                include_sensitive=include_sensitive,
            )
        except OsintScraperError as exc:
            fail(str(exc))
        target = Path(output or f"osint-scraper-{session_id}-archive.zip")
        try:
            path = write_private_bytes(target, data)
        except OSError as exc:
            fail(f"Could not write archive: {exc}")
        digest = hashlib.sha256(data).hexdigest()
    finally:
        runtime.close()
    console.print(
        f"[green]Wrote evidence archive to {path}[/green] "
        f"({len(data)} bytes, sha256 {digest[:16]}…). Verify with "
        f"`osint-scraper sessions verify-archive {path}`."
    )


@sessions_app.command("verify-archive")
def verify_archive(
    path: str = typer.Argument(..., help="ZIP archive written by `sessions archive`."),
) -> None:
    """Verify an evidence archive's manifest, membership, sizes and SHA-256 digests."""
    archive_path = Path(path).expanduser()
    try:
        data = archive_path.read_bytes()
    except OSError as exc:
        fail(f"Could not read archive: {exc}")
    result = verify_session_archive(data)
    console = Console()
    if result.ok:
        console.print(
            f"[green]Archive verified[/green]: {result.files_checked} file(s) match the "
            f"manifest (session {result.session_id or '-'})."
        )
        return
    for error in result.errors:
        console.print(f"[red]Verification error:[/red] {escape(error)}")
    fail(f"Archive verification failed with {len(result.errors)} error(s).")


_LEAD_STATUS_FILTERS = ("all", "new", "used", "dismissed")


@sessions_app.command("leads")
def list_leads(
    session_id: str = typer.Argument(..., help="Session ID."),
    status: Annotated[
        str,
        typer.Option(
            "--status",
            "-s",
            help="Filter by lead status: all (default), new, used, or dismissed.",
        ),
    ] = "all",
) -> None:
    """Review discovered leads, their status and dismissal reasons."""
    status_filter = status.strip().lower()
    if status_filter not in _LEAD_STATUS_FILTERS:
        fail("--status must be one of: all, new, used, dismissed.", code=2)
    try:
        runtime = build_runtime()
    except OsintScraperError as exc:
        fail(str(exc))
    session = runtime.storage.get_session(session_id)
    if session is None:
        runtime.close()
        fail(f"No research session with id {session_id!r}.")
    try:
        report = build_report(
            runtime.storage,
            session_id,
            include_sensitive=session.sensitive_scope == "full",
        )
    finally:
        runtime.close()
    console = Console()
    leads = [
        lead
        for lead in report.leads
        if status_filter == "all" or lead.status == status_filter
    ]
    if not leads:
        if report.leads and status_filter != "all":
            console.print(f"No leads with status '{status_filter}' for this session.")
        else:
            console.print("No leads were discovered for this session.")
        return
    table = Table(title="Discovered leads (search candidates, not confirmed identities)")
    table.add_column("Lead ID", style="bold")
    table.add_column("Kind")
    table.add_column("Status")
    table.add_column("Value")
    table.add_column("Source ID")
    table.add_column("Created")
    table.add_column("Reviewed")
    table.add_column("Review reason")
    for lead in leads:
        created = lead.created_at.strftime("%Y-%m-%d %H:%M") if lead.created_at else "-"
        reviewed = lead.reviewed_at.strftime("%Y-%m-%d %H:%M") if lead.reviewed_at else "-"
        table.add_row(
            escape(lead.id),
            escape(lead.kind),
            escape(lead.status),
            escape(lead.value_display),
            escape(lead.source_id or "-"),
            escape(created),
            escape(reviewed),
            escape(lead.reason or "-"),
        )
    console.print(table)
    console.print(
        "[dim]Expansion rounds and per-round query caps come from the depth preset and "
        "[research] max_expansion_queries_per_round; leads marked 'new' were not used "
        "(round/query/budget caps or duplicate query). Dismiss unused leads with "
        "`sessions dismiss-lead <lead-id> [--reason ...]`; restore with "
        "`sessions restore-lead <lead-id>`.[/dim]"
    )


@sessions_app.command("dismiss-lead")
def dismiss_lead_command(
    lead_id: str = typer.Argument(..., help="Lead ID."),
    reason: Annotated[
        str | None,
        typer.Option("--reason", "-r", help="Optional review reason (max 500 characters)."),
    ] = None,
) -> None:
    """Dismiss an unused lead so it is excluded from future expansion."""
    try:
        runtime = build_runtime()
    except OsintScraperError as exc:
        fail(str(exc))
    try:
        try:
            lead = dismiss_lead(runtime.storage, lead_id, reason=reason)
        except KeyError as exc:
            fail(str(exc.args[0]) if exc.args else f"Unknown lead: {lead_id}")
        except ValueError as exc:
            fail(str(exc))
    finally:
        runtime.close()
    Console().print(
        f"[green]Lead {escape(lead.id)} dismissed[/green] "
        f"(kind={escape(lead.kind)}, status={escape(lead.status)}, "
        f"reason={'set' if lead.reason else 'none'})."
    )


@sessions_app.command("restore-lead")
def restore_lead_command(
    lead_id: str = typer.Argument(..., help="Lead ID."),
) -> None:
    """Restore a dismissed lead to status 'new'."""
    try:
        runtime = build_runtime()
    except OsintScraperError as exc:
        fail(str(exc))
    try:
        try:
            lead = restore_lead(runtime.storage, lead_id)
        except KeyError as exc:
            fail(str(exc.args[0]) if exc.args else f"Unknown lead: {lead_id}")
        except ValueError as exc:
            fail(str(exc))
    finally:
        runtime.close()
    Console().print(
        f"[green]Lead {escape(lead.id)} restored to new[/green] "
        f"(kind={escape(lead.kind)}, status={escape(lead.status)})."
    )


@sessions_app.command("prune-snapshots")
def prune_snapshots(
    days: Annotated[
        int | None,
        typer.Option(
            "--days",
            help="Maximum age in days (default: reporting.snapshot_ttl_days; 0 disables).",
        ),
    ] = None,
    dry_run: Annotated[
        bool, typer.Option("--dry-run", help="Show what would be pruned; change nothing.")
    ] = False,
) -> None:
    """Delete raw HTML snapshots older than the retention TTL."""
    if days is not None and days < 0:
        fail("--days must be 0 or greater.", code=2)
    try:
        runtime = build_runtime()
    except OsintScraperError as exc:
        fail(str(exc))
    ttl = runtime.config.reporting.snapshot_ttl_days if days is None else days
    try:
        result = prune_expired_raw_snapshots(
            runtime.storage,
            runtime.blobs,
            ttl,
            now=datetime.now(UTC),
            dry_run=dry_run,
        )
    finally:
        runtime.close()
    console = Console()
    if result.ttl_days <= 0:
        console.print("Raw-snapshot retention is disabled (TTL 0).")
        return
    if dry_run:
        console.print(
            f"[yellow]Dry run[/yellow]: {result.expired_sources} source(s) older than "
            f"{result.ttl_days} day(s) reference raw snapshots; "
            f"{len(result.would_remove_blobs)} candidate blob(s)."
        )
        return
    console.print(
        f"[green]Pruned raw snapshots[/green]: cleared {result.cleared_sources} source "
        f"reference(s), removed {result.removed_blobs} unreferenced blob(s) "
        f"(TTL {result.ttl_days} day(s))."
    )


@sessions_app.command("delete")
def delete_session(
    session_id: str = typer.Argument(..., help="Session ID to delete."),
    yes: Annotated[bool, typer.Option("--yes", "-y", help="Skip confirmation prompt.")] = False,
) -> None:
    """Permanently delete a session, its evidence and unreferenced blobs."""
    try:
        runtime = build_runtime()
    except OsintScraperError as exc:
        fail(str(exc))
    session = runtime.storage.get_session(session_id)
    if session is None:
        fail(f"No research session with id {session_id!r}.")
    if not yes:
        typer.confirm(
            f"Permanently delete session {session_id} and its stored evidence?",
            abort=True,
        )
    old_hashes = runtime.storage.source_hashes(session_id)
    runtime.storage.delete_session(session_id)
    referenced = runtime.storage.referenced_hashes()
    removed = 0
    for digest in old_hashes - referenced:
        if runtime.blobs.delete(digest):
            removed += 1
    Console().print(
        f"[green]Deleted session {session_id}[/green] ({removed} evidence blob(s) removed)."
    )
