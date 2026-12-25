# SPDX-License-Identifier: AGPL-3.0-only
"""`sessions` command group: list, show, export and delete sessions."""

from __future__ import annotations

import sys
from typing import Annotated

import typer
from rich.console import Console
from rich.markup import escape
from rich.table import Table

from osint_scraper.cli.commands.common import fail, print_terminal_report
from osint_scraper.cli.io import write_private_file
from osint_scraper.cli.runtime import build_runtime
from osint_scraper.errors import OsintScraperError
from osint_scraper.reporting.builder import build_report
from osint_scraper.reporting.jsonfmt import render_json
from osint_scraper.reporting.markdown import render_markdown
from osint_scraper.reporting.terminal import render_terminal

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
