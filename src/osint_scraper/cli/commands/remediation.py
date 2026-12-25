# SPDX-License-Identifier: AGPL-3.0-only
"""`remediation` command group: privacy-exposure guidance, drafts, status and rechecks."""

from __future__ import annotations

import asyncio
from typing import Annotated

import typer
from rich.console import Console
from rich.markup import escape
from rich.table import Table

from osint_scraper.cli.commands.common import fail
from osint_scraper.cli.runtime import Runtime, build_runtime
from osint_scraper.errors import OsintScraperError
from osint_scraper.providers.extract.http import DirectHttpExtractor
from osint_scraper.remediation.service import (
    RecheckOutcome,
    generate_remediation_items,
    recheck_remediation_item,
    update_remediation_status,
)
from osint_scraper.remediation.templates import guidance_for

remediation_app = typer.Typer(
    help=(
        "Track privacy-exposure removal requests. Drafts are never sent automatically; "
        "verified_removed is only set by a successful recheck of the source URL."
    ),
    no_args_is_help=True,
)


def _runtime() -> Runtime:
    try:
        return build_runtime()
    except OsintScraperError as exc:
        fail(str(exc))


@remediation_app.command("generate")
def generate_items(
    session_id: str = typer.Argument(..., help="Session ID."),
) -> None:
    """Create remediation tracker items for sensitive findings lacking them."""
    runtime = _runtime()
    if runtime.storage.get_session(session_id) is None:
        fail(f"No research session with id {session_id!r}.")
    created = generate_remediation_items(runtime.storage, session_id)
    console = Console()
    if created:
        console.print(
            f"[green]Created {len(created)} remediation item(s)[/green] for session "
            f"{escape(session_id)}."
        )
    else:
        console.print(
            "No new remediation items were created (no sensitive findings or items already "
            "exist)."
        )


@remediation_app.command("list")
def list_items(
    session_id: str = typer.Argument(..., help="Session ID."),
) -> None:
    """List remediation items for a session."""
    runtime = _runtime()
    if runtime.storage.get_session(session_id) is None:
        fail(f"No research session with id {session_id!r}.")
    items = runtime.storage.list_remediation_items(session_id)
    console = Console()
    if not items:
        console.print(
            "No remediation items for this session. Items are created automatically for "
            "sensitive findings in full-scope sessions (or run `remediation generate`)."
        )
        return
    sources = {source.id: source for source in runtime.storage.list_sources(session_id)}
    table = Table(title=f"Remediation items for {session_id}")
    table.add_column("Item ID", style="bold")
    table.add_column("Status")
    table.add_column("Exposure")
    table.add_column("Source URL")
    table.add_column("Updated")
    for item in items:
        source = sources.get(item.source_id or "")
        updated = item.updated_at.strftime("%Y-%m-%d %H:%M") if item.updated_at else "-"
        table.add_row(
            escape(item.id),
            escape(item.status),
            escape(item.exposure_type),
            escape(source.url if source is not None else "-"),
            escape(updated),
        )
    console.print(table)
    console.print(
        "[dim]Show guidance/draft: remediation show <item-id>; change status: remediation "
        "status <item-id> <status>; recheck: remediation recheck <item-id>.[/dim]"
    )


@remediation_app.command("show")
def show_item(
    item_id: str = typer.Argument(..., help="Remediation item ID."),
) -> None:
    """Show one item, removal guidance and its request draft."""
    runtime = _runtime()
    item = runtime.storage.get_remediation_item(item_id)
    if item is None:
        fail(f"No remediation item with id {item_id!r}.")
    source = runtime.storage.get_source(item.source_id) if item.source_id else None
    console = Console()
    meta = Table.grid(padding=(0, 2))
    meta.add_column(style="bold")
    meta.add_column()
    rows = [
        ("Item ID", item.id),
        ("Session", item.session_id),
        ("Status", item.status),
        ("Exposure type", item.exposure_type),
        ("Source URL", source.url if source is not None else "-"),
        ("Finding ID", item.finding_id),
        ("Created", item.created_at.isoformat() if item.created_at else "-"),
        ("Updated", item.updated_at.isoformat() if item.updated_at else "-"),
        ("Submitted", item.submitted_at.isoformat() if item.submitted_at else "-"),
        ("Last checked", item.last_checked_at.isoformat() if item.last_checked_at else "-"),
        ("Notes", item.notes or "-"),
    ]
    for key, value in rows:
        meta.add_row(escape(key), escape(str(value)))
    console.print(meta)
    console.print("\n[bold]Removal guidance[/bold]")
    for index, step in enumerate(
        guidance_for(
            source.url if source is not None else "[source URL missing]",
            item.exposure_type,
        ),
        start=1,
    ):
        console.print(f"{index}. {escape(step)}")
    console.print("\n[bold]Request draft[/bold] (edit and send yourself; not sent by this tool)")
    console.print(escape(item.request_draft or "(no draft stored)"))


@remediation_app.command("status")
def set_status(
    item_id: str = typer.Argument(..., help="Remediation item ID."),
    new_status: str = typer.Argument(
        ...,
        help=(
            "identified|draft_ready|submitted|acknowledged|recheck_due|still_public|"
            "cannot_verify (verified_removed is set only by `remediation recheck`)."
        ),
    ),
    note: Annotated[
        str | None,
        typer.Option("--note", help="Optional note stored on the item."),
    ] = None,
) -> None:
    """Update an item's status manually (never sets verified_removed)."""
    runtime = _runtime()
    try:
        item = update_remediation_status(
            runtime.storage, item_id, new_status.strip().lower(), note=note
        )
    except (KeyError, ValueError) as exc:
        fail(str(exc).strip("'\""))
    console = Console()
    console.print(
        f"[green]Remediation item {escape(item.id)} is now '{escape(item.status)}'.[/green]"
    )
    if item.status == "submitted":
        console.print(
            "[dim]Submitted is not proof of removal. Use `remediation recheck "
            f"{escape(item.id)}` later to verify the source URL.[/dim]"
        )


async def _recheck(runtime: Runtime, item_id: str) -> RecheckOutcome:
    extractor = DirectHttpExtractor(runtime.config.research.http)
    try:
        return await recheck_remediation_item(runtime.storage, item_id, extractor)
    finally:
        await extractor.aclose()


@remediation_app.command("recheck")
def recheck_item(
    item_id: str = typer.Argument(..., help="Remediation item ID."),
) -> None:
    """Refetch the source URL under normal policy and check if the value remains."""
    runtime = _runtime()
    if runtime.storage.get_remediation_item(item_id) is None:
        fail(f"No remediation item with id {item_id!r}.")
    try:
        outcome = asyncio.run(_recheck(runtime, item_id))
    except OsintScraperError as exc:
        fail(str(exc))
    console = Console()
    style = {
        "verified_removed": "green",
        "still_public": "yellow",
        "cannot_verify": "red",
    }.get(outcome.status.value, "white")
    console.print(
        f"[{style}]Recheck result: {outcome.status.value}[/{style}] — {escape(outcome.note)}"
    )
    if outcome.status.value == "verified_removed":
        console.print(
            "[dim]This verifies only this source URL at this time; it is not a guarantee "
            "that the information is gone everywhere.[/dim]"
        )
