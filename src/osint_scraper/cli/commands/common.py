# SPDX-License-Identifier: AGPL-3.0-only
"""Shared CLI error/reporting helpers."""

from __future__ import annotations

from typing import NoReturn

import typer
from rich.console import Console
from rich.markup import escape

from osint_scraper.storage.repository import Storage


def fail(message: str, code: int = 1) -> NoReturn:
    Console(stderr=True).print(f"[red]Error:[/red] {escape(message)}")
    raise typer.Exit(code)


def print_terminal_report(
    storage: Storage,
    session_id: str,
    *,
    include_sensitive: bool = False,
    console: Console | None = None,
) -> None:
    # Imported here so lightweight commands (config, providers, doctor) do not pay
    # the cost of importing every report renderer at CLI start-up.
    from osint_scraper.reporting.builder import build_report
    from osint_scraper.reporting.terminal import render_terminal

    report = build_report(storage, session_id, include_sensitive=include_sensitive)
    render_terminal(report, console=console or Console())
