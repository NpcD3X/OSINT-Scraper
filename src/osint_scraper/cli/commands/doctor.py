# SPDX-License-Identifier: AGPL-3.0-only
"""`doctor` command: local diagnostics without network calls or secrets."""

from __future__ import annotations

import platform
import sys

import typer
from rich.console import Console
from rich.table import Table

from osint_scraper import __version__
from osint_scraper.cli.runtime import build_runtime
from osint_scraper.domain.enums import ProviderKind
from osint_scraper.errors import OsintScraperError
from osint_scraper.providers.registry import provider_infos, provider_status
from osint_scraper.storage.database import SCHEMA_VERSION


def doctor() -> None:
    """Check local configuration, storage and provider readiness."""
    console = Console()
    table = Table(title=f"OSINT-Scraper doctor (v{__version__})")
    table.add_column("Check", style="bold")
    table.add_column("Status")
    table.add_column("Detail")
    hard_failures = 0

    def add(check: str, status: str, detail: str) -> None:
        nonlocal hard_failures
        if status == "fail":
            hard_failures += 1
        table.add_row(check, status, detail)

    add("python", "ok", f"{platform.python_implementation()} {platform.python_version()} ({sys.platform})")
    try:
        runtime = build_runtime()
    except OsintScraperError as exc:
        add("configuration", "fail", str(exc))
        console.print(table)
        raise typer.Exit(1) from None

    try:
        add("config directory", "ok", str(runtime.paths.config_dir))
        add("data directory", "ok", str(runtime.paths.data_dir))
        if runtime.paths.config_file.exists():
            add("config file", "ok", f"{runtime.paths.config_file} (0600)")
        else:
            add("config file", "warn", "not created yet; defaults are in use")
        with runtime.database.engine.connect() as connection:
            version = int(connection.exec_driver_sql("PRAGMA user_version").scalar_one())
        if version == SCHEMA_VERSION:
            add("database", "ok", f"schema v{version}; {runtime.paths.database_file}")
        else:
            add("database", "fail", f"schema v{version}, expected v{SCHEMA_VERSION}")
        add("evidence store", "ok", str(runtime.paths.blobs_dir))

        search_ready = 0
        for info in provider_infos():
            status = provider_status(info, runtime.config, runtime.secrets)
            row_status = "ok" if status.status == "ready" else "warn"
            if status.status == "ready" and info.kind is ProviderKind.SEARCH:
                search_ready += 1
            add(f"provider: {info.name}", row_status, f"{status.status}: {status.detail}")
        if search_ready == 0:
            add(
                "search",
                "warn",
                "no search provider ready; set TAVILY_API_KEY or run "
                "`osint-scraper providers set-key tavily`",
            )
    finally:
        runtime.close()

    console.print(table)
    if hard_failures:
        console.print(f"[red]{hard_failures} check(s) failed.[/red]")
        raise typer.Exit(1)
    console.print("[green]Local setup is healthy.[/green]")
