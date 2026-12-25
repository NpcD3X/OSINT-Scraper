# SPDX-License-Identifier: AGPL-3.0-only
"""`config` command group: inspect effective configuration and paths."""

from __future__ import annotations

import typer
from rich.console import Console

from osint_scraper.cli.commands.common import fail
from osint_scraper.cli.runtime import build_runtime
from osint_scraper.config.settings import config_to_toml
from osint_scraper.errors import OsintScraperError

config_app = typer.Typer(help="Show the effective configuration and paths.", no_args_is_help=True)


@config_app.command("show")
def show_config() -> None:
    """Print the effective non-secret configuration as TOML."""
    try:
        runtime = build_runtime()
    except OsintScraperError as exc:
        fail(str(exc))
    typer.echo(config_to_toml(runtime.config), nl=False)


@config_app.command("path")
def show_paths() -> None:
    """Print config and data locations."""
    try:
        runtime = build_runtime()
    except OsintScraperError as exc:
        fail(str(exc))
    console = Console()
    console.print(f"config dir: {runtime.paths.config_dir}")
    console.print(f"config file: {runtime.paths.config_file}")
    console.print(f"data dir: {runtime.paths.data_dir}")
    console.print(f"database: {runtime.paths.database_file}")
    console.print(f"evidence: {runtime.paths.blobs_dir}")
    console.print(f"logs: {runtime.paths.logs_dir}")
