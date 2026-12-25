# SPDX-License-Identifier: AGPL-3.0-only
"""Typer application entry point."""

from __future__ import annotations

from typing import Annotated

import typer

from osint_scraper import __version__
from osint_scraper.cli.commands.config_cmd import config_app
from osint_scraper.cli.commands.doctor import doctor
from osint_scraper.cli.commands.identity import identity_app
from osint_scraper.cli.commands.providers import providers_app
from osint_scraper.cli.commands.remediation import remediation_app
from osint_scraper.cli.commands.research import research
from osint_scraper.cli.commands.sessions import sessions_app

app = typer.Typer(
    name="osint-scraper",
    help=(
        "Local-first, evidence-based OSINT and digital-footprint research. "
        "Public sources only; no access controls are bypassed."
    ),
    no_args_is_help=True,
    add_completion=False,
    pretty_exceptions_show_locals=False,
)


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"osint-scraper {__version__}")
        raise typer.Exit()


@app.callback()
def _root(
    version: Annotated[
        bool | None,
        typer.Option(
            "--version",
            callback=_version_callback,
            is_eager=True,
            help="Show the version and exit.",
        ),
    ] = None,
) -> None:
    """OSINT-Scraper command group."""


app.add_typer(config_app, name="config")
app.add_typer(providers_app, name="providers")
app.add_typer(sessions_app, name="sessions")
app.add_typer(identity_app, name="identity")
app.add_typer(remediation_app, name="remediation")
app.command("doctor")(doctor)
app.command("research")(research)


def main() -> None:
    app()


if __name__ == "__main__":  # pragma: no cover
    main()
