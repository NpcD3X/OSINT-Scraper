# SPDX-License-Identifier: AGPL-3.0-only
"""Typer application entry point."""

from __future__ import annotations

import sys
from typing import Annotated, Any

import typer

from osint_scraper import __version__


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"osint-scraper {__version__}")
        raise typer.Exit()


_GROUPS = ("config", "providers", "sessions", "identity", "remediation")
_COMMANDS = ("doctor", "research")


def build_app(only: str | None = None) -> typer.Typer:
    """Build the Typer application, importing only the command modules needed.

    Importing every command module eagerly pulls in SQLAlchemy, trafilatura and
    the HTTP/HTML stack even for unrelated commands. ``only`` limits imports to
    one top-level command/group (used by :func:`main` after inspecting argv);
    ``None`` registers everything (used for ``--help`` and by tests). `--version`
    is short-circuited in :func:`main` before this function is called.
    """

    def wants(name: str) -> bool:
        return only is None or only == name

    typer_app = typer.Typer(
        name="osint-scraper",
        help=(
            "Local-first, evidence-based OSINT and digital-footprint research. "
            "Public sources only; no access controls are bypassed."
        ),
        no_args_is_help=True,
        add_completion=False,
        pretty_exceptions_show_locals=False,
    )

    @typer_app.callback()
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

    if wants("config"):
        from osint_scraper.cli.commands.config_cmd import config_app

        typer_app.add_typer(config_app, name="config")
    if wants("providers"):
        from osint_scraper.cli.commands.providers import providers_app

        typer_app.add_typer(providers_app, name="providers")
    if wants("sessions"):
        from osint_scraper.cli.commands.sessions import sessions_app

        typer_app.add_typer(sessions_app, name="sessions")
    if wants("identity"):
        from osint_scraper.cli.commands.identity import identity_app

        typer_app.add_typer(identity_app, name="identity")
    if wants("remediation"):
        from osint_scraper.cli.commands.remediation import remediation_app

        typer_app.add_typer(remediation_app, name="remediation")
    if wants("doctor"):
        from osint_scraper.cli.commands.doctor import doctor

        typer_app.command("doctor")(doctor)
    if wants("research"):
        from osint_scraper.cli.commands.research import research

        typer_app.command("research")(research)
    return typer_app


_CACHED_APP: typer.Typer | None = None


def __getattr__(name: str) -> Any:
    """Expose `app` lazily for tests and other importers (PEP 562)."""
    global _CACHED_APP
    if name == "app":
        if _CACHED_APP is None:
            _CACHED_APP = build_app()
        return _CACHED_APP
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def main() -> None:
    args = sys.argv[1:]
    if args == ["--version"]:
        typer.echo(f"osint-scraper {__version__}")
        return
    first = args[0] if args else None
    allowed = set(_GROUPS) | set(_COMMANDS)
    only = first if first in allowed else None
    build_app(only=only)()


if __name__ == "__main__":  # pragma: no cover
    main()
