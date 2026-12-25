# SPDX-License-Identifier: AGPL-3.0-only
"""`providers` command group: list, configure and test adapters."""

from __future__ import annotations

import asyncio
from typing import Any

import typer
from rich.console import Console
from rich.table import Table

from osint_scraper.cli.commands.common import fail
from osint_scraper.cli.runtime import Runtime, build_runtime
from osint_scraper.config.settings import save_config
from osint_scraper.domain.enums import ProviderKind
from osint_scraper.errors import OsintScraperError
from osint_scraper.providers.errors import ProviderError
from osint_scraper.providers.registry import (
    build_extraction_provider,
    build_llm_provider,
    build_search_provider,
    get_provider_info,
    provider_infos,
    provider_status,
)

providers_app = typer.Typer(
    help="List, configure and test search, extraction and LLM providers.",
    no_args_is_help=True,
)


def _runtime() -> Runtime:
    try:
        return build_runtime()
    except OsintScraperError as exc:
        fail(str(exc))


@providers_app.command("list")
def list_providers() -> None:
    """Show built-in providers and whether they are ready to use."""
    runtime = _runtime()
    table = Table(title="Providers")
    table.add_column("Name", style="bold")
    table.add_column("Kind")
    table.add_column("Status")
    table.add_column("Detail")
    table.add_column("Egress")
    for info in provider_infos():
        status = provider_status(info, runtime.config, runtime.secrets)
        table.add_row(
            info.name,
            info.kind.value,
            status.status.replace("_", " "),
            status.detail,
            "external API" if info.external_egress else "local/direct",
        )
    Console().print(table)


@providers_app.command("set-key")
def set_key(
    name: str = typer.Argument(..., help="Provider name, e.g. tavily or openrouter."),
) -> None:
    """Store a provider API key in the OS keyring (never in config/logs)."""
    info = get_provider_info(name)
    if info is None:
        fail(f"Unknown provider: {name!r}")
    if not info.requires_api_key:
        fail(f"Provider {name!r} does not use an API key.")
    runtime = _runtime()
    key = typer.prompt(f"API key for {name}", hide_input=True, confirmation_prompt=False)
    try:
        runtime.secrets.set(name, key)
    except OsintScraperError as exc:
        fail(str(exc))
    console = Console()
    console.print(f"[green]Stored key for {name} in the system keyring.[/green]")
    if runtime.secrets.source(name) == "env" or str(runtime.secrets.source(name)).startswith("env:"):
        names = " or ".join(runtime.secrets.env_names(name))
        console.print(
            f"[yellow]Note: an environment variable ({names}) is set and takes precedence "
            "over the keyring.[/yellow]"
        )


def _update_provider(name: str, **changes: Any) -> Runtime:
    info = get_provider_info(name)
    if info is None:
        fail(f"Unknown provider: {name!r}")
    runtime = _runtime()
    settings = runtime.config.providers.get(name)
    if settings is None:
        fail(f"Provider {name!r} is not present in the configuration.")
    for key, value in changes.items():
        setattr(settings, key, value)
    try:
        save_config(runtime.config, runtime.paths)
    except OsintScraperError as exc:
        fail(str(exc))
    return runtime


@providers_app.command("set-model")
def set_model(
    name: str = typer.Argument(..., help="LLM provider name, e.g. openrouter or ollama."),
    model: str = typer.Argument(..., help="Model identifier."),
) -> None:
    """Set the preferred model for an LLM provider."""
    info = get_provider_info(name)
    if info is None:
        fail(f"Unknown provider: {name!r}")
    if not info.requires_model:
        fail(f"Provider {name!r} does not use a model setting.")
    _update_provider(name, model=model.strip())
    Console().print(f"[green]Set model for {name} to {model.strip()!r}.[/green]")


@providers_app.command("enable")
def enable_provider(name: str = typer.Argument(...)) -> None:
    """Enable a provider in the local configuration."""
    _update_provider(name, enabled=True)
    Console().print(f"[green]Enabled {name}.[/green]")


@providers_app.command("disable")
def disable_provider(name: str = typer.Argument(...)) -> None:
    """Disable a provider in the local configuration."""
    _update_provider(name, enabled=False)
    Console().print(f"[green]Disabled {name}.[/green]")


async def _health(provider: Any) -> Any:
    try:
        return await provider.health_check()
    finally:
        await provider.aclose()


@providers_app.command("test")
def test_provider(name: str = typer.Argument(..., help="Provider name to test.")) -> None:
    """Test credentials/connectivity for one provider."""
    info = get_provider_info(name)
    if info is None:
        fail(f"Unknown provider: {name!r}")
    runtime = _runtime()
    provider: Any
    try:
        if info.kind is ProviderKind.SEARCH:
            provider = build_search_provider(name, runtime.config, runtime.secrets)
        elif info.kind is ProviderKind.EXTRACTION:
            provider = build_extraction_provider(name, runtime.config, runtime.secrets)
        else:
            provider = build_llm_provider(name, runtime.config, runtime.secrets)
    except ProviderError as exc:
        fail(str(exc))
    console = Console()
    if name == "tavily":
        console.print("[dim]Testing Tavily runs one minimal basic search and may use one API credit.[/dim]")
    elif name == "tinysearch":
        console.print(
            "[dim]Testing TinySearch runs one minimal search request and may count toward "
            "your TinyFish plan allowance.[/dim]"
        )
    elif name == "tinyfetch":
        console.print(
            "[dim]Testing TinyFetch fetches one small page and may count toward your "
            "TinyFish plan allowance.[/dim]"
        )
    health = asyncio.run(_health(provider))
    if health.ok:
        console.print(f"[green]{name}: OK[/green] — {health.message}")
    else:
        fail(f"{name}: {health.message}")
