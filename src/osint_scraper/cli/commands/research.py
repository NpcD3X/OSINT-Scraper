# SPDX-License-Identifier: AGPL-3.0-only
"""`research` command: guided or scripted research run."""

from __future__ import annotations

import asyncio
from typing import Annotated

import typer
from rich.console import Console

from osint_scraper.cli.commands.common import fail, print_terminal_report
from osint_scraper.cli.prompts import guided_request
from osint_scraper.cli.runtime import Runtime, build_runtime
from osint_scraper.domain.enums import (
    Depth,
    ResearchPurpose,
    SessionStatus,
    SubjectRelationship,
    TargetKind,
)
from osint_scraper.domain.models import SessionRequest, Target
from osint_scraper.engine.runner import ResearchRunner, RunSummary
from osint_scraper.errors import OsintScraperError
from osint_scraper.providers.errors import ProviderError
from osint_scraper.providers.registry import (
    build_extraction_provider,
    build_search_provider,
    provider_infos,
    provider_status,
)


def _enum(enum_cls: type, raw: str, field: str) -> object:
    try:
        return enum_cls(raw.strip().lower())
    except ValueError:
        valid = ", ".join(member.value for member in enum_cls)  # type: ignore[attr-defined]
        fail(f"Invalid {field} {raw!r}. Valid values: {valid}.", code=2)


def _consent(raw: str) -> bool:
    value = raw.strip().lower()
    if value == "yes":
        return True
    if value == "no":
        return False
    fail("--sensitive-consent must be explicitly 'yes' or 'no'.", code=2)


def _select_search_provider(runtime: Runtime, requested: str | None) -> str:
    if requested:
        info = next((i for i in provider_infos() if i.name == requested), None)
        if info is None:
            fail(f"Unknown provider: {requested!r}")
        if info.kind.value != "search":
            fail(f"Provider {requested!r} is not a search provider.")
        return requested
    ready = [
        info
        for info in provider_infos()
        if info.kind.value == "search"
        and provider_status(info, runtime.config, runtime.secrets).status == "ready"
    ]
    if not ready:
        fail(
            "No search provider is ready. Set TAVILY_API_KEY (or run "
            "`osint-scraper providers set-key tavily`) and try again."
        )
    return ready[0].name


async def _execute(runtime: Runtime, request: SessionRequest) -> RunSummary:
    search = build_search_provider(
        request.search_provider or "tavily", runtime.config, runtime.secrets
    )
    extractor = build_extraction_provider("http", runtime.config, runtime.secrets)
    try:
        runner = ResearchRunner(
            storage=runtime.storage,
            blobs=runtime.blobs,
            config=runtime.config,
            search_provider=search,
            extraction_provider=extractor,
        )
        return await runner.run(request)
    finally:
        await search.aclose()
        await extractor.aclose()


def research(
    target: Annotated[
        str | None,
        typer.Option("--target", "-t", help="Target value. Omit everything to use guided prompts."),
    ] = None,
    target_kind: Annotated[
        str | None,
        typer.Option("--type", help="person|company|username|email|phone|domain|address"),
    ] = None,
    context: Annotated[
        str | None,
        typer.Option("--context", help="Optional context to disambiguate (employer, city, industry)."),
    ] = None,
    purpose: Annotated[
        str | None,
        typer.Option("--purpose", help="personal_audit|company_audit|public_company_research|other"),
    ] = None,
    relationship: Annotated[
        str | None,
        typer.Option("--relationship", help="self|authorised|third_party"),
    ] = None,
    depth: Annotated[
        str | None,
        typer.Option("--depth", help="quick|standard|deep"),
    ] = None,
    sensitive_consent: Annotated[
        str | None,
        typer.Option(
            "--sensitive-consent",
            help="Explicit yes|no. Required for scripted runs; never assumed.",
        ),
    ] = None,
    jurisdiction: Annotated[
        str,
        typer.Option("--jurisdiction", help="Legal context recorded with the consent record."),
    ] = "GDPR",
    search_provider: Annotated[
        str | None,
        typer.Option("--search-provider", help="Search provider to use (default: first ready)."),
    ] = None,
    llm_provider: Annotated[
        str | None,
        typer.Option("--llm-provider", help="Optional LLM provider recorded for the session."),
    ] = None,
) -> None:
    """Run a research session (interactive when --target is omitted)."""
    console = Console()
    if target is None:
        request = guided_request(console)
    else:
        missing: list[str] = []
        if target_kind is None:
            missing.append("--type")
        if purpose is None:
            missing.append("--purpose")
        if depth is None:
            missing.append("--depth")
        if sensitive_consent is None:
            missing.append("--sensitive-consent yes|no")
        if missing:
            fail(
                "Missing required option(s) for scripted mode: "
                + ", ".join(missing)
                + ". Run `osint-scraper research` with no options for guided prompts.",
                code=2,
            )
        kind = _enum(TargetKind, target_kind or "", "--type")
        purpose_value = _enum(ResearchPurpose, purpose or "", "--purpose")
        depth_value = _enum(Depth, depth or "", "--depth")
        assert isinstance(kind, TargetKind)
        assert isinstance(purpose_value, ResearchPurpose)
        assert isinstance(depth_value, Depth)
        if relationship is not None:
            relationship_value = _enum(SubjectRelationship, relationship, "--relationship")
            assert isinstance(relationship_value, SubjectRelationship)
        elif purpose_value is ResearchPurpose.PERSONAL_AUDIT:
            relationship_value = SubjectRelationship.SELF
        else:
            relationship_value = SubjectRelationship.THIRD_PARTY
        consent_value = _consent(sensitive_consent or "")
        request = SessionRequest(
            target=Target(kind=kind, value=target.strip(), context=context.strip() if context else None),
            purpose=purpose_value,
            relationship=relationship_value,
            depth=depth_value,
            sensitive_consent=consent_value,
            jurisdiction=jurisdiction.strip() or "GDPR",
            llm_provider=llm_provider,
        )
        if not target.strip():
            fail("--target must not be blank.", code=2)

    try:
        runtime = build_runtime()
    except OsintScraperError as exc:
        fail(str(exc))
    try:
        provider_name = _select_search_provider(runtime, search_provider)
        request = request.model_copy(update={"search_provider": provider_name})
        console.print(
            f"[bold]Researching[/bold] {request.target.kind.value} '{request.target.value}' "
            f"with {provider_name} at depth '{request.depth.value}' "
            f"(sensitive consent: {'yes' if request.sensitive_consent else 'no'})."
        )
        try:
            summary = asyncio.run(_execute(runtime, request))
        except ProviderError as exc:
            fail(str(exc))
        except OsintScraperError as exc:
            fail(str(exc))
        session = runtime.storage.get_session(summary.session_id)
        include = bool(session and session.sensitive_scope == "full")
        print_terminal_report(
            runtime.storage, summary.session_id, include_sensitive=include, console=console
        )
        if summary.status is SessionStatus.PARTIAL:
            console.print(
                "[yellow]Run finished partially: a configured query/page/time limit or provider "
                "error stopped the remaining work. See the summary above.[/yellow]"
            )
        if summary.status is SessionStatus.FAILED:
            fail(summary.error or "Research session failed.")
    finally:
        runtime.close()
