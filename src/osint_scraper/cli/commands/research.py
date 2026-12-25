# SPDX-License-Identifier: AGPL-3.0-only
"""`research` command: guided or scripted research run."""

from __future__ import annotations

import asyncio
from typing import Annotated, Any

import typer
from rich.console import Console

from osint_scraper.cli.commands.common import fail, print_terminal_report
from osint_scraper.cli.prompts import guided_request
from osint_scraper.cli.runtime import Runtime, build_runtime
from osint_scraper.domain.enums import (
    Depth,
    ProviderKind,
    ResearchPurpose,
    SessionStatus,
    SubjectRelationship,
    TargetKind,
)
from osint_scraper.domain.models import SessionRequest, Target
from osint_scraper.engine.runner import ResearchRunner, RunSummary
from osint_scraper.errors import OsintScraperError
from osint_scraper.privacy.policy import (
    resolve_external_llm_sensitive_consent,
    resolve_sensitive_scope,
)
from osint_scraper.providers.errors import ProviderError
from osint_scraper.providers.extract.http import DirectHttpExtractor
from osint_scraper.providers.extract.router import HybridExtractor
from osint_scraper.providers.registry import (
    build_extraction_provider,
    build_llm_provider,
    build_search_provider,
    get_provider_info,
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
        info = get_provider_info(requested)
        if info is None:
            fail(f"Unknown provider: {requested!r}")
        if info.kind is not ProviderKind.SEARCH:
            fail(f"Provider {requested!r} is not a search provider.")
        return requested
    ready = [
        info
        for info in provider_infos()
        if info.kind is ProviderKind.SEARCH
        and provider_status(info, runtime.config, runtime.secrets).status == "ready"
    ]
    if not ready:
        fail(
            "No search provider is ready. Set TAVILY_API_KEY (or run "
            "`osint-scraper providers set-key tavily`) and try again."
        )
    return ready[0].name


def _ready_llm_choices(runtime: Runtime) -> list[tuple[str, str, bool]]:
    """Ready LLM providers as (name, display label, external_egress)."""
    choices: list[tuple[str, str, bool]] = []
    for info in provider_infos():
        if info.kind is not ProviderKind.LLM:
            continue
        status = provider_status(info, runtime.config, runtime.secrets)
        if status.status != "ready":
            continue
        settings = runtime.config.providers.get(info.name)
        model = settings.model if settings is not None else None
        label = info.title
        if model:
            label += f" ({model})"
        label += " — external API" if info.external_egress else " — local"
        choices.append((info.name, label, info.external_egress))
    return choices


def _select_llm_provider(runtime: Runtime, requested: str | None) -> str | None:
    if not requested:
        return None
    info = get_provider_info(requested)
    if info is None:
        fail(f"Unknown provider: {requested!r}")
    if info.kind is not ProviderKind.LLM:
        fail(f"Provider {requested!r} is not an LLM provider.")
    status = provider_status(info, runtime.config, runtime.secrets)
    if status.status != "ready":
        fail(f"LLM provider {requested!r} is not ready: {status.detail}")
    return requested


async def _execute(runtime: Runtime, request: SessionRequest) -> RunSummary:
    closables: list[Any] = []
    try:
        primary_name = request.search_provider or "tavily"
        search = build_search_provider(primary_name, runtime.config, runtime.secrets)
        closables.append(search)
        fallback_providers = []
        for fallback_name in runtime.config.research.search_fallback:
            if fallback_name == primary_name:
                continue
            fallback_provider = build_search_provider(
                fallback_name, runtime.config, runtime.secrets
            )
            closables.append(fallback_provider)
            fallback_providers.append(fallback_provider)
        primary_extractor = build_extraction_provider(
            "http", runtime.config, runtime.secrets
        )
        tinyfetch_info = get_provider_info("tinyfetch")
        tinyfetch_ready = (
            tinyfetch_info is not None
            and provider_status(tinyfetch_info, runtime.config, runtime.secrets).status
            == "ready"
        )
        if tinyfetch_ready:
            tinyfetch = build_extraction_provider(
                "tinyfetch", runtime.config, runtime.secrets
            )
            policy_check = (
                primary_extractor.check_policy
                if isinstance(primary_extractor, DirectHttpExtractor)
                else None
            )
            extractor: Any = HybridExtractor(
                primary_extractor,
                tinyfetch,
                policy_check=policy_check,
                min_chars=runtime.config.research.extraction_fallback_min_chars,
                retry_policy=runtime.config.research.retry,
            )
        else:
            extractor = primary_extractor
        closables.append(extractor)
        llm = None
        if request.llm_provider:
            llm = build_llm_provider(request.llm_provider, runtime.config, runtime.secrets)
            closables.append(llm)
        runner = ResearchRunner(
            storage=runtime.storage,
            blobs=runtime.blobs,
            config=runtime.config,
            search_provider=search,
            extraction_provider=extractor,
            llm_provider=llm,
            fallback_search_providers=fallback_providers,
        )
        return await runner.run(request)
    finally:
        for closable in closables:
            await closable.aclose()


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
        typer.Option(
            "--llm-provider",
            help=(
                "LLM provider for optional evidence-quoted claim extraction "
                "(e.g. openrouter, ollama). Omit for deterministic-only mode."
            ),
        ),
    ] = None,
    external_ai_sensitive_consent: Annotated[
        bool,
        typer.Option(
            "--external-ai-sensitive-consent",
            help=(
                "Explicitly allow sending stored text that may contain sensitive values to an "
                "EXTERNAL LLM provider. Only effective for full-scope sessions; default: no."
            ),
        ),
    ] = False,
) -> None:
    """Run a research session (interactive when --target is omitted)."""
    console = Console()
    runtime: Runtime | None = None
    try:
        if target is None:
            try:
                runtime = build_runtime()
            except OsintScraperError as exc:
                fail(str(exc))
            request = guided_request(console, llm_choices=_ready_llm_choices(runtime))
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
            if not target.strip():
                fail("--target must not be blank.", code=2)
            request = SessionRequest(
                target=Target(
                    kind=kind,
                    value=target.strip(),
                    context=context.strip() if context else None,
                ),
                purpose=purpose_value,
                relationship=relationship_value,
                depth=depth_value,
                sensitive_consent=consent_value,
                external_llm_sensitive_consent=external_ai_sensitive_consent,
                jurisdiction=jurisdiction.strip() or "GDPR",
                llm_provider=llm_provider,
            )

        if runtime is None:
            try:
                runtime = build_runtime()
            except OsintScraperError as exc:
                fail(str(exc))
        provider_name = _select_search_provider(runtime, search_provider)
        llm_name = _select_llm_provider(runtime, request.llm_provider)
        request = request.model_copy(
            update={"search_provider": provider_name, "llm_provider": llm_name}
        )
        if request.external_llm_sensitive_consent:
            scope = resolve_sensitive_scope(
                request.purpose, request.relationship, request.sensitive_consent
            )
            if not resolve_external_llm_sensitive_consent(scope, True):
                console.print(
                    "[yellow]Note: --external-ai-sensitive-consent only applies to a full-scope "
                    "personal audit with sensitive consent; it is recorded as not granted.[/yellow]"
                )
        llm_note = f"LLM: {llm_name}" if llm_name else "LLM: none (deterministic only)"
        console.print(
            f"[bold]Researching[/bold] {request.target.kind.value} '{request.target.value}' "
            f"with {provider_name}, {llm_note}, at depth '{request.depth.value}' "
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
        if runtime is not None:
            runtime.close()
