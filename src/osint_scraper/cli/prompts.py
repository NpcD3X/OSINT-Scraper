# SPDX-License-Identifier: AGPL-3.0-only
"""Guided interactive prompts for starting a research session."""

from __future__ import annotations

from collections.abc import Sequence

from rich.console import Console
from rich.panel import Panel
from rich.prompt import Prompt
from rich.text import Text

from osint_scraper.domain.enums import (
    Depth,
    ResearchPurpose,
    SubjectRelationship,
    TargetKind,
)
from osint_scraper.domain.models import SessionRequest, Target
from osint_scraper.privacy.policy import resolve_sensitive_scope

_TARGET_MENU: list[tuple[str, TargetKind, str]] = [
    ("1", TargetKind.PERSON, "Individual (person)"),
    ("2", TargetKind.COMPANY, "Company"),
    ("3", TargetKind.USERNAME, "Username / handle"),
    ("4", TargetKind.EMAIL, "Email address"),
    ("5", TargetKind.PHONE, "Phone number"),
    ("6", TargetKind.DOMAIN, "Domain / website"),
    ("7", TargetKind.ADDRESS, "Address / location"),
]
_PURPOSE_MENU: list[tuple[str, ResearchPurpose, str]] = [
    ("1", ResearchPurpose.PERSONAL_AUDIT, "Personal digital-footprint audit"),
    ("2", ResearchPurpose.COMPANY_AUDIT, "Company digital-footprint audit"),
    ("3", ResearchPurpose.PUBLIC_COMPANY_RESEARCH, "Public company research"),
    ("4", ResearchPurpose.OTHER, "Other legitimate research"),
]
_DEPTH_MENU: list[tuple[str, Depth, str]] = [
    ("1", Depth.QUICK, "QUICK — basic search and initial source discovery"),
    ("2", Depth.STANDARD, "STANDARD — multiple queries, sources and cross-referencing"),
    ("3", Depth.DEEP, "DEEP — multi-stage research with expanded queries"),
]


def _menu(
    console: Console,
    title: str,
    entries: Sequence[tuple[str, object, str]],
    *,
    default: str | None = None,
) -> object:
    console.print(f"\n[bold]{title}[/bold]")
    for key, _value, label in entries:
        console.print(f"  [{key}] {label}")
    if default is not None:
        choice = Prompt.ask("Select", choices=[k for k, _, _ in entries], default=default, console=console)
    else:
        choice = Prompt.ask("Select", choices=[k for k, _, _ in entries], console=console)
    for key, value, _label in entries:
        if key == choice:
            return value
    raise AssertionError("unreachable")  # pragma: no cover


def _ask_consent(console: Console, *, purpose: ResearchPurpose, relationship: SubjectRelationship) -> bool:
    console.print(
        Panel(
            Text.assemble(
                ("SENSITIVE INFORMATION DISCOVERY\n\n", "bold yellow"),
                ("Would you like to include publicly exposed sensitive information in this research session?\n\n", ""),
                ("This may include:\n", "bold"),
                ("  • Personal phone numbers\n  • Personal email addresses\n  • Residential addresses\n", ""),
                ("  • Personal identifiers\n  • Other potentially sensitive information\n\n", ""),
                ("[1] YES — Enable sensitive-data discovery.\n", "green"),
                ("[2] NO — Exclude sensitive-data discovery.\n", "red"),
            ),
            title="Consent required",
            border_style="yellow",
        )
    )
    choice = Prompt.ask("Select [1/2]", choices=["1", "2"], console=console)
    consent = choice == "1"
    scope = resolve_sensitive_scope(purpose, relationship, consent)
    if consent:
        if scope.value == "full":
            console.print(
                "[green]Sensitive discovery enabled for this authorised personal audit.[/green] "
                "Findings are stored locally in full, shown in the local terminal, redacted in "
                "exports by default, and never sent to an external AI provider without separate consent."
            )
        else:
            console.print(
                "[yellow]Under the strict policy, this purpose/relationship is limited to "
                "professional/business information only.[/yellow] Personal-sensitive findings "
                "will not be retained; detected values are redacted before storage."
            )
    else:
        console.print(
            "[yellow]Sensitive discovery is disabled for this session.[/yellow] Sensitive values "
            "are redacted before storage and excluded from LLM calls and exports."
        )
    return consent


def guided_request(
    console: Console | None = None,
    *,
    llm_choices: Sequence[tuple[str, str, bool]] = (),
) -> SessionRequest:
    """Run the full interactive first-run research flow.

    ``llm_choices`` is a sequence of ``(provider_name, label, external_egress)``
    for LLM providers that are ready to use. When empty, no LLM is offered and
    the session runs deterministic-only.
    """
    console = console or Console()
    console.print(
        Panel(
            "[bold]OPEN-SOURCE RESEARCH TOOL[/bold]\n"
            "Local-first, evidence-based OSINT research.\n"
            "[dim]Public sources only. No access controls are bypassed.[/dim]",
            border_style="cyan",
        )
    )
    kind = _menu(console, "Select research target:", _TARGET_MENU)
    assert isinstance(kind, TargetKind)
    while True:
        value = Prompt.ask("Enter target", console=console).strip()
        if value:
            break
        console.print("[red]Target must not be blank.[/red]")
    context: str | None = None
    if kind in {TargetKind.PERSON, TargetKind.COMPANY}:
        raw_context = Prompt.ask(
            "Optional context to disambiguate (employer, city, industry — blank to skip)",
            default="",
            console=console,
        ).strip()
        context = raw_context or None
    purpose = _menu(console, "Select research purpose:", _PURPOSE_MENU)
    assert isinstance(purpose, ResearchPurpose)

    if purpose is ResearchPurpose.PERSONAL_AUDIT:
        relationship = _menu(
            console,
            "Whose footprint is this?",
            [
                ("1", SubjectRelationship.SELF, "My own digital footprint"),
                ("2", SubjectRelationship.AUTHORISED, "Someone who has authorised this audit"),
                ("3", SubjectRelationship.THIRD_PARTY, "A third party (public-interest research only)"),
            ],
        )
        assert isinstance(relationship, SubjectRelationship)
    else:
        relationship = SubjectRelationship.THIRD_PARTY

    consent = _ask_consent(console, purpose=purpose, relationship=relationship)
    depth = _menu(console, "Select research depth:", _DEPTH_MENU, default="2")
    assert isinstance(depth, Depth)
    scope = resolve_sensitive_scope(purpose, relationship, consent)

    llm_provider: str | None = None
    external_llm_sensitive_consent = False
    if llm_choices:
        llm_entries: list[tuple[str, object, str]] = [
            ("0", None, "No LLM — deterministic only (no claims extracted)")
        ]
        for index, (name, label, _is_external) in enumerate(llm_choices, start=1):
            llm_entries.append((str(index), name, label))
        selected = _menu(
            console,
            "Use an LLM to extract evidence-quoted claims from each page?",
            llm_entries,
            default="0",
        )
        if isinstance(selected, str):
            llm_provider = selected
            for name, _label, is_external in llm_choices:
                if name == selected and is_external and scope.value == "full":
                    answer = Prompt.ask(
                        "Allow sending stored page text that may contain sensitive values to "
                        "this EXTERNAL LLM provider? [y/N]",
                        choices=["y", "n"],
                        default="n",
                        console=console,
                    )
                    external_llm_sensitive_consent = answer == "y"
                    if external_llm_sensitive_consent:
                        console.print(
                            "[yellow]External AI sensitive-data egress is enabled for this "
                            "session only.[/yellow]"
                        )
                    else:
                        console.print(
                            "[yellow]External LLM claim extraction will be skipped for this "
                            "full-scope session unless you consent.[/yellow]"
                        )
                    break

    jurisdiction = Prompt.ask(
        "Legal context for consent notes", default="GDPR", console=console
    ).strip() or "GDPR"
    return SessionRequest(
        target=Target(kind=kind, value=value, context=context),
        purpose=purpose,
        relationship=relationship,
        depth=depth,
        sensitive_consent=consent,
        external_llm_sensitive_consent=external_llm_sensitive_consent,
        jurisdiction=jurisdiction,
        llm_provider=llm_provider,
    )
