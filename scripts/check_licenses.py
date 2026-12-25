#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Fail CI when an installed dependency has an unknown or disallowed licence.

This is a pragmatic allowlist check over installed package metadata (PEP 639
``License-Expression`` first, then ``License`` and Trove classifiers). It is not
legal advice; review new dependencies manually as well.
"""

from __future__ import annotations

import importlib.metadata as metadata
import re
import sys
from dataclasses import dataclass

ALLOWED_PATTERNS = (
    r"\bmit\b",
    r"\bbsd(?:[- ]?[234]-clause|[- ]?3[- ]?clause)?\b",
    r"\b0bsd\b",
    r"\bapache(?:[- ]2(?:\.0)?|[- ]license[- ]2(?:\.0)?)?\b",
    r"\bisc\b",
    r"\bmpl(?:[- ]?2(?:\.0)?)?\b",
    r"\bpython software foundation\b|\bpsf\b|\bpsfl\b",
    r"\blgpl\b|\blesser general public\b",
    r"\bgpl\b|\bgeneral public licen[cs]e\b",
    r"\bagpl\b|\baffero general public\b",
    r"\bunlicense\b|\bcc0\b|\bzpl\b|\bpublic domain\b",
)
DISALLOWED_PATTERNS = (
    r"\bproprietary\b",
    r"\bcommercial\b",
    r"\bsspl\b",
    r"\bserver side public\b",
    r"\bcommons clause\b",
    r"\bbusiness source\b",
    r"\bbsl\b",
    r"\bfree for non[- ]commercial\b",
)
SKIP_NAMES = frozenset({"osint-scraper"})


@dataclass(frozen=True)
class LicenceFinding:
    name: str
    version: str
    licence_text: str
    status: str  # allowed | disallowed | unknown


def _licence_text(dist: metadata.Distribution) -> str:
    meta = dist.metadata
    expression = (meta.get("License-Expression") or "").strip()
    if expression:
        return expression
    licence = (meta.get("License") or "").strip()
    if licence and len(licence) <= 300:
        return licence
    classifiers = []
    for item in meta.get_all("Classifier") or []:
        if not item.startswith("License ::"):
            continue
        cleaned = item.removeprefix("License :: OSI Approved :: ")
        cleaned = cleaned.removeprefix("License :: ")
        if cleaned and "OSI Approved" not in cleaned and "DFSG" not in cleaned:
            classifiers.append(cleaned.replace(" :: ", " / "))
    if classifiers:
        return "; ".join(classifiers)
    if licence:
        return licence[:300]
    return ""


def classify(text: str) -> str:
    lowered = text.casefold()
    if not lowered.strip():
        return "unknown"
    if any(re.search(pattern, lowered) for pattern in DISALLOWED_PATTERNS):
        return "disallowed"
    if any(re.search(pattern, lowered) for pattern in ALLOWED_PATTERNS):
        return "allowed"
    return "unknown"


def audit_installed() -> list[LicenceFinding]:
    findings: list[LicenceFinding] = []
    seen: set[str] = set()
    for dist in metadata.distributions():
        name = dist.metadata.get("Name") or ""
        if not name or name.casefold() in SKIP_NAMES or name.casefold() in seen:
            continue
        seen.add(name.casefold())
        text = _licence_text(dist)
        findings.append(
            LicenceFinding(
                name=name,
                version=dist.version or "",
                licence_text=text,
                status=classify(text),
            )
        )
    return sorted(findings, key=lambda item: item.name.casefold())


def main() -> int:
    findings = audit_installed()
    bad = [item for item in findings if item.status != "allowed"]
    allowed = len(findings) - len(bad)
    print(f"Checked {len(findings)} installed package(s): {allowed} allowed, {len(bad)} need review.")
    for item in bad:
        print(
            f"  [{item.status}] {item.name} {item.version}: "
            f"{item.licence_text or '(no licence metadata)'}"
        )
    if bad:
        print(
            "\nUpdate ALLOWED_PATTERNS in scripts/check_licenses.py after reviewing the "
            "dependency's licence, or replace the dependency."
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
