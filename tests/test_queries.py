# SPDX-License-Identifier: AGPL-3.0-only
from __future__ import annotations

import pytest

from osint_scraper.domain.enums import Depth, SensitiveScope, TargetKind
from osint_scraper.domain.models import Target
from osint_scraper.engine.queries import generate_queries


def _targets() -> list[Target]:
    return [
        Target(kind=kind, value="Example Value", context="Example Context")
        for kind in TargetKind
    ]


@pytest.mark.parametrize("target", _targets())
def test_every_target_kind_gets_queries(target: Target) -> None:
    queries = generate_queries(target, Depth.DEEP)
    assert queries
    assert all(q.text.strip() for q in queries)
    assert len({q.text.lower() for q in queries}) == len(queries)


def test_depth_limits_increase() -> None:
    target = Target(kind=TargetKind.PERSON, value="Jane Doe")
    quick = generate_queries(target, Depth.QUICK)
    standard = generate_queries(target, Depth.STANDARD)
    deep = generate_queries(target, Depth.DEEP)
    assert len(quick) == 4
    assert len(standard) == 8
    assert len(deep) > len(standard)


def test_person_queries_include_context() -> None:
    target = Target(kind=TargetKind.PERSON, value="Jane Doe", context="Acme Corp")
    queries = [q.text for q in generate_queries(target, Depth.QUICK)]
    assert queries[0] == '"Jane Doe"'
    assert '"Jane Doe" "Acme Corp"' in queries


def test_sensitive_queries_only_with_full_scope() -> None:
    target = Target(kind=TargetKind.PERSON, value="Jane Doe")
    no_scope = [q.text for q in generate_queries(target, Depth.DEEP, sensitive_scope=SensitiveScope.NONE)]
    assert not any(" email" in q or " phone" in q or " address" in q for q in no_scope)
    full = [q.text for q in generate_queries(target, Depth.DEEP, sensitive_scope=SensitiveScope.FULL)]
    assert any(q.endswith(" email") for q in full)
    assert any(q.endswith(" phone") for q in full)
    professional = [
        q.text for q in generate_queries(target, Depth.DEEP, sensitive_scope=SensitiveScope.PROFESSIONAL_ONLY)
    ]
    assert not any(q.endswith(" email") for q in professional)


def test_max_queries_truncates() -> None:
    target = Target(kind=TargetKind.COMPANY, value="Acme Ltd")
    queries = generate_queries(target, Depth.DEEP, max_queries=2)
    assert len(queries) == 2
    assert generate_queries(target, Depth.DEEP, max_queries=0) == []


def test_username_lowercased_in_queries() -> None:
    target = Target(kind=TargetKind.USERNAME, value="JaneDoe")
    assert target.normalized == "janedoe"
    assert '"janedoe"' in generate_queries(target, Depth.QUICK)[0].text


def test_company_queries_families() -> None:
    target = Target(kind=TargetKind.COMPANY, value="Acme Ltd")
    families = {q.family for q in generate_queries(target, Depth.DEEP)}
    assert {"identity", "business", "corporate_registry", "news", "documents"} <= families
