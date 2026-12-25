# SPDX-License-Identifier: AGPL-3.0-only
from __future__ import annotations

from urllib.parse import parse_qsl, urlencode, urlsplit

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from osint_scraper.content.canonical import canonicalize_url
from osint_scraper.content.detectors.pii import (
    CredentialSpan,
    detect_credentials,
    detect_pii,
    redact_text,
)
from osint_scraper.engine.budget import BudgetExceeded, RunBudget

PROPERTY_SETTINGS = settings(
    max_examples=80, deadline=None, suppress_health_check=[HealthCheck.too_slow]
)

_HOST = st.from_regex(r"[a-z][a-z0-9-]{0,12}\.(com|org|net|example)", fullmatch=True)
_PATH = st.from_regex(r"/[a-z0-9/_.-]{0,24}", fullmatch=True)
_QUERY_VALUE = st.from_regex(r"[A-Za-z0-9._-]{0,10}", fullmatch=True)
_QUERY = st.dictionaries(
    st.sampled_from(
        ["a", "b", "page", "utm_source", "utm_medium", "UTM_campaign", "fbclid", "gclid", "ref"]
    ),
    _QUERY_VALUE,
    max_size=5,
)


@PROPERTY_SETTINGS
@given(
    scheme=st.sampled_from(["http", "https", "HTTP", "HTTPS"]),
    host=_HOST,
    path=_PATH,
    query=_QUERY,
    fragment=st.from_regex(r"[A-Za-z0-9_-]{0,8}", fullmatch=True),
    trailing_space=st.booleans(),
)
def test_canonicalize_url_is_idempotent_and_strips_tracking_noise(
    scheme: str,
    host: str,
    path: str,
    query: dict[str, str],
    fragment: str,
    trailing_space: bool,
) -> None:
    url = f"{scheme}://{host}{path}"
    if query:
        url += "?" + urlencode(query)
    if fragment:
        url += "#" + fragment
    if trailing_space:
        url += "   "
    once = canonicalize_url(url)
    assert canonicalize_url(once) == once
    assert "#" not in once
    assert once.startswith(("http://", "https://"))
    parts = urlsplit(once)
    assert parts.hostname == host
    remaining_keys = [key for key, _ in parse_qsl(parts.query, keep_blank_values=True)]
    assert not any(
        key.lower() in {"fbclid", "gclid"} or key.lower().startswith("utm_")
        for key in remaining_keys
    )
    assert remaining_keys == sorted(remaining_keys)


@PROPERTY_SETTINGS
@given(
    local=st.from_regex(r"[a-z][a-z0-9._-]{2,20}", fullmatch=True),
    domain=st.from_regex(r"[a-z][a-z0-9-]{1,12}", fullmatch=True),
    prefix=st.text(alphabet="abcdefghijklmnopqrstuvwxyz ,.;", max_size=30),
    suffix=st.text(alphabet="abcdefghijklmnopqrstuvwxyz ,.;", max_size=30),
)
def test_redaction_removes_embedded_email_and_keeps_exact_spans(
    local: str, domain: str, prefix: str, suffix: str
) -> None:
    email = f"{local}@{domain}.example"
    text = f"{prefix} {email} {suffix}"
    detections = detect_pii(text)
    emails = [d for d in detections if d.category.value == "personal_email"]
    assert emails, f"email not detected in {text!r}"
    for detection in emails:
        assert text[detection.start : detection.end] == detection.value
    redacted = redact_text(text, detections, detect_credentials(text))
    assert email not in redacted
    assert "[REDACTED:personal_email]" in redacted
    # Redaction is stable if reapplied to its own output.
    assert redact_text(redacted, detect_pii(redacted), detect_credentials(redacted)) == redacted


@PROPERTY_SETTINGS
@given(
    prefix=st.text(alphabet="abcdefghijklmnopqrstuvwxyz 0123456789", max_size=25),
    password=st.from_regex(r"[A-Za-z0-9!@#$%^&*_-]{8,24}", fullmatch=True),
    suffix=st.text(alphabet="abcdefghijklmnopqrstuvwxyz .,", max_size=25),
)
def test_credential_assignment_is_redacted_without_retaining_value(
    prefix: str, password: str, suffix: str
) -> None:
    # Avoid a trailing alphanumeric that would make the password token longer than intended.
    text = f"{prefix} password={password} {suffix}"
    spans = detect_credentials(text)
    assert spans, f"credential not detected in {text!r}"
    for span in spans:
        assert isinstance(span, CredentialSpan)
    redacted = redact_text(text, [], spans)
    assert password not in redacted or password in prefix or password in suffix
    assert "[REDACTED:credential]" in redacted


@PROPERTY_SETTINGS
@given(
    max_queries=st.integers(min_value=1, max_value=50),
    max_pages=st.integers(min_value=1, max_value=50),
    cost=st.one_of(st.none(), st.floats(min_value=0, max_value=5, allow_nan=False)),
)
def test_budget_queries_pages_and_costs_are_monotonic(
    max_queries: int, max_pages: int, cost: float | None
) -> None:
    budget = RunBudget(
        max_queries=max_queries,
        max_pages=max_pages,
        max_seconds=3600.0,
        max_expansion_rounds=1,
        max_results_per_query=5,
        max_cost_usd=cost,
    )
    for index in range(max_queries):
        assert budget.can_query()
        budget.consume_query()
        assert budget.queries_used == index + 1
    assert not budget.can_query()
    with pytest.raises(BudgetExceeded):
        budget.consume_query()

    for index in range(max_pages):
        assert budget.can_fetch_page()
        budget.consume_page()
        assert budget.pages_used == index + 1
    assert not budget.can_fetch_page()
    with pytest.raises(BudgetExceeded):
        budget.consume_page()

    before = budget.spent_usd
    budget.record_cost(None)
    assert budget.spent_usd == before
    assert budget.cost_unknown_calls == 1
    budget.record_cost(0.25)
    budget.record_cost(0.5)
    assert budget.spent_usd == pytest.approx(0.75)
    assert budget.spent_usd >= before
    if cost is not None:
        assert budget.cost_cap_reached is (budget.spent_usd >= cost)
    else:
        assert budget.cost_cap_reached is False
