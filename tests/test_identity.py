# SPDX-License-Identifier: AGPL-3.0-only
from __future__ import annotations

from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from osint_scraper.config.settings import IdentitySettings
from osint_scraper.domain.enums import IdentityLinkStatus, MatchLevel, TargetKind
from osint_scraper.domain.models import Target
from osint_scraper.identity.resolution import (
    IdentityCluster,
    SourceCandidate,
    assess_pair,
    confirmed_clusters,
    normalize_text,
    propose_identity_links,
)
from osint_scraper.storage.models import IdentityLinkRow, SourceRow


def _candidate(
    source_id: str,
    *,
    url: str = "https://example.com/page",
    domain: str = "example.com",
    title: str = "Alice Example",
    author: str | None = None,
    site_name: str | None = None,
) -> SourceCandidate:
    return SourceCandidate(
        source_id=source_id,
        url=url,
        domain=domain,
        title=title,
        author=author,
        site_name=site_name,
    )


def _source(
    source_id: str,
    *,
    url: str = "https://example.com/page",
    domain: str = "example.com",
    title: str = "Alice Example",
    author: str | None = None,
    status: str = "extracted",
) -> SourceRow:
    return SourceRow(
        id=source_id,
        session_id="ses_test",
        url=url,
        canonical_url=url,
        domain=domain,
        title=title,
        author=author,
        status=status,
    )


def _link(
    link_id: str,
    left: str,
    right: str,
    status: str,
    *,
    session_id: str = "ses_test",
) -> IdentityLinkRow:
    return IdentityLinkRow(
        id=link_id,
        session_id=session_id,
        left_source_id=left,
        right_source_id=right,
        score=0.7,
        level="strong_possible",
        signals=[],
        status=status,
        created_at=datetime(2026, 12, 25, tzinfo=UTC),
    )


def test_normalize_text_strips_accents_and_punctuation() -> None:
    assert normalize_text("  José  O'Connor ") == "jose o connor"
    assert normalize_text("EXAMPLE-Corp_47") == "example corp 47"
    assert normalize_text(None) == ""


def test_identity_settings_validation() -> None:
    with pytest.raises(ValidationError):
        IdentitySettings(weak_threshold=0.8, strong_threshold=0.5)
    with pytest.raises(ValidationError):
        IdentitySettings(weight_same_domain=1.5)
    settings = IdentitySettings()
    assert settings.strong_threshold == 0.65
    assert settings.weak_threshold == 0.35


def test_same_target_byline_and_title_is_strong_possible() -> None:
    target = Target(kind=TargetKind.PERSON, value="Alice Example")
    left = _candidate(
        "src_a",
        url="https://example.com/a",
        domain="example.com",
        title="Alice Example | Example Corp",
        author="Alice Example",
    )
    right = _candidate(
        "src_b",
        url="https://other.org/b",
        domain="other.org",
        title="Alice Example — profile",
        author="Alice Example",
    )
    assessment = assess_pair(left, right, target, IdentitySettings())
    assert assessment.score == pytest.approx(0.7)
    assert assessment.level is MatchLevel.STRONG_POSSIBLE
    names = {signal.name for signal in assessment.signals}
    assert names == {"author_matches_target", "title_mention"}


def test_title_mention_only_is_insufficient() -> None:
    target = Target(kind=TargetKind.PERSON, value="Alice Example")
    left = _candidate("src_a", url="https://example.com/a", domain="example.com")
    right = _candidate("src_b", url="https://other.org/b", domain="other.org")
    assessment = assess_pair(left, right, target, IdentitySettings())
    assert assessment.score == pytest.approx(0.1)
    assert assessment.level is MatchLevel.INSUFFICIENT
    assert [signal.name for signal in assessment.signals] == ["title_mention"]


def test_same_domain_plus_title_is_weak_possible() -> None:
    target = Target(kind=TargetKind.PERSON, value="Alice Example")
    left = _candidate("src_a", url="https://example.com/a")
    right = _candidate("src_b", url="https://example.com/b")
    assessment = assess_pair(left, right, target, IdentitySettings())
    assert assessment.score == pytest.approx(0.35)
    assert assessment.level is MatchLevel.WEAK_POSSIBLE
    assert {signal.name for signal in assessment.signals} == {"same_domain", "title_mention"}


def test_same_author_not_target_is_weaker() -> None:
    target = Target(kind=TargetKind.PERSON, value="Alice Example")
    left = _candidate("src_a", title="Alice Example story", author="John Writer")
    right = _candidate(
        "src_b",
        url="https://other.org/b",
        domain="other.org",
        title="Alice Example interview",
        author="John Writer",
    )
    assessment = assess_pair(left, right, target, IdentitySettings())
    # same_author (0.15) + title_mention (0.1) = 0.25 -> insufficient
    assert assessment.score == pytest.approx(0.25)
    assert assessment.level is MatchLevel.INSUFFICIENT
    assert "same_author" in {signal.name for signal in assessment.signals}
    assert "author_matches_target" not in {signal.name for signal in assessment.signals}


def test_context_match_signal() -> None:
    target = Target(
        kind=TargetKind.PERSON, value="Alice Example", context="Example Corp Berlin"
    )
    left = _candidate(
        "src_a", title="Alice Example at Example Corp Berlin", domain="example.com"
    )
    right = _candidate(
        "src_b", title="Alice Example - Example Corp, Berlin", domain="example.com"
    )
    assessment = assess_pair(left, right, target, IdentitySettings())
    names = {signal.name for signal in assessment.signals}
    assert "context_match" in names
    context_signal = next(s for s in assessment.signals if s.name == "context_match")
    assert "berlin" in context_signal.detail
    assert "example" in context_signal.detail
    assert assessment.score == pytest.approx(0.55)
    assert assessment.level is MatchLevel.WEAK_POSSIBLE


def test_username_handle_in_urls_signal() -> None:
    target = Target(kind=TargetKind.USERNAME, value="JaneDoe")
    left = _candidate(
        "src_a", url="https://github.com/jane-doe", domain="github.com", title="JaneDoe"
    )
    right = _candidate(
        "src_b", url="https://x.com/janedoe", domain="x.com", title="JaneDoe"
    )
    assessment = assess_pair(left, right, target, IdentitySettings())
    assert "handle_in_urls" in {signal.name for signal in assessment.signals}
    # handle_in_urls (0.6) + title_mention (0.1) = 0.7 -> strong possible
    assert assessment.score == pytest.approx(0.7)
    assert assessment.level is MatchLevel.STRONG_POSSIBLE


def test_domain_target_anchor_signal() -> None:
    target = Target(kind=TargetKind.DOMAIN, value="example.com")
    left = _candidate("src_a", url="https://example.com/about", title="About example.com")
    right = _candidate("src_b", url="https://example.com/contact", title="Contact example.com")
    assessment = assess_pair(left, right, target, IdentitySettings())
    names = {signal.name for signal in assessment.signals}
    assert "target_domain_anchor" in names
    assert "same_domain" in names
    assert assessment.score == pytest.approx(1.0)  # capped
    assert assessment.level is MatchLevel.STRONG_POSSIBLE


def test_propose_identity_links_filters_pairs_and_sorts_ids() -> None:
    target = Target(kind=TargetKind.PERSON, value="Alice Example")
    sources = [
        _source("src_b", url="https://example.com/b", title="Alice Example", author="Alice Example"),
        _source("src_a", url="https://other.org/a", domain="other.org", title="Alice Example", author="Alice Example"),
        _source(
            "src_c",
            url="https://third.net/c",
            domain="third.net",
            title="Unrelated page",
            author="Someone Else",
        ),
        _source(
            "src_failed",
            url="https://failed.test/x",
            domain="failed.test",
            title="Alice Example",
            author="Alice Example",
            status="fetch_failed",
        ),
    ]
    proposals = propose_identity_links(sources, target, IdentitySettings())
    assert len(proposals) == 1
    proposal = proposals[0]
    assert (proposal.left_source_id, proposal.right_source_id) == ("src_a", "src_b")
    assert proposal.level is MatchLevel.STRONG_POSSIBLE
    assert proposal.score == pytest.approx(0.7)


def test_same_domain_title_only_pairs_are_not_proposed() -> None:
    target = Target(kind=TargetKind.PERSON, value="Alice Example")
    sources = [
        _source("src_a", url="https://example.com/a", title="Alice Example"),
        _source("src_b", url="https://example.com/b", title="Alice Example"),
    ]
    # assess_pair alone still scores same_domain + title_mention at 0.35, but
    # publisher/title-only pairs are too generic for the review queue.
    pair = assess_pair(
        SourceCandidate.from_source(sources[0]),
        SourceCandidate.from_source(sources[1]),
        target,
        IdentitySettings(),
    )
    assert pair.score == pytest.approx(0.35)
    assert propose_identity_links(sources, target, IdentitySettings()) == []


def test_same_domain_pair_with_target_byline_is_proposed() -> None:
    target = Target(kind=TargetKind.PERSON, value="Alice Example")
    sources = [
        _source("src_a", url="https://example.com/a", title="Alice Example", author="Alice Example"),
        _source("src_b", url="https://example.com/b", title="Alice Example", author="Alice Example"),
    ]
    proposals = propose_identity_links(sources, target, IdentitySettings())
    assert len(proposals) == 1
    assert proposals[0].level is MatchLevel.STRONG_POSSIBLE
    assert "author_matches_target" in {signal.name for signal in proposals[0].signals}


def test_confirmed_clusters_only_use_confirmed_links() -> None:
    sources = [_source(f"src_{i}", url=f"https://example.com/{i}") for i in range(4)]
    proposed = [_link("lnk_1", "src_0", "src_1", IdentityLinkStatus.PROPOSED.value)]
    assert confirmed_clusters(sources, proposed) == []
    confirmed = [
        _link("lnk_1", "src_0", "src_1", IdentityLinkStatus.CONFIRMED.value),
        _link("lnk_2", "src_1", "src_2", IdentityLinkStatus.CONFIRMED.value),
        _link("lnk_3", "src_2", "src_3", IdentityLinkStatus.REJECTED.value),
    ]
    clusters = confirmed_clusters(sources, confirmed)
    assert clusters == [IdentityCluster(member_source_ids=("src_0", "src_1", "src_2"))]
    assert "src_3" not in clusters[0].member_source_ids
