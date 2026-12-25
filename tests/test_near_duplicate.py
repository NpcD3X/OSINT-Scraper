# SPDX-License-Identifier: AGPL-3.0-only
from __future__ import annotations

from osint_scraper.config.settings import AppConfig
from osint_scraper.content.similarity import (
    NearDuplicateIndex,
    hamming_distance,
    simhash64,
    similarity,
)
from osint_scraper.domain.enums import (
    Depth,
    ResearchPurpose,
    SessionStatus,
    SourceStatus,
    SubjectRelationship,
    TargetKind,
)
from osint_scraper.domain.models import SessionRequest, Target
from osint_scraper.engine.runner import ResearchRunner
from osint_scraper.providers.base import SearchHit
from osint_scraper.providers.extract.http import DirectHttpExtractor
from osint_scraper.providers.search.mock import MockSearchProvider
from osint_scraper.storage.blobs import BlobStore
from osint_scraper.storage.repository import Storage
from tests.helpers import make_transport, resolver_for

ARTICLE = (
    "Alice Example works at Example Corp as a research lead. "
    "She studies privacy engineering and public-interest technology. "
    "She joined Example Corp in 2021 after completing doctoral research on "
    "anonymous communication systems at Example University. "
    "Alice Example has published several peer-reviewed papers on privacy, "
    "measurement and internet governance, and regularly speaks at conferences. "
    "Her current work focuses on transparency reporting and data-protection "
    "engineering for large platforms. "
) * 3

PAGE_A = (
    "<html><head><title>Alice Example profile</title></head><body><article>"
    f"<h1>Alice Example</h1><p>{ARTICLE}</p>"
    "<p>Site navigation: Home About Contact.</p>"
    "</article></body></html>"
)
PAGE_B = (
    "<html><head><title>Alice Example profile (print view)</title></head><body><article>"
    f"<h1>Alice Example</h1><p>{ARTICLE}</p>"
    "<p>Printed from the profile archive.</p>"
    "</article></body></html>"
)
PAGE_C = (
    "<html><head><title>Unrelated page</title></head><body><article>"
    "<h1>Quarterly gardening digest</h1><p>"
    + (
        "Tomatoes, marrows and runner beans thrived in the allotment this season "
        "after volunteers rebuilt the compost heaps and repaired the greenhouse. "
        "Local growers shared seed-saving tips and organised a harvest supper. "
    )
    * 3
    + "</p></article></body></html>"
)


def test_simhash_similarity_prefers_near_duplicates() -> None:
    base = simhash64(ARTICLE)
    assert base == simhash64(ARTICLE)  # deterministic
    assert hamming_distance(base, base) == 0
    near = ARTICLE + " Printed from the profile archive."
    assert similarity(ARTICLE, near) >= 0.85
    assert similarity(ARTICLE, PAGE_C) < 0.75
    assert similarity("", "") == 1.0
    assert 0.0 <= similarity(ARTICLE, "complete nonsense words here") <= 1.0


def test_near_duplicate_index_respects_threshold_and_min_chars() -> None:
    index = NearDuplicateIndex(threshold=0.9, min_chars=100)
    duplicate, _ = index.check_and_reserve(ARTICLE, "src_a")
    assert duplicate is None
    duplicate, score = index.check_and_reserve(ARTICLE + " Free print edition.", "src_b")
    assert duplicate == "src_a"
    assert score >= 0.9
    other, _ = index.check_and_reserve(
        "Completely different text about maritime weather forecasting and harbour tides. " * 4,
        "src_c",
    )
    assert other is None
    short, _ = NearDuplicateIndex(threshold=0.9, min_chars=500).check_and_reserve(
        ARTICLE, "src_short"
    )
    assert short is None
    disabled = NearDuplicateIndex(threshold=0.0, min_chars=0)
    assert disabled.check_and_reserve(ARTICLE, "src_1") == (None, 0.0)
    assert disabled.check_and_reserve(ARTICLE, "src_2") == (None, 0.0)


def _request() -> SessionRequest:
    return SessionRequest(
        target=Target(kind=TargetKind.PERSON, value="Alice Example"),
        purpose=ResearchPurpose.PERSONAL_AUDIT,
        relationship=SubjectRelationship.SELF,
        depth=Depth.QUICK,
        sensitive_consent=False,
    )


def _config(*, threshold: float) -> AppConfig:
    config = AppConfig()
    config.research.http.per_host_delay_seconds = 0.0
    config.research.http.timeout_seconds = 2.0
    config.research.retry.max_attempts = 1
    config.research.near_duplicate_threshold = threshold
    config.research.near_duplicate_min_chars = 100
    return config


async def _run(storage: Storage, blobs: BlobStore, *, threshold: float) -> tuple:
    config = _config(threshold=threshold)
    transport, _ = make_transport(
        {
            "https://example.com/profile": (200, "text/html", PAGE_A),
            "https://example.org/print": (200, "text/html", PAGE_B),
            "https://example.net/garden": (200, "text/html", PAGE_C),
        }
    )
    extractor = DirectHttpExtractor(
        config.research.http, resolver=resolver_for(), transport=transport
    )
    hits = [
        SearchHit(title="Profile", url="https://example.com/profile"),
        SearchHit(title="Print view", url="https://example.org/print"),
        SearchHit(title="Garden", url="https://example.net/garden"),
    ]
    search = MockSearchProvider(
        responder=lambda query, max_results: hits if query == '"Alice Example"' else []
    )
    runner = ResearchRunner(
        storage=storage,
        blobs=blobs,
        config=config,
        search_provider=search,
        extraction_provider=extractor,
    )
    summary = await runner.run(_request())
    return summary


async def test_near_duplicate_page_is_stored_as_duplicate_without_new_claims(
    storage: Storage, blobs: BlobStore
) -> None:
    summary = await _run(storage, blobs, threshold=0.9)
    assert summary.status is SessionStatus.COMPLETED
    assert summary.sources_extracted == 2  # profile + unrelated garden page
    assert summary.sources_duplicate == 1
    sources = storage.list_sources(summary.session_id)
    by_status: dict[str, list] = {}
    for source in sources:
        by_status.setdefault(source.status, []).append(source)
    assert len(by_status[SourceStatus.EXTRACTED.value]) == 2
    duplicates = by_status[SourceStatus.DUPLICATE.value]
    assert len(duplicates) == 1
    duplicate = duplicates[0]
    assert duplicate.url in {"https://example.com/profile", "https://example.org/print"}
    assert duplicate.text_hash is not None and blobs.exists(duplicate.text_hash)
    assert "Near-duplicate of source" in (duplicate.error or "")
    assert "similarity" in (duplicate.error or "")
    # Only one claim sentence exists in the shared article; it must be stored once.
    findings = storage.list_findings(summary.session_id)
    claims = [f for f in findings if f.extraction_method == "deterministic"]
    assert len(claims) == 1
    assert summary.claims_extracted == 1
    # The duplicate page belongs to the extracted-source set in the DB only for evidence.
    assert summary.sources_extracted + summary.sources_duplicate == 3


async def test_near_duplicate_detection_can_be_disabled_with_zero_threshold(
    storage: Storage, blobs: BlobStore
) -> None:
    summary = await _run(storage, blobs, threshold=0.0)
    assert summary.sources_extracted == 3
    assert summary.sources_duplicate == 0
    statuses = [source.status for source in storage.list_sources(summary.session_id)]
    assert statuses.count(SourceStatus.DUPLICATE.value) == 0
