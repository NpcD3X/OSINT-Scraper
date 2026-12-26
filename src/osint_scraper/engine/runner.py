# SPDX-License-Identifier: AGPL-3.0-only
"""Research runner: bounded, resilient search -> extract -> claims pipeline."""

from __future__ import annotations

import asyncio
import logging
import random
import time
from collections import Counter
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import asdict, dataclass
from functools import partial
from typing import Any, TypeVar

from osint_scraper.config.settings import AppConfig, ProviderPricing
from osint_scraper.content.canonical import canonicalize_url, registered_domain
from osint_scraper.content.detectors.pii import (
    Detection,
    detect_credentials,
    detect_pii,
    overlapping_credential_spans,
    redact_text,
)
from osint_scraper.content.extract import ExtractionError
from osint_scraper.content.fetcher import FetchBlocked, FetchFailed, FetchUnsupported
from osint_scraper.content.similarity import NearDuplicateIndex
from osint_scraper.costs import compute_call_cost, pricing_configured
from osint_scraper.domain.enums import (
    FindingCategory,
    IdentityLinkStatus,
    LeadStatus,
    ProviderKind,
    QueryStatus,
    SensitiveScope,
    Sensitivity,
    SessionStatus,
    SourceStatus,
    VerificationStatus,
)
from osint_scraper.domain.models import SessionRequest, Target, new_id, utcnow
from osint_scraper.engine.budget import RunBudget
from osint_scraper.engine.leads import (
    DiscoveredLead,
    LeadCaps,
    discover_leads_from_text,
    discover_org_leads,
    expansion_query_for_lead,
    normalize_query_key,
)
from osint_scraper.engine.queries import PlannedQuery, generate_queries
from osint_scraper.errors import ConfigError, StorageError
from osint_scraper.extraction.claims import (
    LLMClaimExtractor,
    VerifiedClaim,
    claim_sensitivity,
    claim_summary_text,
)
from osint_scraper.extraction.deterministic import DeterministicClaimExtractor
from osint_scraper.identity.resolution import propose_identity_links
from osint_scraper.privacy.policy import (
    POLICY_PROFILE,
    may_send_text_to_external_llm,
    may_store_raw_snapshot,
    resolve_external_llm_sensitive_consent,
    resolve_sensitive_scope,
)
from osint_scraper.providers.base import (
    ExtractionProvider,
    LLMProvider,
    SearchHit,
    SearchProvider,
    SearchResponse,
)
from osint_scraper.providers.errors import (
    ProviderAuthError,
    ProviderCircuitOpenError,
    ProviderError,
    ProviderQuotaError,
    ProviderRateLimitedError,
    ProviderTransientError,
)
from osint_scraper.providers.resilience import CircuitBreaker, compute_backoff_delay
from osint_scraper.remediation.service import generate_remediation_items
from osint_scraper.storage.blobs import BlobStore
from osint_scraper.storage.models import (
    ConsentRow,
    FindingRow,
    IdentityLinkRow,
    LeadRow,
    ProviderCallRow,
    QueryRow,
    SessionRow,
    SourceRow,
)
from osint_scraper.storage.repository import Storage
from osint_scraper.storage.retention import prune_expired_raw_snapshots
from osint_scraper.verification.assessment import assess_claim_statuses

logger = logging.getLogger("osint_scraper.engine")

T = TypeVar("T")
SleepFn = Callable[[float], Awaitable[None]]
RandomFn = Callable[[], float]


@dataclass(frozen=True)
class RunSummary:
    session_id: str
    status: SessionStatus
    queries_planned: int
    queries_run: int
    search_hits: int
    pages_attempted: int
    sources_extracted: int
    sources_blocked_robots: int
    sources_blocked_policy: int
    sources_failed: int
    sensitive_findings: int
    redactions: int
    claims_extracted: int = 0
    claims_rejected: int = 0
    llm_calls: int = 0
    llm_errors: int = 0
    llm_pages_skipped_egress: int = 0
    llm_skipped_budget: int = 0
    cost_usd: float = 0.0
    max_cost_usd: float | None = None
    cost_unknown_calls: int = 0
    cost_limit_reached: bool = False
    cost_warnings: tuple[str, ...] = ()
    identity_links_proposed: int = 0
    single_source_claims: int = 0
    corroborated_claims: int = 0
    conflicting_claims: int = 0
    remediation_items_created: int = 0
    raw_snapshots_pruned: int = 0
    credentials_redacted: int = 0
    sources_duplicate: int = 0
    leads_discovered: int = 0
    leads_used: int = 0
    expansion_queries_run: int = 0
    expansion_rounds_run: int = 0
    hit_limit: bool = False
    error: str | None = None


class ResearchRunner:
    """Execute one research session against search/extraction/LLM providers."""

    def __init__(
        self,
        *,
        storage: Storage,
        blobs: BlobStore,
        config: AppConfig,
        search_provider: SearchProvider,
        extraction_provider: ExtractionProvider,
        llm_provider: LLMProvider | None = None,
        fallback_search_providers: Sequence[SearchProvider] = (),
        sleep: SleepFn | None = None,
        rng: RandomFn | None = None,
    ) -> None:
        self._storage = storage
        self._blobs = blobs
        self._config = config
        self._search = search_provider
        self._fallback_search_providers = list(fallback_search_providers)
        self._extractor = extraction_provider
        self._llm_provider = llm_provider
        self._sleep: SleepFn = sleep if sleep is not None else asyncio.sleep
        self._rng: RandomFn = rng if rng is not None else random.random
        self._breakers: dict[str, CircuitBreaker] = {}
        self._deterministic_extractor = DeterministicClaimExtractor(
            max_claims=config.llm.max_claims_per_page
        )
        self._claim_extractor: LLMClaimExtractor | None = None
        if llm_provider is not None:
            self._claim_extractor = LLMClaimExtractor(
                llm_provider,
                max_input_chars=config.llm.max_input_chars,
                max_claims=config.llm.max_claims_per_page,
            )

    # -- pricing / call logging -------------------------------------------------
    def _pricing(self, provider_name: str) -> ProviderPricing:
        settings = self._config.providers.get(provider_name)
        return settings.pricing if settings is not None else ProviderPricing()

    def _breaker(self, kind: ProviderKind, provider_name: str) -> CircuitBreaker:
        key = f"{kind.value}:{provider_name}"
        breaker = self._breakers.get(key)
        if breaker is None:
            retry = self._config.research.retry
            breaker = CircuitBreaker(
                failure_threshold=retry.circuit_failure_threshold,
                cooldown_seconds=retry.circuit_cooldown_seconds,
            )
            self._breakers[key] = breaker
        return breaker

    def _log_call(
        self,
        *,
        session_id: str,
        provider: str,
        kind: ProviderKind,
        status: str,
        latency_ms: int | None = None,
        units: float | None = None,
        cost_usd: float | None = None,
        error: str | None = None,
    ) -> None:
        self._storage.add_provider_call(
            ProviderCallRow(
                id=new_id("cal"),
                session_id=session_id,
                provider=provider,
                kind=kind.value,
                status=status,
                latency_ms=latency_ms,
                cost_usd=cost_usd,
                units=units,
                error=error,
            )
        )

    async def _call_provider(
        self,
        *,
        session_id: str,
        provider_name: str,
        kind: ProviderKind,
        operation: Callable[[], Awaitable[T]],
    ) -> tuple[T, int]:
        """Run one provider operation with retries, backoff and a circuit breaker.

        Every failed retryable attempt is logged as a failed ``provider_calls``
        row. Successful calls are logged by the caller (which knows units/cost).
        """
        breaker = self._breaker(kind, provider_name)
        policy = self._config.research.retry
        attempts = 0
        while True:
            if not breaker.allow_request():
                raise ProviderCircuitOpenError(
                    f"Circuit breaker open for {provider_name}."
                )
            attempts += 1
            started = time.monotonic()
            try:
                result = await operation()
            except ProviderError as exc:
                latency_ms = int((time.monotonic() - started) * 1000)
                retryable = isinstance(
                    exc, (ProviderTransientError, ProviderRateLimitedError)
                )
                if retryable:
                    breaker.record_failure()
                self._log_call(
                    session_id=session_id,
                    provider=provider_name,
                    kind=kind,
                    status="failed",
                    latency_ms=latency_ms,
                    error=str(exc),
                )
                if not retryable:
                    raise
                if breaker.is_open:
                    raise ProviderCircuitOpenError(
                        f"Circuit breaker opened for {provider_name} after repeated failures."
                    ) from exc
                if attempts >= policy.max_attempts:
                    raise
                delay = compute_backoff_delay(
                    attempts,
                    policy,
                    rand=self._rng,
                    retry_after=getattr(exc, "retry_after", None),
                )
                logger.info(
                    "Retrying %s call to %s after attempt %d/%d in %.2fs: %s",
                    kind.value,
                    provider_name,
                    attempts,
                    policy.max_attempts,
                    delay,
                    exc,
                )
                await self._sleep(delay)
            else:
                breaker.record_success()
                latency_ms = int((time.monotonic() - started) * 1000)
                return result, latency_ms

    async def _search_with_fallback(
        self,
        *,
        session_id: str,
        query: str,
        max_results: int,
    ) -> tuple[SearchResponse, int, str]:
        """Try the primary search provider, then configured fallbacks."""
        providers = [self._search, *self._fallback_search_providers]
        last_error: ProviderError | None = None
        for provider in providers:
            name = provider.info.name
            try:
                response, latency_ms = await self._call_provider(
                    session_id=session_id,
                    provider_name=name,
                    kind=ProviderKind.SEARCH,
                    operation=partial(provider.search, query, max_results=max_results),
                )
            except ProviderError as exc:
                last_error = exc
                if len(providers) > 1:
                    logger.warning("Search provider %s failed: %s", name, exc)
                continue
            return response, latency_ms, name
        if last_error is not None:
            raise last_error
        raise ProviderError("No search providers are configured.")  # pragma: no cover

    # -- claim extraction ---------------------------------------------------------
    async def _extract_claims(
        self,
        *,
        session_id: str,
        source_id: str,
        stored_text: str,
        target: Target,
        scope: SensitiveScope,
        external_llm_sensitive: bool,
        budget: RunBudget,
        stats: dict[str, int],
    ) -> None:
        if self._claim_extractor is None or self._llm_provider is None:
            return
        provider_name = self._llm_provider.info.name
        if self._llm_provider.info.external_egress and not may_send_text_to_external_llm(
            scope, external_llm_sensitive_consent=external_llm_sensitive
        ):
            stats["llm_pages_skipped_egress"] += 1
            logger.info(
                "Skipped external LLM extraction for source %s: full-scope session "
                "without external-AI consent",
                source_id,
            )
            return
        if budget.cost_cap_reached:
            stats["llm_skipped_budget"] += 1
            logger.info(
                "Skipped LLM extraction for source %s: cost cap reached", source_id
            )
            return

        extractor = self._claim_extractor
        started = time.monotonic()
        try:
            result, latency_ms = await self._call_provider(
                session_id=session_id,
                provider_name=provider_name,
                kind=ProviderKind.LLM,
                operation=lambda: extractor.extract(
                    stored_text, target, propagate_provider_errors=True
                ),
            )
        except ProviderError as exc:
            # Failed attempts were already logged by _call_provider.
            stats["llm_errors"] += 1
            logger.warning(
                "LLM claim extraction failed for source %s: %s", source_id, exc
            )
            return
        except Exception as exc:  # optional feature must not abort a run
            latency_ms = int((time.monotonic() - started) * 1000)
            stats["llm_errors"] += 1
            self._log_call(
                session_id=session_id,
                provider=provider_name,
                kind=ProviderKind.LLM,
                status="failed",
                latency_ms=latency_ms,
                error=f"{type(exc).__name__}: {exc}",
            )
            logger.exception(
                "Unexpected LLM claim extraction error for source %s", source_id
            )
            return

        total_tokens = result.usage.get("total_tokens")
        units = float(total_tokens) if isinstance(total_tokens, int) else None
        if result.error is not None:
            stats["llm_errors"] += 1
            self._log_call(
                session_id=session_id,
                provider=provider_name,
                kind=ProviderKind.LLM,
                status="failed",
                latency_ms=latency_ms,
                units=units,
                error=result.error,
            )
            return
        cost = compute_call_cost(
            self._pricing(provider_name),
            ProviderKind.LLM,
            units=units,
            usage=result.usage,
        )
        budget.record_cost(cost)
        stats["llm_calls"] += 1
        stats["claims_rejected"] += result.rejected_count
        self._log_call(
            session_id=session_id,
            provider=provider_name,
            kind=ProviderKind.LLM,
            status="ok",
            latency_ms=latency_ms,
            units=units,
            cost_usd=cost,
        )
        for claim in result.claims:
            self._store_claim_finding(session_id, source_id, claim)
            stats["claims_extracted"] += 1

    def _extract_deterministic_claims(
        self,
        *,
        session_id: str,
        source_id: str,
        stored_text: str,
        target: Target,
        stats: dict[str, int],
    ) -> None:
        result = self._deterministic_extractor.extract(stored_text, target)
        stats["claims_rejected"] += result.rejected_count
        for claim in result.claims:
            self._store_claim_finding(
                session_id, source_id, claim, extraction_method="deterministic"
            )
            stats["claims_extracted"] += 1

    def _store_claim_finding(
        self,
        session_id: str,
        source_id: str,
        claim: VerifiedClaim,
        *,
        extraction_method: str = "llm",
    ) -> None:
        self._storage.add_finding(
            FindingRow(
                id=new_id("fnd"),
                session_id=session_id,
                source_id=source_id,
                category=claim.category,
                sensitivity=claim_sensitivity(claim.category).value,
                text=claim_summary_text(claim),
                evidence_quote=claim.quote,
                evidence_span_start=claim.span_start,
                evidence_span_end=claim.span_end,
                confidence=claim.confidence,
                verification_status=VerificationStatus.DIRECTLY_SUPPORTED.value,
                extraction_method=extraction_method,
                claim_subject=claim.subject,
                claim_predicate=claim.predicate,
                claim_object=claim.object,
            )
        )

    # -- page processing ------------------------------------------------------------
    async def _run_page_task(
        self,
        *,
        semaphore: asyncio.Semaphore,
        session_id: str,
        hit: SearchHit,
        canonical_url: str,
        target: Target,
        scope: SensitiveScope,
        external_llm_sensitive: bool,
        budget: RunBudget,
        stats: dict[str, int],
        duplicates: NearDuplicateIndex,
        content_lock: asyncio.Lock,
    ) -> None:
        async with semaphore:
            await self._process_hit(
                session_id=session_id,
                hit=hit,
                canonical_url=canonical_url,
                target=target,
                scope=scope,
                external_llm_sensitive=external_llm_sensitive,
                budget=budget,
                stats=stats,
                duplicates=duplicates,
                content_lock=content_lock,
            )

    async def _process_hit(
        self,
        *,
        session_id: str,
        hit: SearchHit,
        canonical_url: str,
        target: Target,
        scope: SensitiveScope,
        external_llm_sensitive: bool,
        budget: RunBudget,
        stats: dict[str, int],
        duplicates: NearDuplicateIndex,
        content_lock: asyncio.Lock,
    ) -> None:
        source_id = new_id("src")
        fetched_at = utcnow()
        base_kwargs: dict[str, Any] = {
            "id": source_id,
            "session_id": session_id,
            "url": hit.url,
            "canonical_url": canonical_url,
            "domain": registered_domain(hit.url),
            "created_at": fetched_at,
        }

        def source_row(**fields: Any) -> SourceRow:
            return SourceRow(**{**base_kwargs, **fields})

        try:
            document = await self._extractor.extract(hit.url)
        except FetchBlocked as exc:
            status = (
                SourceStatus.BLOCKED_ROBOTS
                if exc.kind == "robots"
                else SourceStatus.BLOCKED_POLICY
            )
            if status is SourceStatus.BLOCKED_ROBOTS:
                stats["sources_blocked_robots"] += 1
            else:
                stats["sources_blocked_policy"] += 1
            self._storage.add_source(source_row(status=status.value, error=str(exc)))
            logger.info("Blocked %s: %s", hit.url, exc)
            return
        except FetchUnsupported as exc:
            stats["sources_failed"] += 1
            self._storage.add_source(
                source_row(status=SourceStatus.UNSUPPORTED.value, error=str(exc))
            )
            logger.info("Unsupported %s: %s", hit.url, exc)
            return
        except FetchFailed as exc:
            stats["sources_failed"] += 1
            self._storage.add_source(
                source_row(
                    status=SourceStatus.FETCH_FAILED.value,
                    status_code=exc.status_code,
                    error=str(exc),
                )
            )
            logger.info("Fetch failed %s: %s", hit.url, exc)
            return
        except ExtractionError as exc:
            stats["sources_failed"] += 1
            self._storage.add_source(
                source_row(
                    status=SourceStatus.EXTRACTION_FAILED.value,
                    error=str(exc),
                )
            )
            logger.info("Extraction failed %s: %s", hit.url, exc)
            return
        except Exception as exc:
            logger.exception("Unexpected extraction error for %s", hit.url)
            stats["sources_failed"] += 1
            self._storage.add_source(
                source_row(
                    status=SourceStatus.EXTRACTION_FAILED.value,
                    error=f"unexpected extraction error: {type(exc).__name__}",
                )
            )
            return

        text = document.text
        credential_spans = detect_credentials(text)
        detections = overlapping_credential_spans(detect_pii(text), credential_spans)
        # PII stays raw only in full scope; credential-like spans are always
        # redacted before storage and their values are never kept.
        if scope is SensitiveScope.FULL:
            stored_text = redact_text(text, [], credential_spans)
            redaction_count = len(credential_spans)
        else:
            stored_text = redact_text(text, detections, credential_spans)
            redaction_count = len(detections) + len(credential_spans)
        credentials_redacted = len(credential_spans)

        text_hash = self._blobs.put_text(stored_text)
        raw_hash: str | None = None
        if (
            may_store_raw_snapshot(scope, self._config.reporting.include_raw_snapshots)
            and document.raw_html is not None
        ):
            raw_credentials = detect_credentials(document.raw_html)
            credentials_redacted += len(raw_credentials)
            raw_html = redact_text(document.raw_html, [], raw_credentials)
            raw_hash = self._blobs.put_text(raw_html)

        # Near-duplicate pages (syndicated copies, print views, boilerplate-only
        # differences) are stored as evidence with status "duplicate" but do not
        # produce duplicate sensitive findings, remediation items or claims.
        async with content_lock:
            duplicate_of, duplicate_score = duplicates.check_and_reserve(text, source_id)
        if duplicate_of is not None:
            self._storage.add_source(
                source_row(
                    final_url=document.final_url,
                    domain=registered_domain(document.final_url or hit.url),
                    title=document.title,
                    author=document.author,
                    published_at=document.published_at,
                    site_name=document.site_name,
                    status=SourceStatus.DUPLICATE.value,
                    error=(
                        f"Near-duplicate of source {duplicate_of} "
                        f"(similarity {duplicate_score:.2f}); not re-extracted."
                    ),
                    status_code=document.status_code,
                    extraction_provider=document.extraction_provider,
                    content_type=document.content_type,
                    text_hash=text_hash,
                    raw_hash=raw_hash,
                    byte_size=len(stored_text.encode("utf-8")),
                    redaction_count=redaction_count,
                    fetched_at=fetched_at,
                )
            )
            stats["sources_duplicate"] += 1
            stats["redactions"] += redaction_count
            stats["credentials_redacted"] += credentials_redacted
            logger.info(
                "Skipped claims for near-duplicate %s (duplicate of %s, similarity %.2f)",
                hit.url,
                duplicate_of,
                duplicate_score,
            )
            return

        self._storage.add_source(
            source_row(
                final_url=document.final_url,
                domain=registered_domain(document.final_url or hit.url),
                title=document.title,
                author=document.author,
                published_at=document.published_at,
                site_name=document.site_name,
                status=SourceStatus.EXTRACTED.value,
                status_code=document.status_code,
                extraction_provider=document.extraction_provider,
                content_type=document.content_type,
                text_hash=text_hash,
                raw_hash=raw_hash,
                byte_size=len(stored_text.encode("utf-8")),
                redaction_count=redaction_count,
                fetched_at=fetched_at,
            )
        )
        stats["sources_extracted"] += 1
        stats["redactions"] += redaction_count
        stats["credentials_redacted"] += credentials_redacted

        if document.extraction_provider == "tinyfetch":
            metadata = document.provider_metadata or {}
            latency_raw = metadata.get("latency_ms")
            latency_ms = (
                int(latency_raw)
                if isinstance(latency_raw, (int, float))
                and not isinstance(latency_raw, bool)
                else None
            )
            extraction_cost = compute_call_cost(
                self._pricing("tinyfetch"), ProviderKind.EXTRACTION, units=1.0
            )
            budget.record_cost(extraction_cost)
            self._log_call(
                session_id=session_id,
                provider="tinyfetch",
                kind=ProviderKind.EXTRACTION,
                status="ok",
                latency_ms=latency_ms,
                units=1.0,
                cost_usd=extraction_cost,
            )

        if scope is SensitiveScope.FULL:
            for detection in detections:
                self._store_sensitive_finding(session_id, source_id, detection)
                stats["sensitive_findings"] += 1

        await self._extract_claims(
            session_id=session_id,
            source_id=source_id,
            stored_text=stored_text,
            target=target,
            scope=scope,
            external_llm_sensitive=external_llm_sensitive,
            budget=budget,
            stats=stats,
        )
        if self._llm_provider is None:
            self._extract_deterministic_claims(
                session_id=session_id,
                source_id=source_id,
                stored_text=stored_text,
                target=target,
                stats=stats,
            )

        logger.info(
            "Extracted %s (%d chars, %d sensitive detections)",
            hit.url,
            len(stored_text),
            len(detections),
        )

    def _store_sensitive_finding(
        self, session_id: str, source_id: str, detection: Detection
    ) -> None:
        self._storage.add_finding(
            FindingRow(
                id=new_id("fnd"),
                session_id=session_id,
                source_id=source_id,
                category=FindingCategory.SENSITIVE_PERSONAL.value,
                sensitivity=Sensitivity.RESTRICTED.value,
                text=detection.value,
                evidence_quote=detection.value,
                evidence_span_start=detection.start,
                evidence_span_end=detection.end,
                confidence=1.0,
                verification_status=VerificationStatus.DIRECTLY_SUPPORTED.value,
                extraction_method="sensitive_detector",
            )
        )

    # -- run lifecycle ----------------------------------------------------------------
    def _extraction_provider_names(self) -> list[str]:
        """Providers that may be called during extraction in this run."""
        names: list[str] = []
        info_name = self._extractor.info.name
        if info_name == "tinyfetch":
            names.append(info_name)
        fallback_name = getattr(self._extractor, "fallback_provider_name", None)
        if isinstance(fallback_name, str) and fallback_name not in names:
            names.append(fallback_name)
        return names

    def _effective_cost_cap(self) -> tuple[float | None, list[str]]:
        per_run = self._config.budget.per_run_usd
        monthly = self._config.budget.monthly_usd
        warnings: list[str] = []
        effective = per_run
        if monthly is not None:
            month_spent = self._storage.monthly_cost_usd()
            remaining = max(0.0, monthly - month_spent)
            if remaining <= 0:
                warnings.append(
                    f"Monthly budget cap (${monthly:.2f}) is already exhausted for this "
                    f"UTC month (${month_spent:.2f} recorded); no further paid provider "
                    "calls will be scheduled."
                )
            effective = remaining if effective is None else min(effective, remaining)
        if effective is not None:
            effective = round(max(0.0, effective), 8)
            search_names: list[str] = [self._search.info.name]
            for fallback in self._fallback_search_providers:
                if fallback.info.name not in search_names:
                    search_names.append(fallback.info.name)
            for name in search_names:
                if not pricing_configured(self._pricing(name), ProviderKind.SEARCH):
                    warnings.append(
                        f"Cost cap is configured but pricing is not set for search "
                        f"provider '{name}'; its calls are recorded as cost-unknown and "
                        "cannot be stopped by the cap."
                    )
            for name in self._extraction_provider_names():
                if not pricing_configured(self._pricing(name), ProviderKind.EXTRACTION):
                    warning = (
                        f"Cost cap is configured but pricing is not set for extraction "
                        f"provider '{name}'; its calls are recorded as cost-unknown and "
                        "cannot be stopped by the cap."
                    )
                    if name == "tinyfetch":
                        warning += (
                            " If you are on TinyFish's free allowance, set "
                            "[providers.tinyfetch.pricing] per_call_usd = 0.0."
                        )
                    warnings.append(warning)
            if self._llm_provider is not None:
                llm_name = self._llm_provider.info.name
                if not pricing_configured(self._pricing(llm_name), ProviderKind.LLM):
                    warnings.append(
                        f"Cost cap is configured but pricing is not set for LLM provider "
                        f"'{llm_name}'; its calls are recorded as cost-unknown and cannot "
                        "be stopped by the cap."
                    )
        return effective, warnings

    def _record_fallback_failure(self, attempt: Any, *, session_id: str) -> None:
        """Log one failed fallback-extraction attempt as a provider_calls row."""
        self._log_call(
            session_id=session_id,
            provider=attempt.provider,
            kind=ProviderKind.EXTRACTION,
            status="failed",
            latency_ms=attempt.latency_ms,
            error=f"attempt {attempt.attempt}: {attempt.error}",
        )

    def _discover_and_store_leads(
        self,
        *,
        session_id: str,
        new_sources: Sequence[SourceRow],
        target: Target,
        scope: SensitiveScope,
        stats: dict[str, int],
        existing_lead_keys: set[tuple[str, str]],
        caps: LeadCaps,
    ) -> int:
        """Discover leads from freshly extracted sources; persist new ones as ``new``."""
        if caps.max_per_source <= 0:
            return 0
        extracted = [
            source
            for source in new_sources
            if source.status == SourceStatus.EXTRACTED.value
        ]
        if not extracted:
            return 0
        candidates: list[DiscoveredLead] = []
        for source in extracted:
            if not source.text_hash:
                continue
            try:
                stored_text = self._blobs.get_text(source.text_hash)
            except StorageError as exc:
                logger.warning("Could not read evidence text for lead discovery: %s", exc)
                continue
            candidates.extend(
                discover_leads_from_text(
                    stored_text,
                    source_id=source.id,
                    final_url=source.final_url or source.url,
                    target=target,
                    scope=scope,
                    caps=caps,
                )
            )
        source_ids = {source.id for source in extracted}
        findings = [
            finding
            for finding in self._storage.list_findings(session_id)
            if finding.source_id in source_ids
        ]
        candidates.extend(
            discover_org_leads(findings, target=target, source_ids=source_ids, caps=caps)
        )

        added = 0
        added_per_source: Counter[str] = Counter()
        for candidate in candidates:
            key = (candidate.kind, candidate.value_normalized)
            if key in existing_lead_keys:
                continue
            # Total per-source cap spans all kinds (including claim-organisation
            # leads appended after text leads).
            if added_per_source[candidate.source_id] >= caps.max_per_source:
                continue
            existing_lead_keys.add(key)
            added_per_source[candidate.source_id] += 1
            self._storage.add_lead(
                LeadRow(
                    id=new_id("led"),
                    session_id=session_id,
                    source_id=candidate.source_id,
                    kind=candidate.kind,
                    value_normalized=candidate.value_normalized,
                    value_display=candidate.value_display,
                    status=LeadStatus.NEW.value,
                )
            )
            added += 1
        stats["leads_discovered"] += added
        return added

    def _next_expansion_queries(
        self,
        *,
        session_id: str,
        target: Target,
        per_round_cap: int,
        round_number: int,
        seen_query_keys: set[str],
    ) -> list[PlannedQuery]:
        """Choose up to ``per_round_cap`` new queries from unused (``new``) leads."""
        next_queries: list[PlannedQuery] = []
        for lead in self._storage.list_leads(session_id):
            if len(next_queries) >= per_round_cap:
                break
            if lead.status != LeadStatus.NEW.value:
                continue
            query = expansion_query_for_lead(lead, target, round_number=round_number)
            if query is None:
                continue
            key = normalize_query_key(query.text)
            if key in seen_query_keys:
                continue
            seen_query_keys.add(key)
            next_queries.append(query)
        return next_queries

    async def run(self, request: SessionRequest) -> RunSummary:
        scope = resolve_sensitive_scope(
            request.purpose, request.relationship, request.sensitive_consent
        )
        external_llm_sensitive = resolve_external_llm_sensitive_consent(
            scope, request.external_llm_sensitive_consent
        )
        preset = self._config.research.depth_presets.get(request.depth.value)
        if preset is None:
            raise ConfigError(f"No depth preset configured for {request.depth.value!r}.")
        effective_cost_cap, cost_warnings = self._effective_cost_cap()
        budget = RunBudget.from_preset(preset, max_cost_usd=effective_cost_cap)
        session_id = new_id("ses")
        created_at = utcnow()
        search_provider_name = self._search.info.name
        llm_provider_name = (
            self._llm_provider.info.name if self._llm_provider is not None else None
        )
        planned = generate_queries(
            request.target,
            request.depth,
            sensitive_scope=scope,
            max_queries=preset.max_queries,
        )
        stats: dict[str, int] = {
            "queries_run": 0,
            "search_hits": 0,
            "pages_attempted": 0,
            "sources_extracted": 0,
            "sources_blocked_robots": 0,
            "sources_blocked_policy": 0,
            "sources_failed": 0,
            "sensitive_findings": 0,
            "redactions": 0,
            "claims_extracted": 0,
            "claims_rejected": 0,
            "llm_calls": 0,
            "llm_errors": 0,
            "llm_pages_skipped_egress": 0,
            "llm_skipped_budget": 0,
            "identity_links_proposed": 0,
            "single_source_claims": 0,
            "corroborated_claims": 0,
            "conflicting_claims": 0,
            "remediation_items_created": 0,
            "raw_snapshots_pruned": 0,
            "credentials_redacted": 0,
            "sources_duplicate": 0,
            "leads_discovered": 0,
            "leads_used": 0,
            "expansion_queries_run": 0,
            "expansion_rounds_run": 0,
        }
        hit_limit = False
        had_query_errors = False
        status = SessionStatus.COMPLETED
        error_message: str | None = None

        session_row = SessionRow(
            id=session_id,
            target_kind=request.target.kind.value,
            target_value=request.target.value,
            target_context=request.target.context,
            purpose=request.purpose.value,
            relationship=request.relationship.value,
            depth=request.depth.value,
            sensitive_consent=request.sensitive_consent,
            sensitive_scope=scope.value,
            jurisdiction=request.jurisdiction,
            search_provider=search_provider_name,
            llm_provider=llm_provider_name or request.llm_provider,
            status=SessionStatus.RUNNING.value,
            config_snapshot=self._config.model_dump(mode="json"),
            budget_snapshot=dict(budget.snapshot()),
            summary={},
            created_at=created_at,
            started_at=created_at,
        )
        self._storage.add_session(session_row)
        self._storage.add_consent(
            ConsentRow(
                id=new_id("con"),
                session_id=session_id,
                sensitive_discovery=request.sensitive_consent,
                scope=scope.value,
                external_llm_sensitive=external_llm_sensitive,
                jurisdiction=request.jurisdiction,
                policy_profile=POLICY_PROFILE,
            )
        )
        self._storage.add_audit_event(
            "session_started",
            session_id=session_id,
            details={
                "target_kind": request.target.kind.value,
                "purpose": request.purpose.value,
                "relationship": request.relationship.value,
                "depth": request.depth.value,
                "sensitive_consent": request.sensitive_consent,
                "sensitive_scope": scope.value,
                "policy_profile": POLICY_PROFILE,
                "search_provider": search_provider_name,
                "fallback_search_providers": [
                    p.info.name for p in self._fallback_search_providers
                ],
                "llm_provider": llm_provider_name,
                "external_llm_sensitive": external_llm_sensitive,
                "cost_cap_usd": effective_cost_cap,
            },
        )
        logger.info(
            "Session %s started (%s/%s, depth=%s, scope=%s, search=%s, llm=%s)",
            session_id,
            request.target.kind.value,
            request.purpose.value,
            request.depth.value,
            scope.value,
            search_provider_name,
            llm_provider_name or "none",
        )

        seen_canonical: set[str] = set()
        cost_limit_reached = False
        semaphore = asyncio.Semaphore(self._config.research.concurrency)
        duplicates = NearDuplicateIndex(
            threshold=self._config.research.near_duplicate_threshold,
            min_chars=self._config.research.near_duplicate_min_chars,
        )
        lead_caps_config = self._config.research.lead_caps
        lead_caps = LeadCaps(
            max_per_source=lead_caps_config.max_per_source,
            domain=lead_caps_config.domain,
            handle=lead_caps_config.handle,
            organisation=lead_caps_config.organisation,
            email=lead_caps_config.email,
            phone=lead_caps_config.phone,
        )
        content_lock = asyncio.Lock()
        set_attempt_sink = getattr(self._extractor, "set_attempt_sink", None)
        if callable(set_attempt_sink):
            set_attempt_sink(
                partial(self._record_fallback_failure, session_id=session_id)
            )
        try:
            round_queries: list[PlannedQuery] = list(planned)
            seen_query_keys: set[str] = {
                normalize_query_key(query.text) for query in planned
            }
            processed_source_ids: set[str] = set()
            existing_lead_keys: set[tuple[str, str]] = {
                (lead.kind, lead.value_normalized)
                for lead in self._storage.list_leads(session_id)
            }
            expansion_rounds_run = 0
            round_number = 0
            stop_expansion = False
            while True:
                for planned_query in round_queries:
                    if budget.cost_cap_reached:
                        cost_limit_reached = True
                        hit_limit = True
                        stop_expansion = True
                        break
                    if not budget.can_query():
                        hit_limit = True
                        stop_expansion = True
                        break
                    budget.consume_query()
                    stats["queries_run"] += 1
                    if planned_query.expansion_round > 0:
                        stats["expansion_queries_run"] += 1
                    if planned_query.lead_id is not None:
                        self._storage.update_lead(
                            planned_query.lead_id, status=LeadStatus.USED.value
                        )
                        stats["leads_used"] += 1
                    query_id = new_id("qry")
                    self._storage.add_query(
                        QueryRow(
                            id=query_id,
                            session_id=session_id,
                            query_text=planned_query.text,
                            family=planned_query.family,
                            status=QueryStatus.PENDING.value,
                            provider=search_provider_name,
                        )
                    )
                    try:
                        response, search_latency_ms, used_provider = (
                            await self._search_with_fallback(
                                session_id=session_id,
                                query=planned_query.text,
                                max_results=preset.max_results_per_query,
                            )
                        )
                    except ProviderError as exc:
                        had_query_errors = True
                        self._storage.update_query(
                            query_id,
                            status=QueryStatus.FAILED.value,
                            error=str(exc),
                            finished_at=utcnow(),
                        )
                        logger.warning("Search query failed: %s", exc)
                        if isinstance(exc, (ProviderAuthError, ProviderQuotaError)):
                            status = SessionStatus.FAILED
                            error_message = str(exc)
                            stop_expansion = True
                            break
                        continue

                    hits = list(response.hits[: preset.max_results_per_query])
                    search_cost = compute_call_cost(
                        self._pricing(used_provider),
                        ProviderKind.SEARCH,
                        units=float(len(hits)),
                    )
                    budget.record_cost(search_cost)
                    self._log_call(
                        session_id=session_id,
                        provider=used_provider,
                        kind=ProviderKind.SEARCH,
                        status="ok",
                        latency_ms=search_latency_ms,
                        units=float(len(hits)),
                        cost_usd=search_cost,
                    )
                    self._storage.update_query(
                        query_id,
                        status=QueryStatus.DONE.value,
                        result_count=len(hits),
                        provider=used_provider,
                        finished_at=utcnow(),
                    )
                    stats["search_hits"] += len(hits)

                    tasks: list[asyncio.Task[None]] = []
                    page_budget_exhausted = False
                    for hit in hits:
                        canonical_url = canonicalize_url(hit.url)
                        if not canonical_url or canonical_url in seen_canonical:
                            continue
                        seen_canonical.add(canonical_url)
                        if not budget.can_fetch_page():
                            hit_limit = True
                            page_budget_exhausted = True
                            break
                        budget.consume_page()
                        stats["pages_attempted"] += 1
                        tasks.append(
                            asyncio.create_task(
                                self._run_page_task(
                                    semaphore=semaphore,
                                    session_id=session_id,
                                    hit=hit,
                                    canonical_url=canonical_url,
                                    target=request.target,
                                    scope=scope,
                                    external_llm_sensitive=external_llm_sensitive,
                                    budget=budget,
                                    stats=stats,
                                    duplicates=duplicates,
                                    content_lock=content_lock,
                                )
                            )
                        )
                    if tasks:
                        outcomes = await asyncio.gather(*tasks, return_exceptions=True)
                        for outcome in outcomes:
                            if isinstance(outcome, BaseException):
                                raise outcome
                    if page_budget_exhausted:
                        hit_limit = True
                        stop_expansion = True
                        break

                if stop_expansion or status is SessionStatus.FAILED:
                    break
                per_round_cap = self._config.research.max_expansion_queries_per_round
                if per_round_cap <= 0 or budget.max_expansion_rounds <= 0:
                    break
                all_sources = self._storage.list_sources(session_id)
                new_sources = [
                    source
                    for source in all_sources
                    if source.id not in processed_source_ids
                ]
                processed_source_ids.update(source.id for source in all_sources)
                new_leads = self._discover_and_store_leads(
                    session_id=session_id,
                    new_sources=new_sources,
                    target=request.target,
                    scope=scope,
                    stats=stats,
                    existing_lead_keys=existing_lead_keys,
                    caps=lead_caps,
                )
                if round_number >= budget.max_expansion_rounds:
                    # Leads from the final allowed round are recorded but not expanded.
                    break
                next_round = round_number + 1
                next_queries = self._next_expansion_queries(
                    session_id=session_id,
                    target=request.target,
                    per_round_cap=per_round_cap,
                    round_number=next_round,
                    seen_query_keys=seen_query_keys,
                )
                if not next_queries:
                    break
                if budget.cost_cap_reached:
                    cost_limit_reached = True
                    hit_limit = True
                    break
                if not budget.can_query():
                    hit_limit = True
                    break
                self._storage.add_audit_event(
                    "lead_expansion_round",
                    session_id=session_id,
                    details={
                        "round": next_round,
                        "new_leads": new_leads,
                        "queries": len(next_queries),
                        "max_expansion_rounds": budget.max_expansion_rounds,
                        "per_round_cap": per_round_cap,
                    },
                )
                round_number = next_round
                expansion_rounds_run += 1
                round_queries = next_queries
            stats["expansion_rounds_run"] = expansion_rounds_run

            # Propose identity links between extracted sources. These are
            # persisted as "proposed" only; nothing is auto-confirmed/merged.
            extracted_sources = [
                source
                for source in self._storage.list_sources(session_id)
                if source.status == SourceStatus.EXTRACTED.value
            ]
            proposals = propose_identity_links(
                extracted_sources, request.target, self._config.identity
            )
            for proposal in proposals:
                self._storage.add_identity_link(
                    IdentityLinkRow(
                        id=new_id("lnk"),
                        session_id=session_id,
                        left_source_id=proposal.left_source_id,
                        right_source_id=proposal.right_source_id,
                        score=proposal.score,
                        level=proposal.level.value,
                        signals=[signal.as_dict() for signal in proposal.signals],
                        status=IdentityLinkStatus.PROPOSED.value,
                    )
                )
            stats["identity_links_proposed"] = len(proposals)

            # Cross-source claim verification: single_source / corroborated /
            # conflicting. Sensitive detector findings keep directly_supported.
            all_findings = self._storage.list_findings(session_id)
            claim_statuses = assess_claim_statuses(all_findings, extracted_sources)
            for finding in all_findings:
                new_status = claim_statuses.get(finding.id)
                if new_status is None:
                    continue
                stats[f"{new_status}_claims"] += 1
                if finding.verification_status != new_status:
                    self._storage.update_finding(
                        finding.id, verification_status=new_status
                    )

            # Privacy-exposure remediation items (sensitive findings only).
            if scope is SensitiveScope.FULL:
                created_items = generate_remediation_items(self._storage, session_id)
                stats["remediation_items_created"] = len(created_items)

            # Retention: drop raw-snapshot blobs past reporting.snapshot_ttl_days.
            prune_result = prune_expired_raw_snapshots(
                self._storage,
                self._blobs,
                self._config.reporting.snapshot_ttl_days,
            )
            stats["raw_snapshots_pruned"] = prune_result.removed_blobs
            if stats["credentials_redacted"] > 0:
                # Content-free audit note: only the count is recorded, never values.
                self._storage.add_audit_event(
                    "credentials_redacted",
                    session_id=session_id,
                    details={
                        "spans_redacted": stats["credentials_redacted"],
                        "values_stored": False,
                    },
                )

            cost_limit_reached = cost_limit_reached or budget.cost_cap_reached
            if status is SessionStatus.COMPLETED and (hit_limit or had_query_errors):
                status = SessionStatus.PARTIAL
        except Exception as exc:
            logger.exception("Session %s failed unexpectedly", session_id)
            finished_at = utcnow()
            self._storage.update_session(
                session_id,
                status=SessionStatus.FAILED.value,
                finished_at=finished_at,
                error=f"{type(exc).__name__}: {exc}",
                budget_snapshot=dict(budget.snapshot()),
            )
            self._storage.add_audit_event(
                "session_failed",
                session_id=session_id,
                details={"error_type": type(exc).__name__},
            )
            raise
        finally:
            if callable(set_attempt_sink):
                set_attempt_sink(None)

        finished_at = utcnow()
        summary = RunSummary(
            session_id=session_id,
            status=status,
            queries_planned=len(planned),
            queries_run=stats["queries_run"],
            search_hits=stats["search_hits"],
            pages_attempted=stats["pages_attempted"],
            sources_extracted=stats["sources_extracted"],
            sources_blocked_robots=stats["sources_blocked_robots"],
            sources_blocked_policy=stats["sources_blocked_policy"],
            sources_failed=stats["sources_failed"],
            sensitive_findings=stats["sensitive_findings"],
            redactions=stats["redactions"],
            claims_extracted=stats["claims_extracted"],
            claims_rejected=stats["claims_rejected"],
            llm_calls=stats["llm_calls"],
            llm_errors=stats["llm_errors"],
            llm_pages_skipped_egress=stats["llm_pages_skipped_egress"],
            llm_skipped_budget=stats["llm_skipped_budget"],
            cost_usd=budget.spent_usd,
            max_cost_usd=budget.max_cost_usd,
            cost_unknown_calls=budget.cost_unknown_calls,
            cost_limit_reached=cost_limit_reached,
            cost_warnings=tuple(cost_warnings),
            identity_links_proposed=stats["identity_links_proposed"],
            single_source_claims=stats["single_source_claims"],
            corroborated_claims=stats["corroborated_claims"],
            conflicting_claims=stats["conflicting_claims"],
            remediation_items_created=stats["remediation_items_created"],
            raw_snapshots_pruned=stats["raw_snapshots_pruned"],
            credentials_redacted=stats["credentials_redacted"],
            sources_duplicate=stats["sources_duplicate"],
            leads_discovered=stats["leads_discovered"],
            leads_used=stats["leads_used"],
            expansion_queries_run=stats["expansion_queries_run"],
            expansion_rounds_run=stats["expansion_rounds_run"],
            hit_limit=hit_limit,
            error=error_message,
        )
        summary_dict = asdict(summary)
        summary_dict["status"] = status.value
        summary_dict["budget"] = budget.snapshot()
        summary_dict["policy_profile"] = POLICY_PROFILE
        summary_dict["cost_warnings"] = list(cost_warnings)
        self._storage.update_session(
            session_id,
            status=status.value,
            finished_at=finished_at,
            error=error_message,
            summary=summary_dict,
            budget_snapshot=dict(budget.snapshot()),
        )
        self._storage.add_audit_event(
            "session_finished",
            session_id=session_id,
            details={
                "status": status.value,
                "queries_run": stats["queries_run"],
                "sources_extracted": stats["sources_extracted"],
                "sensitive_findings": stats["sensitive_findings"],
                "redactions": stats["redactions"],
                "claims_extracted": stats["claims_extracted"],
                "claims_rejected": stats["claims_rejected"],
                "llm_calls": stats["llm_calls"],
                "llm_errors": stats["llm_errors"],
                "cost_usd": budget.spent_usd,
                "cost_limit_reached": cost_limit_reached,
                "identity_links_proposed": stats["identity_links_proposed"],
                "corroborated_claims": stats["corroborated_claims"],
                "conflicting_claims": stats["conflicting_claims"],
                "remediation_items_created": stats["remediation_items_created"],
                "raw_snapshots_pruned": stats["raw_snapshots_pruned"],
                "credentials_redacted": stats["credentials_redacted"],
                "sources_duplicate": stats["sources_duplicate"],
                "leads_discovered": stats["leads_discovered"],
                "leads_used": stats["leads_used"],
                "expansion_queries_run": stats["expansion_queries_run"],
                "expansion_rounds_run": stats["expansion_rounds_run"],
                "hit_limit": hit_limit,
            },
        )
        logger.info(
            "Session %s finished: %s (%d queries, %d sources extracted, cost $%.6f)",
            session_id,
            status.value,
            stats["queries_run"],
            stats["sources_extracted"],
            budget.spent_usd,
        )
        return summary
