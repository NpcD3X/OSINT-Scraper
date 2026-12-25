# SPDX-License-Identifier: AGPL-3.0-only
"""Built-in provider registry and factory helpers."""

from __future__ import annotations

from dataclasses import dataclass

from osint_scraper.config.settings import AppConfig
from osint_scraper.domain.enums import ProviderKind
from osint_scraper.providers.base import (
    ExtractionProvider,
    LLMProvider,
    ProviderInfo,
    SearchProvider,
)
from osint_scraper.providers.errors import (
    ProviderNotConfiguredError,
    ProviderUnsupportedError,
)
from osint_scraper.providers.extract.http import DirectHttpExtractor
from osint_scraper.providers.extract.tinyfish import TinyFishExtractor
from osint_scraper.providers.llm.ollama import OllamaProvider
from osint_scraper.providers.llm.openrouter import OpenRouterProvider
from osint_scraper.providers.search.tavily import TavilySearchProvider
from osint_scraper.providers.search.tinysearch import TinySearchProvider
from osint_scraper.security.secrets import SecretStore


def provider_infos() -> list[ProviderInfo]:
    """Publicly listed providers, in display order."""
    # TinySearch is listed before Tavily so the default "first ready search
    # provider" prefers TinyFish when both keys are configured (TinyFish's free
    # allowance is much larger; Tavily can still be used explicitly or as
    # research.search_fallback).
    return [
        TinySearchProvider.info,
        TavilySearchProvider.info,
        DirectHttpExtractor.info,
        TinyFishExtractor.info,
        OpenRouterProvider.info,
        OllamaProvider.info,
    ]


def get_provider_info(name: str) -> ProviderInfo | None:
    for info in provider_infos():
        if info.name == name:
            return info
    return None


@dataclass(frozen=True)
class ProviderStatus:
    info: ProviderInfo
    status: str  # ready | disabled | missing_key | missing_model
    detail: str
    key_source: str | None = None


def provider_status(
    info: ProviderInfo,
    config: AppConfig,
    secrets: SecretStore,
) -> ProviderStatus:
    settings = config.providers.get(info.name)
    if settings is None or not settings.enabled:
        return ProviderStatus(info=info, status="disabled", detail="disabled in config")
    key_source = secrets.source(info.name) if info.requires_api_key else None
    if info.requires_api_key and not secrets.get(info.name):
        names = " or ".join(info.env_vars) if info.env_vars else "its environment variable"
        return ProviderStatus(
            info=info,
            status="missing_key",
            detail=f"no API key (set {names} or use `providers set-key {info.name}`)",
        )
    if info.requires_model and not settings.model:
        detail = f"no model configured (use `providers set-model {info.name} <model>`)"
        return ProviderStatus(
            info=info,
            status="missing_model",
            detail=detail,
            key_source=key_source,
        )
    detail = "ready"
    if info.requires_model and settings.model:
        detail = f"ready (model: {settings.model})"
    if key_source:
        detail = f"{detail}; key from {key_source}"
    return ProviderStatus(info=info, status="ready", detail=detail, key_source=key_source)


def build_search_provider(
    name: str, config: AppConfig, secrets: SecretStore
) -> SearchProvider:
    info = get_provider_info(name)
    if info is None:
        raise ProviderNotConfiguredError(f"Unknown provider: {name!r}")
    if info.kind is not ProviderKind.SEARCH:
        raise ProviderUnsupportedError(f"Provider {name!r} is not a search provider.")
    settings = config.providers.get(name)
    if settings is None or not settings.enabled:
        raise ProviderNotConfiguredError(f"Provider {name!r} is disabled.")
    if name == "tavily":
        api_key = secrets.get("tavily")
        if not api_key:
            names = " or ".join(TavilySearchProvider.info.env_vars)
            raise ProviderNotConfiguredError(
                f"Tavily API key is not configured. Set {names} or run "
                "`osint-scraper providers set-key tavily`."
            )
        options = settings.options
        timeout = float(options.get("timeout_seconds", 30.0))
        return TavilySearchProvider(
            api_key,
            base_url=settings.base_url,
            timeout_seconds=timeout,
        )
    if name == "tinysearch":
        api_key = secrets.get("tinysearch")
        if not api_key:
            names = " or ".join(TinySearchProvider.info.env_vars)
            raise ProviderNotConfiguredError(
                f"TinyFish API key is not configured. Set {names} or run "
                "`osint-scraper providers set-key tinysearch`."
            )
        options = settings.options
        timeout = float(options.get("timeout_seconds", 30.0))
        return TinySearchProvider(
            api_key,
            base_url=settings.base_url,
            timeout_seconds=timeout,
        )
    raise ProviderUnsupportedError(f"No search adapter is implemented for {name!r} yet.")


def build_extraction_provider(
    name: str, config: AppConfig, secrets: SecretStore
) -> ExtractionProvider:
    info = get_provider_info(name)
    if info is None:
        raise ProviderNotConfiguredError(f"Unknown provider: {name!r}")
    if info.kind is not ProviderKind.EXTRACTION:
        raise ProviderUnsupportedError(f"Provider {name!r} is not an extraction provider.")
    settings = config.providers.get(name)
    if settings is None or not settings.enabled:
        raise ProviderNotConfiguredError(f"Provider {name!r} is disabled.")
    if name == "http":
        return DirectHttpExtractor(config.research.http)
    if name == "tinyfetch":
        api_key = secrets.get("tinyfetch")
        if not api_key:
            names = " or ".join(TinyFishExtractor.info.env_vars)
            raise ProviderNotConfiguredError(
                f"TinyFish API key is not configured. Set {names} or run "
                "`osint-scraper providers set-key tinyfetch`."
            )
        options = settings.options
        timeout = float(options.get("timeout_seconds", 150.0))
        raw_timeout = options.get("per_url_timeout_ms")
        per_url_timeout = int(raw_timeout) if raw_timeout is not None else None
        return TinyFishExtractor(
            api_key,
            base_url=settings.base_url,
            timeout_seconds=timeout,
            per_url_timeout_ms=per_url_timeout,
        )
    raise ProviderUnsupportedError(f"No extraction adapter is implemented for {name!r} yet.")


def build_llm_provider(name: str, config: AppConfig, secrets: SecretStore) -> LLMProvider:
    info = get_provider_info(name)
    if info is None:
        raise ProviderNotConfiguredError(f"Unknown provider: {name!r}")
    if info.kind is not ProviderKind.LLM:
        raise ProviderUnsupportedError(f"Provider {name!r} is not an LLM provider.")
    settings = config.providers.get(name)
    if settings is None or not settings.enabled:
        raise ProviderNotConfiguredError(f"Provider {name!r} is disabled.")
    if name == "openrouter":
        api_key = secrets.get("openrouter")
        if not api_key:
            names = " or ".join(OpenRouterProvider.info.env_vars)
            raise ProviderNotConfiguredError(
                f"OpenRouter API key is not configured. Set {names} or run "
                "`osint-scraper providers set-key openrouter`."
            )
        return OpenRouterProvider(
            api_key,
            default_model=settings.model,
            base_url=settings.base_url,
        )
    if name == "ollama":
        return OllamaProvider(
            default_model=settings.model,
            base_url=settings.base_url,
        )
    raise ProviderUnsupportedError(f"No LLM adapter is implemented for {name!r} yet.")
