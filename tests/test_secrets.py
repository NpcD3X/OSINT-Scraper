# SPDX-License-Identifier: AGPL-3.0-only
from __future__ import annotations

import logging
import stat
import time

import keyring
import pytest

from osint_scraper.config.paths import AppPaths
from osint_scraper.errors import SecretStoreError
from osint_scraper.security.logging import setup_logging
from osint_scraper.security.redaction import RedactingFilter, SecretRedactor
from osint_scraper.security.secrets import SecretStore, env_var_names


def test_env_var_names() -> None:
    assert env_var_names("tavily") == ("OSINT_SCRAPER_TAVILY_API_KEY", "TAVILY_API_KEY")
    assert env_var_names("custom") == ("OSINT_SCRAPER_CUSTOM_API_KEY",)
    assert env_var_names("tinysearch")[0] == "OSINT_SCRAPER_TINYFISH_API_KEY"
    assert "TINYFISH_API_KEY" in env_var_names("tinysearch")
    assert env_var_names("tinyfetch")[0] == "OSINT_SCRAPER_TINYFISH_API_KEY"
    assert "TINYFISH_API_KEY" in env_var_names("tinyfetch")


def test_tinyfish_key_shared_between_search_and_fetch(monkeypatch: pytest.MonkeyPatch) -> None:
    env_store = SecretStore(environ={"TINYFISH_API_KEY": "tf-shared"}, use_keyring=False)
    assert env_store.get("tinysearch") == "tf-shared"
    assert env_store.get("tinyfetch") == "tf-shared"

    stored: dict[tuple[str, str], str] = {}

    def fake_set(service: str, user: str, value: str) -> None:
        stored[(service, user)] = value

    def fake_get(service: str, user: str) -> str | None:
        return stored.get((service, user))

    monkeypatch.setattr(keyring, "set_password", fake_set)
    monkeypatch.setattr(keyring, "get_password", fake_get)
    store = SecretStore(environ={})
    store.set("tinysearch", "tf-keyring-key")
    assert stored == {("osint-scraper", "tinyfish"): "tf-keyring-key"}
    assert store.get("tinyfetch") == "tf-keyring-key"
    assert store.source("tinysearch") == "keyring"


def test_env_precedence_and_source(monkeypatch: pytest.MonkeyPatch) -> None:
    store = SecretStore(
        environ={
            "OSINT_SCRAPER_TAVILY_API_KEY": "  env-preferred  ",
            "TAVILY_API_KEY": "env-second",
        },
        use_keyring=False,
    )
    assert store.get("tavily") == "env-preferred"
    assert store.source("tavily") == "env:OSINT_SCRAPER_TAVILY_API_KEY"
    assert store.get("openrouter") is None
    assert store.source("openrouter") is None


def test_keyring_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(keyring, "get_password", lambda service, user: "from-keyring")
    store = SecretStore(environ={})
    assert store.get("tavily") == "from-keyring"
    assert store.source("tavily") == "keyring"


def test_keyring_read_timeout_marks_unavailable(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = {"n": 0}

    def slow_get(service: str, user: str) -> str:
        calls["n"] += 1
        time.sleep(0.3)
        return "late"

    monkeypatch.setattr(keyring, "get_password", slow_get)
    store = SecretStore(environ={}, read_timeout_seconds=0.05)
    started = time.monotonic()
    assert store.get("tavily") is None
    elapsed = time.monotonic() - started
    assert elapsed < 0.25
    # The store remembers the backend is not usable and does not probe again.
    assert store.get("tavily") is None
    assert calls["n"] == 1


def test_keyring_set_and_delete(monkeypatch: pytest.MonkeyPatch) -> None:
    from keyring.errors import PasswordDeleteError

    stored: dict[tuple[str, str], str] = {}

    def fake_set(service: str, user: str, value: str) -> None:
        stored[(service, user)] = value

    def fake_delete(service: str, user: str) -> None:
        if (service, user) not in stored:
            raise PasswordDeleteError("missing")
        stored.pop((service, user), None)

    monkeypatch.setattr(keyring, "set_password", fake_set)
    monkeypatch.setattr(keyring, "get_password", lambda service, user: stored.get((service, user)))
    monkeypatch.setattr(keyring, "delete_password", fake_delete)
    store = SecretStore(environ={})
    store.set("tavily", "  super-secret  ")
    assert stored[("osint-scraper", "tavily")] == "super-secret"
    assert store.get("tavily") == "super-secret"
    assert store.delete("tavily") is True
    assert stored == {}
    assert store.delete("tavily") is False


def test_keyring_delete_missing(monkeypatch: pytest.MonkeyPatch) -> None:
    from keyring.errors import PasswordDeleteError

    def fake_delete(service: str, user: str) -> None:
        raise PasswordDeleteError("missing")

    monkeypatch.setattr(keyring, "delete_password", fake_delete)
    store = SecretStore(environ={})
    assert store.delete("tavily") is False


def test_keyring_set_timeout_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    def slow_set(service: str, user: str, value: str) -> None:
        time.sleep(0.3)

    monkeypatch.setattr(keyring, "set_password", slow_set)
    store = SecretStore(environ={}, write_timeout_seconds=0.05)
    with pytest.raises(SecretStoreError) as excinfo:
        store.set("tavily", "secret-value")
    assert "TAVILY_API_KEY" in str(excinfo.value)
    assert "secret-value" not in str(excinfo.value)


def test_set_empty_or_disabled() -> None:
    store = SecretStore(environ={}, use_keyring=False)
    with pytest.raises(SecretStoreError):
        store.set("tavily", "   ")
    with pytest.raises(SecretStoreError):
        store.set("tavily", "value")
    assert store.delete("tavily") is False


def test_redactor_values_patterns_and_filter() -> None:
    redactor = SecretRedactor(["my-service-secret-value"])
    text = (
        "value=my-service-secret-value Bearer abcdefghijklmnop "
        "sk-1234567890abcdef tvly-abcdef123456 api_key=abcd1234efgh"
    )
    redacted = redactor.redact(text)
    for leaked in (
        "my-service-secret-value",
        "abcdefghijklmnop",
        "sk-1234567890abcdef",
        "tvly-abcdef123456",
        "abcd1234efgh",
    ):
        assert leaked not in redacted
    assert "[REDACTED]" in redacted

    record = logging.LogRecord(
        "test", logging.INFO, __file__, 1, "token=%s", ("my-service-secret-value",), None
    )
    assert RedactingFilter(redactor).filter(record) is True
    assert "my-service-secret-value" not in record.getMessage()


def test_logging_writes_redacted_private_file(paths: AppPaths) -> None:
    secret = "tvly-supersecretkey123"
    logger = setup_logging(paths, SecretRedactor([secret]))
    logger.info("provider key is %s and header Bearer %s", secret, secret)
    for handler in logger.handlers:
        handler.flush()
    content = paths.log_file.read_text(encoding="utf-8")
    assert secret not in content
    assert "[REDACTED]" in content
    assert stat.S_IMODE(paths.log_file.stat().st_mode) == 0o600
