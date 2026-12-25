# SPDX-License-Identifier: AGPL-3.0-only
"""API-key storage: environment variables first, then the OS keyring.

Keys are never written to config.toml, the database, logs or reports.

Some headless Linux sessions expose a DBus address without a running or
unlocked Secret Service. A synchronous keyring call there can block forever,
so keyring calls are run in a short-lived daemon thread with a timeout. Reads
time out quickly; the store then behaves as if no keyring key exists and the
user is pointed at environment variables.
"""

from __future__ import annotations

import os
import queue
import threading
from collections.abc import Callable, Mapping
from typing import Any, TypeVar

import keyring
from keyring.errors import PasswordDeleteError

from osint_scraper.errors import SecretStoreError

SERVICE_NAME = "osint-scraper"
T = TypeVar("T")

_ENV_VARS: dict[str, tuple[str, ...]] = {
    "tavily": ("OSINT_SCRAPER_TAVILY_API_KEY", "TAVILY_API_KEY"),
    "tinyfish": ("OSINT_SCRAPER_TINYFISH_API_KEY", "TINYFISH_API_KEY"),
    "tinysearch": (
        "OSINT_SCRAPER_TINYFISH_API_KEY",
        "TINYFISH_API_KEY",
        "OSINT_SCRAPER_TINYSEARCH_API_KEY",
    ),
    "tinyfetch": (
        "OSINT_SCRAPER_TINYFISH_API_KEY",
        "TINYFISH_API_KEY",
        "OSINT_SCRAPER_TINYFETCH_API_KEY",
    ),
    "openrouter": ("OSINT_SCRAPER_OPENROUTER_API_KEY", "OPENROUTER_API_KEY"),
}
# TinySearch and TinyFetch are two TinyFish products sharing one API key.
_KEYRING_ALIASES: dict[str, str] = {"tinysearch": "tinyfish", "tinyfetch": "tinyfish"}


def _keyring_account(provider: str) -> str:
    return _KEYRING_ALIASES.get(provider, provider)


def env_var_names(provider: str) -> tuple[str, ...]:
    """Environment variables consulted for a provider key, in order."""
    return _ENV_VARS.get(provider, (f"OSINT_SCRAPER_{provider.upper()}_API_KEY",))


class SecretStore:
    """Resolve provider API keys without exposing them to callers' config."""

    def __init__(
        self,
        environ: Mapping[str, str] | None = None,
        *,
        service_name: str = SERVICE_NAME,
        use_keyring: bool = True,
        read_timeout_seconds: float = 0.75,
        write_timeout_seconds: float = 10.0,
    ) -> None:
        self._environ = environ if environ is not None else os.environ
        self._service_name = service_name
        self._use_keyring = use_keyring
        self._read_timeout = read_timeout_seconds
        self._write_timeout = write_timeout_seconds
        self._keyring_usable = True

    # -- environment ---------------------------------------------------------
    def get_env(self, provider: str) -> str | None:
        """Return the key from the environment only (no keyring access)."""
        for name in env_var_names(provider):
            value = self._environ.get(name)
            if value and value.strip():
                return value.strip()
        return None

    # -- keyring -------------------------------------------------------------
    def _call_keyring(self, func: Callable[..., T], *args: Any, timeout: float) -> tuple[bool, T | None]:
        """Run a keyring call in a daemon thread, returning (completed, value).

        ``completed`` is False on timeout; callers turn that into "no key" or a
        clear error. Exceptions from the keyring backend also yield (False, None).
        """
        results: queue.Queue[tuple[bool, Any]] = queue.Queue(maxsize=1)

        def runner() -> None:
            try:
                results.put((True, func(*args)))
            except BaseException as exc:
                results.put((False, exc))

        thread = threading.Thread(target=runner, name="osint-keyring", daemon=True)
        thread.start()
        try:
            ok, value = results.get(timeout=timeout)
        except queue.Empty:
            return False, None
        if not ok:
            return False, None
        return True, value

    def _keyring_get(self, provider: str) -> str | None:
        if not self._use_keyring or not self._keyring_usable:
            return None
        completed, value = self._call_keyring(
            keyring.get_password,
            self._service_name,
            _keyring_account(provider),
            timeout=self._read_timeout,
        )
        if not completed:
            self._keyring_usable = False
            return None
        return value.strip() if isinstance(value, str) and value.strip() else None

    # -- public API ------------------------------------------------------------
    def get(self, provider: str) -> str | None:
        """Return a key from env or keyring, or ``None`` if not configured."""
        env_value = self.get_env(provider)
        if env_value:
            return env_value
        return self._keyring_get(provider)

    def source(self, provider: str) -> str | None:
        """Describe where a key comes from (never the key itself)."""
        for name in env_var_names(provider):
            value = self._environ.get(name)
            if value and value.strip():
                return f"env:{name}"
        if self._keyring_get(provider):
            return "keyring"
        return None

    def set(self, provider: str, value: str) -> None:
        """Store a key in the OS keyring."""
        cleaned = value.strip()
        if not cleaned:
            raise SecretStoreError("API key must not be empty.")
        if not self._use_keyring:
            raise SecretStoreError("Keyring storage is disabled in this configuration.")
        completed, _ = self._call_keyring(
            keyring.set_password,
            self._service_name,
            _keyring_account(provider),
            cleaned,
            timeout=self._write_timeout,
        )
        if not completed:
            self._keyring_usable = False
            hint = env_var_names(provider)[0]
            raise SecretStoreError(
                "Could not store the key in the system keyring (no response or backend "
                f"failure). Set the {hint} environment variable instead."
            )
        self._keyring_usable = True

    def delete(self, provider: str) -> bool:
        if not self._use_keyring:
            return False

        def _delete() -> bool:
            try:
                keyring.delete_password(self._service_name, _keyring_account(provider))
                return True
            except PasswordDeleteError:
                return False

        completed, deleted = self._call_keyring(_delete, timeout=self._write_timeout)
        return bool(completed and deleted)

    def env_names(self, provider: str) -> tuple[str, ...]:
        return env_var_names(provider)
