# SPDX-License-Identifier: AGPL-3.0-only
"""Near-duplicate text detection with a 64-bit SimHash fingerprint.

Used after extraction to skip claim extraction (and duplicate sensitive findings)
for pages whose readable text is very similar to an earlier source in the same
session, e.g. syndicated copies, print versions or pages differing only in
navigation/boilerplate. The fingerprint is content-derived with BLAKE2b so it is
stable across processes.
"""

from __future__ import annotations

import hashlib
import re
from collections import Counter

_TOKEN_RE = re.compile(r"[a-z0-9]{2,}")
_BITS = 64


def _tokens(text: str) -> list[str]:
    return _TOKEN_RE.findall(text.casefold())


def simhash64(text: str) -> int:
    """Return a 64-bit SimHash fingerprint of the token frequency vector."""
    counts = Counter(_tokens(text))
    if not counts:
        return 0
    vector = [0] * _BITS
    for token, count in counts.items():
        digest = hashlib.blake2b(token.encode("utf-8"), digest_size=8).digest()
        value = int.from_bytes(digest, "big")
        for bit in range(_BITS):
            if (value >> bit) & 1:
                vector[bit] += count
            else:
                vector[bit] -= count
    fingerprint = 0
    for bit, weight in enumerate(vector):
        if weight > 0:
            fingerprint |= 1 << bit
    return fingerprint


def hamming_distance(left: int, right: int) -> int:
    return (left ^ right).bit_count()


def similarity(left: object, right: object) -> float:
    """Similarity in [0, 1] between two text strings (or two fingerprints)."""
    if isinstance(left, str) and isinstance(right, str):
        return similarity(simhash64(left), simhash64(right))
    if isinstance(left, int) and isinstance(right, int):
        return 1.0 - hamming_distance(left, right) / _BITS
    raise TypeError("similarity expects two strings or two integer fingerprints")


class NearDuplicateIndex:
    """Track extracted documents and find a near-duplicate of a new document."""

    def __init__(self, *, threshold: float, min_chars: int) -> None:
        self._threshold = threshold
        self._min_chars = max(0, min_chars)
        self._entries: list[tuple[str, int]] = []

    @property
    def enabled(self) -> bool:
        return self._threshold > 0

    def check_and_reserve(self, text: str, source_id: str) -> tuple[str | None, float]:
        """Return ``(duplicate_of_source_id, similarity)`` for a new document.

        A non-duplicate document is added to the index immediately under
        ``source_id`` so later concurrent/sequential pages can match it. Callers
        must serialize calls (the engine holds a per-run asyncio lock).
        """
        if not self.enabled or len(text.strip()) < self._min_chars:
            return None, 0.0
        fingerprint = simhash64(text)
        best_id: str | None = None
        best_score = 0.0
        for existing_id, existing in self._entries:
            score = similarity(fingerprint, existing)
            if score > best_score:
                best_score = score
                best_id = existing_id
        if best_id is not None and best_score >= self._threshold:
            return best_id, best_score
        self._entries.append((source_id, fingerprint))
        return None, best_score
