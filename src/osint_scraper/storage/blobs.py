# SPDX-License-Identifier: AGPL-3.0-only
"""Content-addressed, compressed evidence blob store."""

from __future__ import annotations

import contextlib
import gzip
import hashlib
import os
import re
import tempfile
from pathlib import Path

from osint_scraper.errors import StorageError

_DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")


class BlobStore:
    """Store immutable text blobs addressed by the SHA-256 of their UTF-8 bytes.

    Data is compressed with gzip and written atomically with 0600 permissions.
    """

    def __init__(self, root: Path) -> None:
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        with contextlib.suppress(OSError):  # pragma: no cover
            self.root.chmod(0o700)

    @staticmethod
    def digest_text(text: str) -> str:
        return hashlib.sha256(text.encode("utf-8")).hexdigest()

    def _path(self, digest: str) -> Path:
        if not _DIGEST_RE.match(digest):
            raise StorageError("Invalid blob digest.")
        return self.root / digest[:2] / f"{digest}.gz"

    def exists(self, digest: str) -> bool:
        return self._path(digest).is_file()

    def put_text(self, text: str) -> str:
        data = text.encode("utf-8")
        digest = hashlib.sha256(data).hexdigest()
        target = self._path(digest)
        if target.exists():
            return digest
        shard = target.parent
        shard.mkdir(parents=True, exist_ok=True)
        with contextlib.suppress(OSError):  # pragma: no cover
            shard.chmod(0o700)
        compressed = gzip.compress(data, compresslevel=6, mtime=0)
        fd, tmp_name = tempfile.mkstemp(prefix=".blob-", dir=str(shard))
        tmp_path = Path(tmp_name)
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb") as handle:
                handle.write(compressed)
                handle.flush()
                os.fsync(handle.fileno())
            tmp_path.replace(target)
            target.chmod(0o600)
        except Exception as exc:
            tmp_path.unlink(missing_ok=True)
            raise StorageError(f"Could not write evidence blob: {exc}") from exc
        return digest

    def get_text(self, digest: str) -> str:
        target = self._path(digest)
        if not target.is_file():
            raise StorageError(f"Evidence blob not found: {digest}")
        try:
            data = gzip.decompress(target.read_bytes())
        except OSError as exc:
            raise StorageError(f"Evidence blob is corrupt: {digest}") from exc
        if hashlib.sha256(data).hexdigest() != digest:
            raise StorageError(f"Evidence blob failed integrity check: {digest}")
        return data.decode("utf-8")

    def delete(self, digest: str) -> bool:
        target = self._path(digest)
        if not target.exists():
            return False
        target.unlink()
        with contextlib.suppress(OSError):
            target.parent.rmdir()  # only removes empty shard directories
        return True

    def path_for(self, digest: str) -> Path:
        """Return the on-disk path for a blob (used by tests/diagnostics)."""
        return self._path(digest)
