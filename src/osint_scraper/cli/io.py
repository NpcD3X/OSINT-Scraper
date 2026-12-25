# SPDX-License-Identifier: AGPL-3.0-only
"""Small CLI I/O helpers."""

from __future__ import annotations

import os
import tempfile
from pathlib import Path


def _write_private_bytes(path: Path | str, data: bytes, *, prefix: str) -> Path:
    target = Path(path).expanduser().resolve()
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=prefix, dir=str(target.parent))
    tmp_path = Path(tmp_name)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        tmp_path.replace(target)
        target.chmod(0o600)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise
    return target


def write_private_file(path: Path | str, text: str) -> Path:
    """Atomically write an export file with user-only permissions."""
    return _write_private_bytes(path, text.encode("utf-8"), prefix=".export-")


def write_private_bytes(path: Path | str, data: bytes) -> Path:
    """Atomically write a binary export/archive with user-only permissions."""
    return _write_private_bytes(path, data, prefix=".archive-")
