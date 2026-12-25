# SPDX-License-Identifier: AGPL-3.0-only
"""Small CLI I/O helpers."""

from __future__ import annotations

import os
import tempfile
from pathlib import Path


def write_private_file(path: Path | str, text: str) -> Path:
    """Atomically write an export file with user-only permissions."""
    target = Path(path).expanduser().resolve()
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".export-", dir=str(target.parent))
    tmp_path = Path(tmp_name)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        tmp_path.replace(target)
        target.chmod(0o600)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise
    return target
