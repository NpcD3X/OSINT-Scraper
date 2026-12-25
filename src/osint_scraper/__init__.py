# SPDX-License-Identifier: AGPL-3.0-only
"""OSINT-Scraper: local-first, evidence-based OSINT and digital-footprint research."""

import warnings

# trafilatura imports urllib3's optional SOCKS module, which emits a noise
# warning on systems without PySocks. It does not affect functionality.
warnings.filterwarnings("ignore", message=r".*SOCKS support in urllib3.*")

__version__ = "0.1.0"
__all__ = ["__version__"]
