"""Pytest root configuration.

Presence of this file makes the project root the pytest rootdir and
ensures the ``nmap_probes`` package is importable from tests without
needing an installed distribution.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
