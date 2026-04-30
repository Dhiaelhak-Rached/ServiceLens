"""Nmap-style service detection package.

Stages shipped so far: parser (1), matcher (2), runner (3). Scanner
integration (stage 4) wires these into the existing TCP port scanner.
"""

from .matcher import MatchResult, match_response
from .parser import (
    Match,
    Probe,
    ProbeFileError,
    parse_probes,
    load_probes,
)
from .runner import DEFAULT_INTENSITY, detect_service

__all__ = [
    "Match",
    "Probe",
    "ProbeFileError",
    "parse_probes",
    "load_probes",
    "MatchResult",
    "match_response",
    "detect_service",
    "DEFAULT_INTENSITY",
]
