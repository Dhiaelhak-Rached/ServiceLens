"""Stage-3 runner: orchestrates probe order, intensity, and soft fallthrough.

The runner is intentionally narrow. It takes one connected TCP socket and
a list of parsed Probe objects, applies Nmap's probe-selection rules, and
returns the best MatchResult it can extract.

Every send/recv error is caught locally so that a single misbehaving
probe (or a server that closes mid-sequence) cannot abort the rest of
the iteration.
"""

from __future__ import annotations

import socket
from typing import List, Optional

from .matcher import MatchResult, match_response
from .parser import Probe


# ═══════════════════════════════════════════════════════════════
# CONSTANTS
# ═══════════════════════════════════════════════════════════════

# Nmap's --version-intensity default.
DEFAULT_INTENSITY = 7

# Fallback recv timeout when a probe declares no totalwaitms.
DEFAULT_RECV_TIMEOUT_S = 2.0

# Per-recv read size; mirrors the size already used by scanner.py.
_RECV_BUFFER = 4096


# ═══════════════════════════════════════════════════════════════
# SMALL HELPERS
# ═══════════════════════════════════════════════════════════════

def _recv_timeout(probe: Probe, override: Optional[float] = None) -> float:
    """Return the recv timeout (seconds) to use for ``probe``.

    Precedence: probe's declared ``total_wait_ms`` (authoritative) → caller
    override → built-in default.
    """
    if probe.total_wait_ms is not None:
        return probe.total_wait_ms / 1000.0
    if override is not None:
        return override
    return DEFAULT_RECV_TIMEOUT_S


def _safe_recv(sock, timeout: float) -> bytes:
    """Read up to ``_RECV_BUFFER`` bytes; return ``b""`` on timeout/error."""
    try:
        sock.settimeout(timeout)
        data = sock.recv(_RECV_BUFFER)
        return data or b""
    except (socket.timeout, OSError):
        return b""


def _filter_candidates(
    probes: List[Probe], port: int, intensity: int,
) -> List[Probe]:
    """Apply Stage-3 selection rules and return a rarity-sorted list.

    A probe is included when:
      * its protocol is TCP, AND
      * its name is not ``"NULL"`` (handled separately as step 1), AND
      * either ``port`` is in its explicit ``ports`` set, OR
        its ``ports`` set is empty AND ``rarity`` ≤ ``intensity``.

    Args:
        probes: All loaded Probe objects.
        port: Target port number.
        intensity: Nmap-style intensity threshold (1..9).

    Returns:
        Probes selected for stage-2 iteration, sorted ascending by rarity.
    """
    selected: List[Probe] = []
    for p in probes:
        if p.protocol != "TCP":
            continue
        if p.name == "NULL":
            continue
        if port in p.ports:
            selected.append(p)
            continue
        if not p.ports and p.rarity <= intensity:
            selected.append(p)
    selected.sort(key=lambda probe: probe.rarity)
    return selected


# ═══════════════════════════════════════════════════════════════
# MAIN ENTRY POINT
# ═══════════════════════════════════════════════════════════════

def detect_service(
    sock,
    port: int,
    probes: List[Probe],
    intensity: int = DEFAULT_INTENSITY,
    probe_timeout: Optional[float] = None,
) -> Optional[MatchResult]:
    """Run NULL plus filtered probes against ``sock`` and return the best match.

    Step 1: try the NULL probe (recv only, no send). On hard match return
    immediately; on soft match record it and narrow the rest of the
    iteration to probes that can produce a match for the soft-matched
    service.

    Step 2: filter the remaining probes by ``port`` and ``intensity``,
    sort ascending by rarity.

    Step 3: send each probe's payload, recv with that probe's
    ``total_wait_ms`` (or the 2 s default). Hard match returns
    immediately; soft matches refine the recorded soft only if no soft
    is recorded yet.

    Step 4: if the loop exits with no hard match, return the recorded
    soft match (or None).

    Args:
        sock: Connected TCP socket to the target.
        port: Target port number — used to gate probes by their ``ports``.
        probes: All loaded Probe objects.
        intensity: Nmap-style intensity (1..9). Probes with rarity above
            this are skipped unless the port is in their explicit ``ports``.

    Returns:
        MatchResult on the first hard match, or the first soft match if
        no hard match occurred, otherwise None.
    """
    soft_result: Optional[MatchResult] = None
    soft_service: Optional[str] = None

    # ─── Step 1: NULL probe (banner-first protocols) ───
    null_probe = next((p for p in probes if p.name == "NULL"), None)
    if null_probe is not None:
        response = _safe_recv(sock, _recv_timeout(null_probe, probe_timeout))
        if response:
            result = match_response(null_probe, response)
            if result is not None:
                if not result.soft_match:
                    return result
                soft_result = result
                soft_service = result.service

    # ─── Step 2: filter + sort remaining probes ───
    candidates = _filter_candidates(probes, port, intensity)

    # ─── Step 3: send-then-recv each remaining probe ───
    for probe in candidates:
        # Once we have a soft match, only run probes that could possibly
        # produce a match for the soft-matched service.
        if soft_service is not None:
            if not any(m.service == soft_service for m in probe.matches):
                continue
        try:
            sock.sendall(probe.payload)
        except OSError:
            continue
        response = _safe_recv(sock, _recv_timeout(probe, probe_timeout))
        if not response:
            continue
        result = match_response(probe, response)
        if result is None:
            continue
        if not result.soft_match:
            return result
        if soft_result is None:
            soft_result = result
            soft_service = result.service

    # ─── Step 4: nothing better than soft (or no match at all) ───
    return soft_result
