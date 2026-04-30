"""Stage-2 matcher: lazy regex compilation and version-info substitution.

The parser stage produces Probe/Match objects whose patterns are still
raw strings. This module compiles those patterns the first time they are
needed, runs them against a captured response, and expands Nmap-style
version-info templates ($1..$9, $P(N), $SUBST(N,"x","y")) using the
resulting capture groups.

Failures (non-compilable pattern, unsupported $-helper, runtime regex
error) are logged once and the offending Match is skipped — a single bad
fingerprint must not abort the rest of the pipeline.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import List, Optional

import regex

from .parser import Match, Probe


logger = logging.getLogger(__name__)


# ═══════════════════════════════════════════════════════════════
# RESULT DATA CLASS
# ═══════════════════════════════════════════════════════════════

@dataclass
class MatchResult:
    """Fingerprint produced by a successful pattern match."""

    service: str
    product: Optional[str] = None
    version: Optional[str] = None
    info: Optional[str] = None
    hostname: Optional[str] = None
    os: Optional[str] = None
    device_type: Optional[str] = None
    cpe: List[str] = field(default_factory=list)
    soft_match: bool = False


# ═══════════════════════════════════════════════════════════════
# COMPILE CACHE
# ═══════════════════════════════════════════════════════════════

# Sentinel distinguishing "never tried" from "tried and failed (= None)".
_UNSET = object()


def _get_compiled(match: Match, probe_name: str):
    """Return a cached compiled regex pattern for ``match``.

    On first call, compiles ``match.pattern`` via the ``regex`` package
    after converting Nmap flag chars (``i``, ``s``) into the equivalent
    regex constants. The result — compiled pattern or ``None`` on
    failure — is cached on the Match instance so that a broken pattern
    is only logged once.

    Args:
        match: Match whose pattern should be compiled.
        probe_name: Surrounding Probe's name; used only for log context.

    Returns:
        Compiled regex.Pattern, or None if compilation has failed.
    """
    cached = getattr(match, "_compiled", _UNSET)
    if cached is not _UNSET:
        return cached

    flags = 0
    if "i" in match.pattern_flags:
        flags |= regex.IGNORECASE
    if "s" in match.pattern_flags:
        flags |= regex.DOTALL

    try:
        pattern_bytes = match.pattern.encode("latin-1")
    except UnicodeEncodeError:
        logger.warning(
            "probe %r match %r: pattern is not latin-1 encodable; skipping",
            probe_name, match.service,
        )
        match._compiled = None
        return None

    try:
        compiled = regex.compile(pattern_bytes, flags)
    except regex.error as exc:
        logger.warning(
            "probe %r match %r: failed to compile %r (%s); skipping",
            probe_name, match.service, match.pattern, exc,
        )
        compiled = None

    match._compiled = compiled
    return compiled


# ═══════════════════════════════════════════════════════════════
# VERSION-TEMPLATE SUBSTITUTION
# ═══════════════════════════════════════════════════════════════

# One pass over a version_info value covers every supported helper.
# The "unknown" alternative captures any other $<letter> token so the
# matcher can raise NotImplementedError with the actual helper name.
_TEMPLATE_RE = regex.compile(
    r"""
    \$
    (?:
        (?P<digit>\d)
        |
        P\((?P<p_n>\d+)\)
        |
        SUBST\((?P<s_n>\d+),"(?P<s_from>[^"]*)","(?P<s_to>[^"]*)"\)
        |
        (?P<unknown>[A-Za-z]+(?:\([^)]*\))?)
    )
    """,
    regex.VERBOSE,
)


def _decode_group(value) -> str:
    """Convert a regex group result (bytes or str) into str.

    None (unmatched optional group) becomes the empty string. Bytes are
    decoded as utf-8 with errors='replace' so that mid-byte multibyte
    sequences don't crash the substitution.
    """
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return value


def _strip_unprintables(s: str) -> str:
    """Drop everything outside printable ASCII (0x20..0x7e)."""
    return "".join(c for c in s if 0x20 <= ord(c) <= 0x7e)


def _substitute(template: str, regex_match) -> str:
    """Expand $1..$9, $P(N), $SUBST(N,"x","y") in ``template``.

    Args:
        template: Version-info value possibly containing helpers.
        regex_match: The regex match against the response.

    Returns:
        Template with helpers expanded.

    Raises:
        NotImplementedError: On any other Nmap helper (e.g. $I).
        TODO: implement remaining helpers (notably $I for byte-order
        integer extraction) as we encounter them in the wild.
    """
    if not template or "$" not in template:
        return template

    def repl(t):
        if t.group("digit") is not None:
            return _decode_group(regex_match.group(int(t.group("digit"))))
        if t.group("p_n") is not None:
            return _strip_unprintables(
                _decode_group(regex_match.group(int(t.group("p_n"))))
            )
        if t.group("s_n") is not None:
            value = _decode_group(regex_match.group(int(t.group("s_n"))))
            return value.replace(t.group("s_from"), t.group("s_to"))
        # Anything else is an Nmap helper we have not implemented yet.
        unknown = t.group("unknown") or ""
        raise NotImplementedError(
            f"Unsupported Nmap version-template helper: ${unknown}"
        )

    return _TEMPLATE_RE.sub(repl, template)


def _expand_version_info(version_info: dict, regex_match) -> dict:
    """Apply ``_substitute`` to every value in a parsed version_info dict."""
    out = {
        "p": None, "v": None, "i": None,
        "h": None, "o": None, "d": None,
        "cpe": [],
    }
    for key in ("p", "v", "i", "h", "o", "d"):
        val = version_info.get(key)
        if val is not None:
            out[key] = _substitute(val, regex_match)
    for entry in version_info.get("cpe", []):
        out["cpe"].append(_substitute(entry, regex_match))
    return out


# ═══════════════════════════════════════════════════════════════
# MAIN ENTRY POINT
# ═══════════════════════════════════════════════════════════════

def match_response(probe: Probe, response: bytes) -> Optional[MatchResult]:
    """Try every Match in ``probe`` against ``response``; return the first hit.

    Iteration is in source order. A hard match wins immediately. If only
    softmatches hit, the FIRST one is recorded and returned after the
    loop — Stage 3's runner uses this to keep probing for a stronger
    fingerprint while still having something to report on miss.

    Args:
        probe: Probe whose Match list should be evaluated.
        response: Raw bytes received from the target.

    Returns:
        MatchResult on first hard match (or first soft match if no hard
        match landed), else None.
    """
    if not response:
        return None

    soft_result: Optional[MatchResult] = None

    for m in probe.matches:
        compiled = _get_compiled(m, probe.name)
        if compiled is None:
            continue
        try:
            rm = compiled.search(response)
        except regex.error as exc:
            logger.warning(
                "probe %r match %r: regex search failed (%s); skipping",
                probe.name, m.service, exc,
            )
            continue
        if rm is None:
            continue
        try:
            expanded = _expand_version_info(m.version_info, rm)
        except NotImplementedError as exc:
            logger.warning(
                "probe %r match %r: %s; skipping",
                probe.name, m.service, exc,
            )
            continue
        result = MatchResult(
            service=m.service,
            product=expanded["p"],
            version=expanded["v"],
            info=expanded["i"],
            hostname=expanded["h"],
            os=expanded["o"],
            device_type=expanded["d"],
            cpe=expanded["cpe"],
            soft_match=m.is_soft,
        )
        if not m.is_soft:
            return result
        if soft_result is None:
            soft_result = result

    return soft_result
