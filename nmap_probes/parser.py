"""Strict line-driven parser for the nmap-service-probes file.

The parser is deliberately permissive about nothing. Every line is
either a comment, blank, or a recognised directive — anything else
raises ProbeFileError with the offending line number.

Regex compilation is intentionally deferred to the matcher stage so
that a single malformed pattern cannot break the parser's correctness
guarantees.
"""

# Enable postponed evaluation of annotations (PEP 563) so we can use
# modern type hints without runtime import issues.
from __future__ import annotations

# dataclass automatically generates __init__, __repr__, etc.
from dataclasses import dataclass
# Path gives us an object-oriented way to work with filesystem paths.
from pathlib import Path
# Standard typing helpers for lists, optional values, sets, and unions.
from typing import List, Optional, Set, Union


# ═══════════════════════════════════════════════════════════════
# EXCEPTIONS
# ═══════════════════════════════════════════════════════════════

# Custom exception class so callers can distinguish parser errors
# from other unexpected failures in their own code.
class ProbeFileError(Exception):
    """Raised on any structural ambiguity in a probe file."""


# ═══════════════════════════════════════════════════════════════
# DATA CLASSES
# ═══════════════════════════════════════════════════════════════

# A "match" or "softmatch" line from the probe file.
# We store the pattern as a plain string here; compiling it to a regex
# happens later so a bad pattern cannot crash the parser.
@dataclass
class Match:
    """A single match or softmatch line, with its pattern uncompiled."""

    service: str          # e.g. "ssh", "http"
    pattern: str          # Raw regex string between the delimiters
    version_info: dict    # Parsed p/v/i/h/o/d fields and cpe list
    is_soft: bool         # True for softmatch, False for normal match
    pattern_flags: str = ""  # Optional flags like "i" (ignore case) or "s" (dotall)


# A "Probe" block groups together a payload and all the directives
# that describe when and how to send it (ports, rarity, matches, etc.).
@dataclass
class Probe:
    """A Probe block: payload plus all directives that follow it."""

    name: str             # Human-readable probe name, e.g. "SSHVersionString"
    protocol: str         # "TCP" or "UDP"
    payload: bytes        # Raw bytes to send on the wire
    ports: Set[int]       # Target ports defined by a "ports" directive
    ssl_ports: Set[int]   # Target ports defined by an "sslports" directive
    rarity: int           # How rarely this probe is used (lower = more common)
    total_wait_ms: Optional[int]     # Total timeout for this probe, if set
    tcp_wrapped_ms: Optional[int]    # Timeout for TCP-wrapped detection, if set
    fallbacks: List[str]  # Names of other probes to try if this one fails
    matches: List[Match]  # All match/softmatch fingerprints for this probe


# The complete set of directive keywords we know how to handle.
# If the parser sees anything else, it raises ProbeFileError.
_SUPPORTED_DIRECTIVES = {
    "Probe", "match", "softmatch", "ports", "sslports",
    "rarity", "totalwaitms", "tcpwrappedms", "fallback", "Exclude",
}

# Valid single-letter keys that can appear in the version-info section
# of a match line: p=product, v=version, i=info, h=hostname, o=os, d=device.
_VERSION_INFO_KEYS = set("pvihod")

# After a cpe: field, an optional trailing letter tells us what the
# CPE applies to: a=application, h=hardware, o=os, l=language.
_CPE_TARGET_TYPES = set("ahol")


# ═══════════════════════════════════════════════════════════════
# PAYLOAD DECODING
# ═══════════════════════════════════════════════════════════════

def _decode_payload(raw: str) -> bytes:
    """Decode the body of a ``q<delim>...<delim>`` payload string.

    Recognised escapes:
      ``\\xNN``  hex byte
      ``\\0``    NUL
      ``\\n``    line feed
      ``\\r``    carriage return
      ``\\t``    tab
      ``\\\\``   literal backslash
      ``\\<c>``  literal ``<c>`` (Nmap's convention for escaping the delimiter)

    Args:
        raw: The string between the opening and closing ``q`` delimiters.

    Returns:
        Decoded bytes payload.

    Raises:
        ProbeFileError: On a truncated or malformed escape sequence.
    """
    # We build the result in a mutable bytearray for efficiency.
    out = bytearray()
    i = 0
    n = len(raw)
    # Walk through the raw string one character at a time.
    while i < n:
        c = raw[i]
        # If this character is not a backslash, it is a literal byte.
        if c != "\\":
            out.append(ord(c))
            i += 1
            continue
        # We saw a backslash; the next character tells us what escape it is.
        if i + 1 >= n:
            raise ProbeFileError("Trailing backslash in payload")
        nxt = raw[i + 1]
        # Hex escape: \xNN → one byte from two hex digits.
        if nxt == "x":
            if i + 4 > n:
                raise ProbeFileError("Truncated \\xNN escape in payload")
            hex_pair = raw[i + 2:i + 4]
            try:
                out.append(int(hex_pair, 16))
            except ValueError as exc:
                raise ProbeFileError(
                    f"Bad \\xNN escape '\\x{hex_pair}'"
                ) from exc
            i += 4
        # NUL byte.
        elif nxt == "0":
            out.append(0)
            i += 2
        # Line feed (newline).
        elif nxt == "n":
            out.append(0x0a)
            i += 2
        # Carriage return.
        elif nxt == "r":
            out.append(0x0d)
            i += 2
        # Horizontal tab.
        elif nxt == "t":
            out.append(0x09)
            i += 2
        # Escaped backslash.
        elif nxt == "\\":
            out.append(0x5c)
            i += 2
        # Any other character after a backslash is treated as literal
        # (this is how Nmap allows the delimiter itself to appear inside
        # the payload: you backslash-escape it).
        else:
            out.append(ord(nxt))
            i += 2
    # Convert the mutable bytearray to an immutable bytes object.
    return bytes(out)


# ═══════════════════════════════════════════════════════════════
# PORTS / EXCLUDE PARSING
# ═══════════════════════════════════════════════════════════════

def _parse_ports_spec(spec: str, line_no: int) -> Set[int]:
    """Parse a comma-separated port list with ``a-b`` ranges.

    Args:
        spec: Specification like ``"21,23,8000-8003"``.
        line_no: Source line number for error messages.

    Returns:
        Set of port integers.

    Raises:
        ProbeFileError: On a malformed range or non-numeric token.
    """
    result: Set[int] = set()
    # Split on commas so "80,443,8080" becomes ["80", "443", "8080"].
    for chunk in spec.split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        # A dash means we have a range like "8000-8003".
        if "-" in chunk:
            lo_s, hi_s = chunk.split("-", 1)
            try:
                lo, hi = int(lo_s), int(hi_s)
            except ValueError as exc:
                raise ProbeFileError(
                    f"Bad port range '{chunk}' at line {line_no}"
                ) from exc
            # Nmap does not allow backwards ranges.
            if lo > hi:
                raise ProbeFileError(
                    f"Inverted port range '{chunk}' at line {line_no}"
                )
            # Expand the inclusive range into individual port numbers.
            result.update(range(lo, hi + 1))
        else:
            # Single port number.
            try:
                result.add(int(chunk))
            except ValueError as exc:
                raise ProbeFileError(
                    f"Bad port number '{chunk}' at line {line_no}"
                ) from exc
    return result


def _validate_exclude_spec(spec: str, line_no: int) -> None:
    """Parse an Exclude argument for validity; the result is discarded.

    Format: ``T:<ports>``, ``U:<ports>``, or a bare port list. Multiple
    comma-separated chunks may carry independent T:/U: prefixes.
    """
    for chunk in spec.split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        # Strip optional T: (TCP) or U: (UDP) prefix before parsing ports.
        if chunk[:2] in ("T:", "U:"):
            chunk = chunk[2:]
        # We validate the syntax but do not return the excluded ports
        # because the scanner uses its own logic for exclusions.
        _parse_ports_spec(chunk, line_no)


# ═══════════════════════════════════════════════════════════════
# VERSION INFO PARSING
# ═══════════════════════════════════════════════════════════════

def _parse_version_info(text: str, line_no: int) -> dict:
    """Parse the version-info tail of a match or softmatch line.

    Each field is ``<key><delim>...<delim>`` where key is one of
    p, v, i, h, o, d, or the literal ``cpe:`` (which additionally
    accepts a single trailing target-type letter a/h/o/l).

    Args:
        text: Tail string after the pattern block.
        line_no: Source line number for error messages.

    Returns:
        Dict with keys ``p``, ``v``, ``i``, ``h``, ``o``, ``d``
        (each ``str`` or ``None``) and ``cpe`` (``list[str]``).

    Raises:
        ProbeFileError: On unknown field key or unterminated delimiter.
    """
    # Pre-populate the dict with all expected keys so callers do not
    # need to check KeyError later.
    info: dict = {
        "p": None, "v": None, "i": None,
        "h": None, "o": None, "d": None,
        "cpe": [],
    }
    pos = 0
    n = len(text)
    # We walk through the text character by character, pulling out fields.
    while pos < n:
        # Skip any whitespace between fields.
        while pos < n and text[pos].isspace():
            pos += 1
        if pos >= n:
            break
        # Detect the field key: either "cpe:" or a single letter.
        if text.startswith("cpe:", pos):
            key = "cpe"
            pos += 4
        elif text[pos] in _VERSION_INFO_KEYS:
            key = text[pos]
            pos += 1
        else:
            raise ProbeFileError(
                f"Unknown version_info field {text[pos:pos + 8]!r} "
                f"at line {line_no}"
            )
        # The character immediately after the key becomes the delimiter.
        if pos >= n:
            raise ProbeFileError(
                f"Missing delimiter for field '{key}' at line {line_no}"
            )
        delim = text[pos]
        pos += 1
        # Find the matching closing delimiter.
        end = text.find(delim, pos)
        if end < 0:
            raise ProbeFileError(
                f"Unterminated field '{key}' at line {line_no}"
            )
        value = text[pos:end]
        pos = end + 1
        # cpe fields get special formatting ("cpe:/<value>" with optional suffix).
        if key == "cpe":
            suffix = ""
            if pos < n and text[pos] in _CPE_TARGET_TYPES:
                suffix = text[pos]
                pos += 1
            entry = "cpe:/" + value
            if suffix:
                entry += "/" + suffix
            info["cpe"].append(entry)
        else:
            info[key] = value
    return info


# ═══════════════════════════════════════════════════════════════
# MATCH DIRECTIVE PARSING
# ═══════════════════════════════════════════════════════════════

def _parse_match_directive(rest: str, line_no: int, is_soft: bool) -> Match:
    """Parse the body of a ``match`` or ``softmatch`` line.

    Format: ``<service> m<delim><pattern><delim>[flags] [version_info]``.
    Flags may be any of ``i`` (case-insensitive) or ``s`` (dot-matches-newline).

    Args:
        rest: Text after the leading ``match `` / ``softmatch `` keyword.
        line_no: Source line number for error messages.
        is_soft: True when invoked for a ``softmatch`` line.

    Returns:
        Match instance with the pattern stored as raw, uncompiled source.

    Raises:
        ProbeFileError: On malformed pattern block or version_info.
    """
    pos = 0
    n = len(rest)
    # The first token (up to the first whitespace) is the service name.
    while pos < n and not rest[pos].isspace():
        pos += 1
    if pos == 0:
        raise ProbeFileError(f"Missing service name at line {line_no}")
    service = rest[:pos]
    # Skip whitespace to reach the pattern block.
    while pos < n and rest[pos].isspace():
        pos += 1
    # The pattern block must start with the letter "m" followed by a delimiter.
    if pos >= n or rest[pos] != "m":
        raise ProbeFileError(
            f"Expected 'm<delim>...<delim>' pattern at line {line_no}"
        )
    pos += 1
    if pos >= n:
        raise ProbeFileError(f"Missing pattern delimiter at line {line_no}")
    delim = rest[pos]
    pos += 1
    # Locate the closing delimiter that ends the regex.
    end = rest.find(delim, pos)
    if end < 0:
        raise ProbeFileError(f"Unterminated pattern at line {line_no}")
    pattern = rest[pos:end]
    pos = end + 1
    # Collect any single-letter flags (i, s) that appear right after the pattern.
    flags = ""
    while pos < n and rest[pos] in "is":
        flags += rest[pos]
        pos += 1
    # Everything remaining after the flags is version info.
    version_info = _parse_version_info(rest[pos:].strip(), line_no)
    return Match(
        service=service,
        pattern=pattern,
        version_info=version_info,
        is_soft=is_soft,
        pattern_flags=flags,
    )


# ═══════════════════════════════════════════════════════════════
# PROBE DIRECTIVE PARSING
# ═══════════════════════════════════════════════════════════════

def _parse_probe_directive(rest: str, line_no: int) -> Probe:
    """Parse a ``Probe <PROTO> <NAME> q<delim><payload><delim> [mods]`` line.

    Optional trailing modifiers recognised: ``no-payload`` and
    ``source=<port>`` (both are Nmap UDP-scan hints; parsed and discarded).
    Any other trailing token raises ProbeFileError.

    Args:
        rest: Text after the leading ``Probe `` keyword.
        line_no: Source line number for error messages.

    Returns:
        Probe with empty matches/ports/etc.; later directives populate it.

    Raises:
        ProbeFileError: On malformed protocol, name, payload, or modifier.
    """
    # Split into at most three whitespace-separated parts:
    #   PROTO, NAME, and everything else (the payload + modifiers).
    parts = rest.split(None, 2)
    if len(parts) < 3:
        raise ProbeFileError(f"Malformed Probe directive at line {line_no}")
    protocol, name, qrest = parts
    # We only support the two transport protocols Nmap uses.
    if protocol not in ("TCP", "UDP"):
        raise ProbeFileError(
            f"Unknown probe protocol '{protocol}' at line {line_no}"
        )
    # The payload must be wrapped as q<delim>...<delim>.
    if len(qrest) < 3 or qrest[0] != "q":
        raise ProbeFileError(
            f"Probe payload must use 'q<delim>...<delim>' at line {line_no}"
        )
    delim = qrest[1]
    end = qrest.find(delim, 2)
    if end < 0:
        raise ProbeFileError(f"Unterminated probe payload at line {line_no}")
    # Decode escape sequences inside the payload string into real bytes.
    payload = _decode_payload(qrest[2:end])
    # Anything after the closing delimiter is a list of modifiers.
    tail = qrest[end + 1:].strip()
    for mod in tail.split():
        if mod == "no-payload":
            continue
        if mod.startswith("source="):
            continue
        raise ProbeFileError(
            f"Unknown probe modifier '{mod}' at line {line_no}"
        )
    # Return a fresh Probe with default/empty values; subsequent lines in
    # the file will fill in ports, matches, rarity, etc.
    return Probe(
        name=name,
        protocol=protocol,
        payload=payload,
        ports=set(),
        ssl_ports=set(),
        rarity=5,
        total_wait_ms=None,
        tcp_wrapped_ms=None,
        fallbacks=[],
        matches=[],
    )


# ═══════════════════════════════════════════════════════════════
# MAIN PARSER
# ═══════════════════════════════════════════════════════════════

def parse_probes(text: str) -> List[Probe]:
    """Parse the contents of a nmap-service-probes file.

    Comments (``#``) and blank lines are skipped. Any directive not in
    the supported whitelist raises ProbeFileError with the line number.

    Args:
        text: Full file contents.

    Returns:
        List of Probe objects in source order.

    Raises:
        ProbeFileError: On any unknown directive or malformed line.
    """
    probes: List[Probe] = []
    # current tracks the Probe we are currently inside of.
    # It is None until we see the first "Probe" directive.
    current: Optional[Probe] = None

    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.strip()
        # Ignore blank lines and comment lines starting with "#".
        if not stripped or stripped.startswith("#"):
            continue
        # Split the line into directive keyword and the rest of the text.
        parts = raw_line.split(None, 1)
        directive = parts[0]
        rest = parts[1] if len(parts) == 2 else ""
        # Reject anything we do not recognise immediately.
        if directive not in _SUPPORTED_DIRECTIVES:
            raise ProbeFileError(
                f"Unknown directive '{directive}' at line {line_no}"
            )
        # Exclude directives are global and do not belong to a Probe block.
        if directive == "Exclude":
            _validate_exclude_spec(rest, line_no)
            continue
        # A new Probe directive starts a fresh block.
        if directive == "Probe":
            current = _parse_probe_directive(rest, line_no)
            probes.append(current)
            continue
        # Every other directive must appear inside a Probe block.
        if current is None:
            raise ProbeFileError(
                f"Directive '{directive}' before any Probe "
                f"at line {line_no}"
            )
        if directive == "match":
            current.matches.append(
                _parse_match_directive(rest, line_no, False)
            )
        elif directive == "softmatch":
            current.matches.append(
                _parse_match_directive(rest, line_no, True)
            )
        elif directive == "ports":
            current.ports = _parse_ports_spec(rest, line_no)
        elif directive == "sslports":
            current.ssl_ports = _parse_ports_spec(rest, line_no)
        elif directive == "rarity":
            try:
                current.rarity = int(rest.strip())
            except ValueError as exc:
                raise ProbeFileError(
                    f"Bad rarity value '{rest}' at line {line_no}"
                ) from exc
        elif directive == "totalwaitms":
            try:
                current.total_wait_ms = int(rest.strip())
            except ValueError as exc:
                raise ProbeFileError(
                    f"Bad totalwaitms value '{rest}' at line {line_no}"
                ) from exc
        elif directive == "tcpwrappedms":
            try:
                current.tcp_wrapped_ms = int(rest.strip())
            except ValueError as exc:
                raise ProbeFileError(
                    f"Bad tcpwrappedms value '{rest}' at line {line_no}"
                ) from exc
        elif directive == "fallback":
            # Fallbacks are comma-separated probe names; strip whitespace.
            current.fallbacks = [
                n.strip() for n in rest.split(",") if n.strip()
            ]

    return probes


def load_probes(path: Union[str, Path]) -> List[Probe]:
    """Read a probe file from disk and parse it.

    Args:
        path: Filesystem path to the nmap-service-probes file.

    Returns:
        List of Probe objects in source order.

    Raises:
        FileNotFoundError: If the path does not exist.
        ProbeFileError: On any parser ambiguity.
    """
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"Probe file not found: {p}")
    # Read the entire file as text. "replace" ensures we never crash on
    # exotic bytes; malformed content will surface as ProbeFileError later.
    text = p.read_text(encoding="utf-8", errors="replace")
    return parse_probes(text)
