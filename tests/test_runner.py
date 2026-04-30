"""Stage-3 unit tests for nmap_probes/runner.py."""

from __future__ import annotations

import socket

from nmap_probes.parser import Match, Probe
from nmap_probes.runner import (
    DEFAULT_INTENSITY,
    DEFAULT_RECV_TIMEOUT_S,
    _filter_candidates,
    _recv_timeout,
    _safe_recv,
    detect_service,
)


# ═══════════════════════════════════════════════════════════════
# FAKE SOCKET
# ═══════════════════════════════════════════════════════════════

class FakeSocket:
    """Minimal stand-in for socket.socket; recv replays scripted responses."""

    def __init__(self, recv_queue=None, send_raises=None,
                 recv_raises=None, settimeout_raises=None):
        self._recv_queue = list(recv_queue or [])
        self.sent = []          # list of bytes payloads passed to sendall
        self.timeouts = []      # values passed to settimeout
        self.send_raises = send_raises
        self.recv_raises = recv_raises
        self.settimeout_raises = settimeout_raises

    def settimeout(self, t):
        if self.settimeout_raises:
            raise self.settimeout_raises
        self.timeouts.append(t)

    def sendall(self, data):
        if self.send_raises:
            raise self.send_raises
        self.sent.append(data)

    def recv(self, _n):
        if self.recv_raises:
            raise self.recv_raises
        if self._recv_queue:
            return self._recv_queue.pop(0)
        return b""


# ═══════════════════════════════════════════════════════════════
# FACTORIES
# ═══════════════════════════════════════════════════════════════

def _vinfo(**kw):
    base = {"p": None, "v": None, "i": None,
            "h": None, "o": None, "d": None, "cpe": []}
    base.update(kw)
    return base


def _make_match(service, pattern, version_info=None,
                is_soft=False, flags=""):
    return Match(
        service=service,
        pattern=pattern,
        version_info=version_info if version_info is not None else _vinfo(),
        is_soft=is_soft,
        pattern_flags=flags,
    )


def _make_probe(name, matches=None, *, protocol="TCP", payload=b"X",
                ports=None, ssl_ports=None, rarity=5,
                total_wait_ms=None, fallbacks=None):
    return Probe(
        name=name,
        protocol=protocol,
        payload=payload,
        ports=set(ports or ()),
        ssl_ports=set(ssl_ports or ()),
        rarity=rarity,
        total_wait_ms=total_wait_ms,
        tcp_wrapped_ms=None,
        fallbacks=list(fallbacks or ()),
        matches=matches or [],
    )


# ═══════════════════════════════════════════════════════════════
# HELPERS
# ═══════════════════════════════════════════════════════════════

def test_recv_timeout_uses_total_wait_ms():
    p = _make_probe("X", total_wait_ms=5000)
    assert _recv_timeout(p) == 5.0


def test_recv_timeout_falls_back_to_default():
    p = _make_probe("X", total_wait_ms=None)
    assert _recv_timeout(p) == DEFAULT_RECV_TIMEOUT_S


def test_safe_recv_returns_bytes_on_success():
    sock = FakeSocket(recv_queue=[b"hello"])
    assert _safe_recv(sock, 1.0) == b"hello"
    assert sock.timeouts == [1.0]


def test_safe_recv_returns_empty_on_timeout():
    sock = FakeSocket(recv_raises=socket.timeout())
    assert _safe_recv(sock, 1.0) == b""


def test_safe_recv_returns_empty_on_oserror():
    sock = FakeSocket(recv_raises=OSError("conn reset"))
    assert _safe_recv(sock, 1.0) == b""


def test_safe_recv_swallows_settimeout_oserror():
    sock = FakeSocket(settimeout_raises=OSError("not connected"))
    assert _safe_recv(sock, 1.0) == b""


# ═══════════════════════════════════════════════════════════════
# CANDIDATE FILTER
# ═══════════════════════════════════════════════════════════════

def test_filter_excludes_null_probe():
    null = _make_probe("NULL")
    other = _make_probe("Other", rarity=1)
    out = _filter_candidates([null, other], 80, 7)
    assert null not in out
    assert other in out


def test_filter_excludes_udp_probes():
    udp = _make_probe("U", protocol="UDP", rarity=1)
    tcp = _make_probe("T", protocol="TCP", rarity=1)
    out = _filter_candidates([udp, tcp], 80, 7)
    assert udp not in out
    assert tcp in out


def test_filter_includes_port_member_even_above_intensity():
    p = _make_probe("HighRarity", rarity=9, ports={80})
    out = _filter_candidates([p], 80, 4)
    assert p in out


def test_filter_excludes_no_port_match_above_intensity():
    p = _make_probe("HighRarity", rarity=9, ports={443})
    out = _filter_candidates([p], 80, 4)
    assert p not in out


def test_filter_includes_empty_ports_below_intensity():
    p = _make_probe("Generic", rarity=3, ports=set())
    out = _filter_candidates([p], 80, 7)
    assert p in out


def test_filter_excludes_empty_ports_above_intensity():
    p = _make_probe("Generic", rarity=8, ports=set())
    out = _filter_candidates([p], 80, 7)
    assert p not in out


def test_filter_sorts_by_rarity_ascending():
    a = _make_probe("A", rarity=5)
    b = _make_probe("B", rarity=1)
    c = _make_probe("C", rarity=3)
    out = _filter_candidates([a, b, c], 80, 9)
    assert [p.name for p in out] == ["B", "C", "A"]


# ═══════════════════════════════════════════════════════════════
# DETECT_SERVICE: NULL PROBE PATH
# ═══════════════════════════════════════════════════════════════

def test_null_probe_hard_match_returns_immediately():
    null = _make_probe(
        "NULL",
        matches=[_make_match("ssh", r"^SSH-", _vinfo(p="OpenSSH"))],
    )
    other = _make_probe(
        "GenericLines", rarity=1, payload=b"never sent",
        matches=[_make_match("any", r".+", _vinfo(p="should not run"))],
    )
    sock = FakeSocket(recv_queue=[b"SSH-2.0-OpenSSH_8.4\r\n"])
    result = detect_service(sock, 22, [null, other])
    assert result is not None
    assert result.product == "OpenSSH"
    assert sock.sent == []  # short-circuit, no other probes ran


def test_null_probe_soft_match_recorded_then_continues():
    null = _make_probe(
        "NULL",
        matches=[_make_match(
            "http", r"^HTTP", _vinfo(p="Generic HTTP"), is_soft=True,
        )],
    )
    follow = _make_probe(
        "GetRequest", rarity=1, payload=b"GET / HTTP/1.0\r\n\r\n",
        matches=[_make_match(
            "http",
            r"^HTTP/1\.[01].*Server: nginx/(\S+)",
            _vinfo(p="nginx", v="$1"),
            flags="s",
        )],
    )
    sock = FakeSocket(recv_queue=[
        b"HTTP/1.1 200 OK\r\nServer: hint\r\n",
        b"HTTP/1.1 200 OK\r\nServer: nginx/1.18.0\r\n\r\n",
    ])
    result = detect_service(sock, 80, [null, follow])
    assert result is not None
    assert result.soft_match is False
    assert result.product == "nginx"
    assert result.version == "1.18.0"
    assert sock.sent == [b"GET / HTTP/1.0\r\n\r\n"]


def test_null_probe_no_response_falls_through_to_next():
    null = _make_probe(
        "NULL",
        matches=[_make_match("ssh", r"^SSH-", _vinfo(p="OpenSSH"))],
    )
    follow = _make_probe(
        "GetRequest", rarity=1, payload=b"GET /\r\n",
        matches=[_make_match("http", r"^HTTP", _vinfo(p="HTTP server"))],
    )
    sock = FakeSocket(recv_queue=[b"", b"HTTP/1.0 200 OK\r\n"])
    result = detect_service(sock, 80, [null, follow])
    assert result is not None
    assert result.product == "HTTP server"


def test_runs_without_null_probe_in_list():
    p = _make_probe(
        "OnlyOne", rarity=1, payload=b"X",
        matches=[_make_match("a", r"^A", _vinfo(p="hit"))],
    )
    sock = FakeSocket(recv_queue=[b"AOK"])
    result = detect_service(sock, 80, [p])
    assert result is not None and result.product == "hit"
    assert sock.sent == [b"X"]


# ═══════════════════════════════════════════════════════════════
# DETECT_SERVICE: ORDERING & INTENSITY
# ═══════════════════════════════════════════════════════════════

def test_probes_iterated_in_rarity_order():
    null = _make_probe("NULL")
    high = _make_probe(
        "Rare", rarity=9, payload=b"R", ports={80},
        matches=[_make_match("x", r"NEVERMATCH", _vinfo(p="x"))],
    )
    low = _make_probe(
        "Common", rarity=1, payload=b"C",
        matches=[_make_match("x", r"NEVERMATCH", _vinfo(p="x"))],
    )
    sock = FakeSocket(recv_queue=[b"", b"resp1", b"resp2"])
    detect_service(sock, 80, [null, high, low])
    assert sock.sent == [b"C", b"R"]


def test_intensity_filters_high_rarity_no_port_match():
    null = _make_probe("NULL")
    rare = _make_probe(
        "Rare", rarity=8, payload=b"R",
        matches=[_make_match("x", r"^x", _vinfo(p="x"))],
    )
    sock = FakeSocket(recv_queue=[b""])
    detect_service(sock, 80, [null, rare], intensity=5)
    assert sock.sent == []


def test_intensity_includes_explicit_port_above_threshold():
    null = _make_probe("NULL")
    rare = _make_probe(
        "Rare", rarity=8, payload=b"R", ports={80},
        matches=[_make_match("x", r"^x", _vinfo(p="x"))],
    )
    sock = FakeSocket(recv_queue=[b"", b"x"])
    result = detect_service(sock, 80, [null, rare], intensity=5)
    assert sock.sent == [b"R"]
    assert result is not None and result.product == "x"


def test_default_intensity_is_seven():
    assert DEFAULT_INTENSITY == 7


# ═══════════════════════════════════════════════════════════════
# DETECT_SERVICE: SOFT FALLTHROUGH
# ═══════════════════════════════════════════════════════════════

def test_soft_match_narrows_subsequent_probes_to_same_service():
    null = _make_probe("NULL")
    soft_probe = _make_probe(
        "Soft", rarity=1, payload=b"S",
        matches=[_make_match(
            "http", r"^H", _vinfo(p="Generic HTTP"), is_soft=True,
        )],
    )
    other_service = _make_probe(
        "DBProbe", rarity=2, payload=b"D",
        matches=[_make_match("mysql", r"^M", _vinfo(p="MySQL"))],
    )
    http_hard = _make_probe(
        "HttpHard", rarity=3, payload=b"X",
        matches=[_make_match("http", r"^H", _vinfo(p="nginx"))],
    )
    sock = FakeSocket(recv_queue=[b"", b"Hello", b"Hard"])
    result = detect_service(
        sock, 80, [null, soft_probe, other_service, http_hard],
    )
    assert result is not None
    assert result.product == "nginx"
    assert result.soft_match is False
    # DBProbe was skipped because it can't match the soft "http" service.
    assert sock.sent == [b"S", b"X"]


def test_only_soft_matches_returns_first_soft():
    null = _make_probe("NULL")
    soft1 = _make_probe(
        "Soft1", rarity=1, payload=b"1",
        matches=[_make_match(
            "http", r"^H", _vinfo(p="First"), is_soft=True,
        )],
    )
    soft2 = _make_probe(
        "Soft2", rarity=2, payload=b"2",
        matches=[_make_match(
            "http", r"^H", _vinfo(p="Second"), is_soft=True,
        )],
    )
    sock = FakeSocket(recv_queue=[b"", b"Hello", b"Hello"])
    result = detect_service(sock, 80, [null, soft1, soft2])
    assert result is not None
    assert result.soft_match is True
    assert result.product == "First"


def test_no_match_anywhere_returns_none():
    null = _make_probe(
        "NULL",
        matches=[_make_match("ssh", r"^SSH-", _vinfo(p="OpenSSH"))],
    )
    follow = _make_probe(
        "GetRequest", rarity=1, payload=b"GET",
        matches=[_make_match("http", r"^HTTP", _vinfo(p="nginx"))],
    )
    sock = FakeSocket(recv_queue=[b"goofy", b"goofy"])
    assert detect_service(sock, 80, [null, follow]) is None


# ═══════════════════════════════════════════════════════════════
# DETECT_SERVICE: TIMEOUTS, SEND ERRORS, EMPTY RESPONSES
# ═══════════════════════════════════════════════════════════════

def test_uses_probe_total_wait_ms_for_timeout():
    null = _make_probe("NULL", total_wait_ms=4000)
    sock = FakeSocket(recv_queue=[b""])
    detect_service(sock, 80, [null])
    assert sock.timeouts == [4.0]


def test_default_timeout_when_no_total_wait_ms():
    null = _make_probe("NULL", total_wait_ms=None)
    sock = FakeSocket(recv_queue=[b""])
    detect_service(sock, 80, [null])
    assert sock.timeouts == [DEFAULT_RECV_TIMEOUT_S]


def test_send_failure_skips_probe_and_continues():
    null = _make_probe("NULL")
    p1 = _make_probe(
        "P1", rarity=1, payload=b"X",
        matches=[_make_match("a", r"^A", _vinfo(p="hit"))],
    )
    sock = FakeSocket(
        recv_queue=[b""],
        send_raises=OSError("conn closed"),
    )
    result = detect_service(sock, 80, [null, p1])
    assert result is None  # send raised, no further probes


def test_empty_response_after_send_falls_through():
    null = _make_probe("NULL")
    p_empty = _make_probe(
        "Empty", rarity=1, payload=b"E",
        matches=[_make_match("a", r"^A", _vinfo(p="never"))],
    )
    p_hit = _make_probe(
        "Hit", rarity=2, payload=b"H",
        matches=[_make_match("b", r"^B", _vinfo(p="hit"))],
    )
    sock = FakeSocket(recv_queue=[b"", b"", b"BANANA"])
    result = detect_service(sock, 80, [null, p_empty, p_hit])
    assert result is not None and result.product == "hit"
    assert sock.sent == [b"E", b"H"]
