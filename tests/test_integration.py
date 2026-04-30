"""Stage-4 integration tests for scanner.py.

These tests cover the wiring between scanner.py and the nmap_probes
package. They never touch the network — sockets are replaced with a
small fake throughout.
"""

from __future__ import annotations

from pathlib import Path

import pytest

import scanner
from nmap_probes.matcher import MatchResult


# ═══════════════════════════════════════════════════════════════
# FAKE SOCKET (mirrors the one in test_runner.py)
# ═══════════════════════════════════════════════════════════════

class FakeSocket:
    """Stand-in for socket.socket used by check_port_service."""

    def __init__(self, recv_queue=None, connect_result=0):
        self._recv_queue = list(recv_queue or [])
        self.sent = []
        self.timeouts = []
        self.closed = False
        self.connect_result = connect_result

    def settimeout(self, t):
        self.timeouts.append(t)

    def connect_ex(self, _addr):
        return self.connect_result

    def sendall(self, data):
        self.sent.append(data)

    def recv(self, _n):
        if self._recv_queue:
            return self._recv_queue.pop(0)
        return b""

    def close(self):
        self.closed = True


# ═══════════════════════════════════════════════════════════════
# CACHE BEHAVIOUR
# ═══════════════════════════════════════════════════════════════

@pytest.fixture(autouse=True)
def _reset_probe_cache():
    """Each test starts with a cold probe cache."""
    original = scanner._PROBES_CACHE
    scanner._PROBES_CACHE = None
    yield
    scanner._PROBES_CACHE = original


def test_get_probes_loads_real_file():
    probes = scanner._get_probes()
    assert len(probes) > 100
    assert any(p.name == "NULL" for p in probes)


def test_get_probes_is_cached():
    first = scanner._get_probes()
    second = scanner._get_probes()
    assert first is second


def test_get_probes_missing_file_raises_clear_error(monkeypatch):
    candidates = (
        Path("/no/such/path/probes"),
        Path("/also/missing"),
    )
    monkeypatch.setattr(scanner, "_PROBE_FILE_CANDIDATES", candidates)
    with pytest.raises(FileNotFoundError) as exc:
        scanner._get_probes()
    msg = str(exc.value)
    assert "nmap-service-probes" in msg
    # Path separator differs between POSIX and Windows; compare via str(Path).
    for candidate in candidates:
        assert str(candidate) in msg


# ═══════════════════════════════════════════════════════════════
# DECODE_RESPONSE — kept verbatim from prior version
# ═══════════════════════════════════════════════════════════════

def test_decode_response_empty():
    assert scanner.decode_response(b"") == ""


def test_decode_response_utf8_text():
    assert scanner.decode_response(b"hello world\r\n") == "hello world"


def test_decode_response_falls_back_to_repr_when_decoded_strips_to_empty():
    # All-whitespace input strips to empty after both UTF-8 and latin-1
    # decode, hitting the repr() branch.
    out = scanner.decode_response(b"\x09\x0a\x0d\x20")
    assert out.startswith("'") or out.startswith("b'")


def test_decode_response_returns_str_for_arbitrary_binary():
    # Non-whitespace binary still returns a string (latin-1 round-trips).
    assert isinstance(scanner.decode_response(b"\x00\x01\x02"), str)


# ═══════════════════════════════════════════════════════════════
# CHECK_PORT_SERVICE — end-to-end with real probes + fake socket
# ═══════════════════════════════════════════════════════════════

def test_check_port_service_detects_ssh_banner(capsys):
    sock = FakeSocket(recv_queue=[b"SSH-2.0-OpenSSH_8.4p1 Debian-5\r\n"])
    result = scanner.check_port_service(sock, 22)
    assert isinstance(result, MatchResult)
    assert result.service == "ssh"
    assert result.product == "OpenSSH"
    assert result.version is not None
    out = capsys.readouterr().out
    assert "[22] ssh" in out
    assert "OpenSSH" in out


def test_check_port_service_returns_none_on_no_match(capsys):
    sock = FakeSocket(recv_queue=[b"completely unknown garbage\r\n"])
    result = scanner.check_port_service(sock, 12345)
    assert result is None
    out = capsys.readouterr().out
    assert "Unknown service" in out


# ═══════════════════════════════════════════════════════════════
# CHECK_PORT — dict shape preserved + new fields
# ═══════════════════════════════════════════════════════════════

def test_check_port_returns_dict_with_new_fields(monkeypatch, capsys):
    fake = FakeSocket(
        recv_queue=[b"SSH-2.0-OpenSSH_8.4p1 Debian-5\r\n"],
        connect_result=0,
    )
    monkeypatch.setattr(scanner.socket, "socket", lambda *a, **kw: fake)

    entry = scanner.check_port("203.0.113.1", 22)

    assert entry is not None
    # Required keys per Stage 4 spec.
    for key in ("port", "service", "product", "version", "info", "cpe"):
        assert key in entry, f"missing key {key!r}"
    assert entry["port"] == 22
    assert entry["service"] == "ssh"
    assert entry["product"] == "OpenSSH"
    assert isinstance(entry["cpe"], list)
    assert fake.closed is True


def test_check_port_returns_none_on_connection_refused(monkeypatch):
    fake = FakeSocket(connect_result=111)
    monkeypatch.setattr(scanner.socket, "socket", lambda *a, **kw: fake)
    assert scanner.check_port("203.0.113.1", 99) is None
    assert fake.closed is True


def test_check_port_dict_shape_when_no_service_match(monkeypatch, capsys):
    fake = FakeSocket(
        recv_queue=[b"completely unknown garbage\r\n"],
        connect_result=0,
    )
    monkeypatch.setattr(scanner.socket, "socket", lambda *a, **kw: fake)

    entry = scanner.check_port("203.0.113.1", 12345)
    assert entry is not None
    assert entry["port"] == 12345
    assert entry["service"] is None
    assert entry["product"] is None
    assert entry["version"] is None
    assert entry["info"] is None
    assert entry["cpe"] == []


# ═══════════════════════════════════════════════════════════════
# OUTPUT FORMATTING
# ═══════════════════════════════════════════════════════════════

def test_format_entry_renders_full_line():
    entry = {
        "port": 80, "service": "http", "product": "nginx",
        "version": "1.18.0", "info": "Ubuntu",
        "cpe": ["cpe:/a:nginx:nginx:1.18.0"],
    }
    line = scanner._format_entry(entry)
    assert line == "[80] http — nginx 1.18.0 (Ubuntu)"


def test_format_entry_handles_missing_fields():
    entry = {
        "port": 9999, "service": None, "product": None,
        "version": None, "info": None, "cpe": [],
    }
    line = scanner._format_entry(entry)
    assert line == "[9999] unknown"
