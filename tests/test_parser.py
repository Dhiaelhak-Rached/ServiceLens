"""Stage-1 unit tests for nmap_probes/parser.py."""

from __future__ import annotations

from pathlib import Path

import pytest

from nmap_probes.parser import (
    ProbeFileError,
    _decode_payload,
    _parse_match_directive,
    _parse_ports_spec,
    _parse_version_info,
    load_probes,
    parse_probes,
)


FIXTURE_PATH = Path(__file__).parent / "fixtures" / "mini_probes.txt"

# The spec calls the file "data/nmap-service-probes" but the local checkout
# has it as "nmap-service-probes.txt"; accept either.
_DATA_DIR = Path(__file__).parent.parent / "data"
REAL_PROBE_FILE = _DATA_DIR / "nmap-service-probes"
if not REAL_PROBE_FILE.exists():
    REAL_PROBE_FILE = _DATA_DIR / "nmap-service-probes.txt"


# ═══════════════════════════════════════════════════════════════
# PAYLOAD DECODING
# ═══════════════════════════════════════════════════════════════

def test_decode_payload_empty():
    assert _decode_payload("") == b""


def test_decode_payload_plain():
    assert _decode_payload("GET / HTTP/1.0") == b"GET / HTTP/1.0"


def test_decode_payload_named_escapes():
    assert _decode_payload(r"\r\n\t\\\0") == b"\r\n\t\\\x00"


def test_decode_payload_hex_lower_and_upper():
    assert _decode_payload(r"\x00\x10\xff\xAB") == b"\x00\x10\xff\xab"


def test_decode_payload_literal_escaped_delimiter():
    # Nmap convention: an unrecognised \X escape yields the literal X.
    assert _decode_payload(r"\|") == b"|"


def test_decode_payload_truncated_hex_raises():
    with pytest.raises(ProbeFileError):
        _decode_payload(r"\x1")


def test_decode_payload_bad_hex_raises():
    with pytest.raises(ProbeFileError):
        _decode_payload(r"\xZZ")


def test_decode_payload_trailing_backslash_raises():
    with pytest.raises(ProbeFileError):
        _decode_payload("ok\\")


# ═══════════════════════════════════════════════════════════════
# PORTS PARSING
# ═══════════════════════════════════════════════════════════════

def test_parse_ports_simple():
    assert _parse_ports_spec("21,23,80", 1) == {21, 23, 80}


def test_parse_ports_range():
    assert _parse_ports_spec("8000-8003", 1) == {8000, 8001, 8002, 8003}


def test_parse_ports_mixed_with_whitespace():
    assert _parse_ports_spec("21, 80 , 8000-8002", 1) == {
        21, 80, 8000, 8001, 8002,
    }


def test_parse_ports_inverted_range_raises():
    with pytest.raises(ProbeFileError):
        _parse_ports_spec("90-80", 1)


def test_parse_ports_bad_token_raises():
    with pytest.raises(ProbeFileError):
        _parse_ports_spec("foo", 1)


def test_parse_ports_bad_range_raises():
    with pytest.raises(ProbeFileError):
        _parse_ports_spec("80-bar", 1)


# ═══════════════════════════════════════════════════════════════
# VERSION INFO
# ═══════════════════════════════════════════════════════════════

def test_version_info_all_fields():
    text = (
        "p/OpenSSH/ v/8.4/ i/protocol 2.0/ h/host.local/ "
        "o/Linux/ d/router/ cpe:/a:openbsd:openssh:8.4/"
    )
    info = _parse_version_info(text, 1)
    assert info["p"] == "OpenSSH"
    assert info["v"] == "8.4"
    assert info["i"] == "protocol 2.0"
    assert info["h"] == "host.local"
    assert info["o"] == "Linux"
    assert info["d"] == "router"
    assert info["cpe"] == ["cpe:/a:openbsd:openssh:8.4"]


def test_version_info_alternate_delimiter():
    info = _parse_version_info("p|nginx| v|1.2.3|", 1)
    assert info["p"] == "nginx"
    assert info["v"] == "1.2.3"


def test_version_info_cpe_with_target_type():
    info = _parse_version_info("cpe:/a:nginx:nginx:1.0/a", 1)
    assert info["cpe"] == ["cpe:/a:nginx:nginx:1.0/a"]


def test_version_info_multiple_cpes():
    text = "cpe:/a:apache:activemq:5.0/ cpe:/o:linux:linux_kernel:4.0/a"
    info = _parse_version_info(text, 1)
    assert info["cpe"] == [
        "cpe:/a:apache:activemq:5.0",
        "cpe:/o:linux:linux_kernel:4.0/a",
    ]


def test_version_info_empty_returns_defaults():
    info = _parse_version_info("", 1)
    assert info["p"] is None
    assert info["v"] is None
    assert info["cpe"] == []


def test_version_info_unknown_field_raises():
    with pytest.raises(ProbeFileError):
        _parse_version_info("z/foo/", 1)


def test_version_info_unterminated_field_raises():
    with pytest.raises(ProbeFileError):
        _parse_version_info("p/OpenSSH", 1)


# ═══════════════════════════════════════════════════════════════
# MATCH DIRECTIVE
# ═══════════════════════════════════════════════════════════════

def test_parse_match_basic():
    m = _parse_match_directive("ssh m|^SSH-2\\.0| p/OpenSSH/", 1, False)
    assert m.service == "ssh"
    assert m.pattern == r"^SSH-2\.0"
    assert m.is_soft is False
    assert m.pattern_flags == ""
    assert m.version_info["p"] == "OpenSSH"


def test_parse_match_with_flags():
    m = _parse_match_directive("http m|^HTTP|is p/web/", 1, False)
    assert m.pattern == "^HTTP"
    assert m.pattern_flags == "is"
    assert m.version_info["p"] == "web"


def test_parse_softmatch_flag():
    m = _parse_match_directive("http m|^HTTP|", 1, True)
    assert m.is_soft is True
    assert m.version_info["p"] is None


def test_parse_match_alternate_pattern_delimiter():
    m = _parse_match_directive("avg m=^220 AVG= p/avg/", 1, False)
    assert m.pattern == "^220 AVG"
    assert m.version_info["p"] == "avg"


def test_parse_match_missing_service_raises():
    with pytest.raises(ProbeFileError):
        _parse_match_directive("  m|x|", 1, False)


def test_parse_match_missing_pattern_block_raises():
    with pytest.raises(ProbeFileError):
        _parse_match_directive("svc notapattern", 1, False)


def test_parse_match_unterminated_pattern_raises():
    with pytest.raises(ProbeFileError):
        _parse_match_directive("svc m|unterminated", 1, False)


# ═══════════════════════════════════════════════════════════════
# FIXTURE: full Probe round-trip
# ═══════════════════════════════════════════════════════════════

@pytest.fixture(scope="module")
def fixture_probes():
    return parse_probes(FIXTURE_PATH.read_text(encoding="utf-8"))


def test_fixture_probe_count(fixture_probes):
    assert len(fixture_probes) == 3


def test_fixture_null_probe(fixture_probes):
    null = fixture_probes[0]
    assert null.name == "NULL"
    assert null.protocol == "TCP"
    assert null.payload == b""
    assert null.total_wait_ms == 6000
    assert null.tcp_wrapped_ms == 3000
    assert null.rarity == 5  # default when no rarity directive
    assert null.fallbacks == []
    assert null.ports == set()
    assert null.ssl_ports == set()
    assert len(null.matches) == 2

    ssh, http = null.matches
    assert ssh.service == "ssh"
    assert ssh.is_soft is False
    assert ssh.pattern == r"^SSH-([\d.]+)-OpenSSH_([\w.]+)"
    assert ssh.version_info["p"] == "OpenSSH"
    assert ssh.version_info["v"] == "$2"
    assert ssh.version_info["i"] == "protocol $1"
    assert ssh.version_info["cpe"] == ["cpe:/a:openbsd:openssh:$2"]

    assert http.is_soft is True
    assert http.service == "http"
    assert http.version_info["p"] == "Generic HTTP server"


def test_fixture_get_request_probe(fixture_probes):
    gr = fixture_probes[1]
    assert gr.name == "GetRequest"
    assert gr.protocol == "TCP"
    assert gr.payload == b"GET / HTTP/1.0\r\n\r\n"
    assert gr.rarity == 1
    assert gr.ports == {80, 8080, 8000, 8001, 8002, 8003}
    assert gr.ssl_ports == {443, 8443}
    assert gr.fallbacks == ["NULL", "GenericLines"]

    nginx = gr.matches[0]
    assert nginx.service == "http"
    assert nginx.pattern_flags == "s"
    assert nginx.version_info["p"] == "nginx"
    assert nginx.version_info["v"] == "$1"
    assert nginx.version_info["cpe"] == ["cpe:/a:nginx:nginx:$1/a"]


def test_fixture_dns_probe(fixture_probes):
    dns = fixture_probes[2]
    assert dns.name == "DNSStatus"
    assert dns.protocol == "UDP"
    assert dns.payload == b"\x00\x00\x10\x00\x00\x00\x00\x00\x00\x00\x00\x00"
    assert dns.rarity == 9
    assert dns.ports == {53}
    m = dns.matches[0]
    assert m.version_info["d"] == "server"
    assert m.version_info["o"] == "Unix"
    assert m.version_info["h"] == "example.com"
    assert m.version_info["cpe"] == []


# ═══════════════════════════════════════════════════════════════
# FAIL-FAST BEHAVIOUR
# ═══════════════════════════════════════════════════════════════

def test_unknown_directive_raises():
    text = "Probe TCP T q||\nbogus 42\n"
    with pytest.raises(ProbeFileError) as exc:
        parse_probes(text)
    msg = str(exc.value)
    assert "bogus" in msg
    assert "line 2" in msg


def test_directive_before_probe_raises():
    text = "rarity 3\n"
    with pytest.raises(ProbeFileError):
        parse_probes(text)


def test_unknown_protocol_raises():
    with pytest.raises(ProbeFileError):
        parse_probes("Probe SCTP X q||\n")


def test_malformed_probe_payload_raises():
    with pytest.raises(ProbeFileError):
        parse_probes("Probe TCP X notqdelim\n")


def test_probe_with_no_payload_modifier_accepted():
    probes = parse_probes("Probe UDP X q|\\x02| no-payload\n")
    assert len(probes) == 1
    assert probes[0].payload == b"\x02"


def test_probe_with_source_modifier_accepted():
    probes = parse_probes("Probe UDP X q|abc| source=500\n")
    assert probes[0].payload == b"abc"


def test_probe_with_unknown_modifier_raises():
    with pytest.raises(ProbeFileError) as exc:
        parse_probes("Probe UDP X q|abc| frobnicate\n")
    assert "frobnicate" in str(exc.value)


def test_bad_rarity_raises():
    text = "Probe TCP X q||\nrarity high\n"
    with pytest.raises(ProbeFileError):
        parse_probes(text)


def test_bad_totalwaitms_raises():
    text = "Probe TCP X q||\ntotalwaitms abc\n"
    with pytest.raises(ProbeFileError):
        parse_probes(text)


def test_bad_tcpwrappedms_raises():
    text = "Probe TCP X q||\ntcpwrappedms abc\n"
    with pytest.raises(ProbeFileError):
        parse_probes(text)


def test_comments_and_blanks_skipped():
    text = (
        "# leading comment\n"
        "\n"
        "Exclude T:9100\n"
        "# inline\n"
        "Probe TCP X q||\n"
        "    # indented comment\n"
        "rarity 3\n"
    )
    probes = parse_probes(text)
    assert len(probes) == 1
    assert probes[0].rarity == 3


# ═══════════════════════════════════════════════════════════════
# REAL VENDORED FILE
# ═══════════════════════════════════════════════════════════════

@pytest.fixture(scope="module")
def real_probes():
    if not REAL_PROBE_FILE.exists():
        pytest.skip(f"Real probe file missing at {REAL_PROBE_FILE}")
    return load_probes(REAL_PROBE_FILE)


def test_real_file_probe_count(real_probes):
    assert len(real_probes) > 100


def test_real_file_rarity_in_range(real_probes):
    for p in real_probes:
        assert 1 <= p.rarity <= 9, (
            f"probe {p.name!r} has out-of-range rarity {p.rarity}"
        )


def test_real_file_empty_payload_only_for_null(real_probes):
    for p in real_probes:
        if p.payload == b"":
            assert p.name == "NULL", (
                f"non-NULL probe {p.name!r} has empty payload"
            )


def test_real_file_null_probe_present(real_probes):
    null = next((p for p in real_probes if p.name == "NULL"), None)
    assert null is not None
    assert null.protocol == "TCP"
    assert null.payload == b""


def test_real_file_protocols_are_tcp_or_udp(real_probes):
    for p in real_probes:
        assert p.protocol in ("TCP", "UDP")


def test_load_probes_missing_file_raises():
    with pytest.raises(FileNotFoundError):
        load_probes("/definitely/does/not/exist/probes")
