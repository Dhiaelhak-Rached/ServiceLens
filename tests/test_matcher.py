"""Stage-2 unit tests for nmap_probes/matcher.py."""

from __future__ import annotations

import logging

import pytest
import regex

from nmap_probes.matcher import (
    MatchResult,
    _decode_group,
    _expand_version_info,
    _strip_unprintables,
    _substitute,
    match_response,
)
from nmap_probes.parser import Match, Probe


# ═══════════════════════════════════════════════════════════════
# TEST FACTORIES
# ═══════════════════════════════════════════════════════════════

def _vinfo(**overrides):
    """Build a version_info dict with the standard keys."""
    base = {
        "p": None, "v": None, "i": None,
        "h": None, "o": None, "d": None,
        "cpe": [],
    }
    base.update(overrides)
    return base


def _make_match(service, pattern, version_info=None, is_soft=False, flags=""):
    return Match(
        service=service,
        pattern=pattern,
        version_info=version_info if version_info is not None else _vinfo(),
        is_soft=is_soft,
        pattern_flags=flags,
    )


def _make_probe(name, matches, payload=b""):
    return Probe(
        name=name,
        protocol="TCP",
        payload=payload,
        ports=set(),
        ssl_ports=set(),
        rarity=5,
        total_wait_ms=None,
        tcp_wrapped_ms=None,
        fallbacks=[],
        matches=matches,
    )


# ═══════════════════════════════════════════════════════════════
# SUBSTITUTION HELPERS
# ═══════════════════════════════════════════════════════════════

def test_strip_unprintables_drops_controls_and_newlines():
    assert _strip_unprintables("hello\x00world\n!") == "helloworld!"
    assert _strip_unprintables("safe v1.0") == "safe v1.0"
    assert _strip_unprintables("") == ""


def test_decode_group_handles_none_and_bytes_and_str():
    assert _decode_group(None) == ""
    assert _decode_group(b"hello") == "hello"
    assert _decode_group("already-str") == "already-str"


def test_substitute_no_dollar_returns_input_unchanged():
    assert _substitute("plain text", None) == "plain text"
    assert _substitute("", None) == ""


def test_substitute_digit_groups():
    rm = regex.match(rb"^(\w+)-(\d+)", b"OpenSSH-8")
    assert _substitute("$1 version $2", rm) == "OpenSSH version 8"


def test_substitute_p_helper_strips_unprintables():
    rm = regex.match(rb"^v=(.+)$", b"v=hi\x01\x02world")
    assert _substitute("$P(1)", rm) == "hiworld"


def test_substitute_subst_helper_replaces_in_group():
    rm = regex.match(rb"^(.+)$", b"foo bar baz")
    assert _substitute('$SUBST(1," ","-")', rm) == "foo-bar-baz"


def test_substitute_subst_with_empty_replacement():
    rm = regex.match(rb"^(.+)$", b"a_b_c")
    assert _substitute('$SUBST(1,"_","")', rm) == "abc"


def test_substitute_unknown_helper_raises():
    rm = regex.match(rb"^(.+)$", b"x")
    with pytest.raises(NotImplementedError) as exc:
        _substitute('$I(1,">")', rm)
    assert "$I" in str(exc.value)


def test_substitute_combines_helpers_in_one_template():
    rm = regex.match(rb"^(\w+)/(\S+)$", b"nginx/1.18.0_x86")
    out = _substitute('$1 version $SUBST(2,"_","-")', rm)
    assert out == "nginx version 1.18.0-x86"


def test_expand_version_info_substitutes_all_fields():
    rm = regex.match(rb"^(\w+)\s+v(\S+)\s+on\s+(\w+)$", b"redis v6.2.5 on Linux")
    info = _vinfo(
        p="$1", v="$2", o="$3",
        cpe=["cpe:/a:redis:redis:$2"],
    )
    expanded = _expand_version_info(info, rm)
    assert expanded["p"] == "redis"
    assert expanded["v"] == "6.2.5"
    assert expanded["o"] == "Linux"
    assert expanded["i"] is None
    assert expanded["cpe"] == ["cpe:/a:redis:redis:6.2.5"]


# ═══════════════════════════════════════════════════════════════
# MATCH_RESPONSE — REQUIRED PROTOCOLS
# ═══════════════════════════════════════════════════════════════

def test_match_ssh_banner():
    m = _make_match(
        "ssh",
        r"^SSH-([\d.]+)-OpenSSH_([\w.-]+)",
        _vinfo(
            p="OpenSSH", v="$2", i="protocol $1",
            cpe=["cpe:/a:openbsd:openssh:$2"],
        ),
    )
    p = _make_probe("NULL", [m])
    result = match_response(p, b"SSH-2.0-OpenSSH_8.4p1 Debian-5\r\n")
    assert isinstance(result, MatchResult)
    assert result.service == "ssh"
    assert result.product == "OpenSSH"
    assert result.version == "8.4p1"
    assert result.info == "protocol 2.0"
    assert result.cpe == ["cpe:/a:openbsd:openssh:8.4p1"]
    assert result.soft_match is False


def test_match_http_server_header_with_dotall_flag():
    m = _make_match(
        "http",
        r"^HTTP/1\.[01] \d+.*?\r\nServer: nginx/([\d.]+)",
        _vinfo(p="nginx", v="$1", cpe=["cpe:/a:nginx:nginx:$1"]),
        flags="s",
    )
    p = _make_probe("GetRequest", [m])
    response = (
        b"HTTP/1.1 200 OK\r\n"
        b"Date: Wed, 01 Jan 2025 00:00:00 GMT\r\n"
        b"Server: nginx/1.18.0\r\n"
        b"Content-Length: 0\r\n\r\n"
    )
    result = match_response(p, response)
    assert result is not None
    assert result.product == "nginx"
    assert result.version == "1.18.0"
    assert result.cpe == ["cpe:/a:nginx:nginx:1.18.0"]


def test_match_mysql_handshake_bytes():
    # Synthetic MySQL packet: 3-byte length, 1-byte seq, 0x0a protocol,
    # NUL-terminated version string.
    m = _make_match(
        "mysql",
        r"^.\0\0.\x0a([^\x00]+)\0",
        _vinfo(p="MySQL", v="$1", cpe=["cpe:/a:mysql:mysql:$1"]),
        flags="s",
    )
    p = _make_probe("NULL", [m])
    response = b"\x44\x00\x00\x00\x0a8.0.32\x00auth_plugin_data_here"
    result = match_response(p, response)
    assert result is not None
    assert result.product == "MySQL"
    assert result.version == "8.0.32"
    assert result.cpe == ["cpe:/a:mysql:mysql:8.0.32"]


def test_match_redis_info_response():
    m = _make_match(
        "redis",
        r"^\$\d+\r\n(?:.*\r\n)*?redis_version:(\d+\.\d+\.\d+)",
        _vinfo(
            p="Redis key-value store", v="$1",
            cpe=["cpe:/a:redislabs:redis:$1"],
        ),
        flags="s",
    )
    p = _make_probe("GenericLines", [m])
    response = (
        b"$235\r\n"
        b"# Server\r\n"
        b"redis_version:6.2.5\r\n"
        b"redis_git_sha1:00000000\r\n"
    )
    result = match_response(p, response)
    assert result is not None
    assert result.product == "Redis key-value store"
    assert result.version == "6.2.5"
    assert result.cpe == ["cpe:/a:redislabs:redis:6.2.5"]


def test_deliberate_non_match_returns_none():
    m = _make_match("ssh", r"^SSH-2\.0", _vinfo(p="OpenSSH"))
    p = _make_probe("NULL", [m])
    assert match_response(p, b"This is not SSH at all\r\n") is None


def test_empty_response_returns_none():
    m = _make_match("ssh", r"^SSH-2\.0")
    p = _make_probe("NULL", [m])
    assert match_response(p, b"") is None


def test_probe_with_no_matches_returns_none():
    p = _make_probe("NULL", [])
    assert match_response(p, b"any response") is None


# ═══════════════════════════════════════════════════════════════
# SOFT MATCH BEHAVIOUR
# ═══════════════════════════════════════════════════════════════

def test_softmatch_returned_when_no_hardmatch_present():
    soft = _make_match(
        "http", r"^HTTP/", _vinfo(p="Generic HTTP server"), is_soft=True,
    )
    p = _make_probe("NULL", [soft])
    result = match_response(p, b"HTTP/1.1 200 OK\r\n")
    assert result is not None
    assert result.service == "http"
    assert result.soft_match is True
    assert result.product == "Generic HTTP server"


def test_hardmatch_short_circuits_iteration():
    hard = _make_match("ssh", r"^SSH-", _vinfo(p="OpenSSH"))
    later = _make_match("anything", r".*", _vinfo(p="Should not appear"))
    p = _make_probe("NULL", [hard, later])
    result = match_response(p, b"SSH-2.0-OpenSSH_8.4\r\n")
    assert result.product == "OpenSSH"


def test_softmatch_does_not_short_circuit_later_hardmatch():
    soft = _make_match("guess", r"^A", _vinfo(p="Soft guess"), is_soft=True)
    hard = _make_match("real", r"^Apple", _vinfo(p="Apple service"))
    p = _make_probe("NULL", [soft, hard])
    result = match_response(p, b"Apple Inc.\r\n")
    assert result.product == "Apple service"
    assert result.soft_match is False


def test_first_softmatch_wins_when_multiple_softs_hit():
    s1 = _make_match("first", r"^A", _vinfo(p="First soft"), is_soft=True)
    s2 = _make_match("second", r"^A", _vinfo(p="Second soft"), is_soft=True)
    p = _make_probe("NULL", [s1, s2])
    result = match_response(p, b"Apple\r\n")
    assert result.product == "First soft"
    assert result.soft_match is True


# ═══════════════════════════════════════════════════════════════
# COMPILATION CACHING / FAILURE / FLAGS
# ═══════════════════════════════════════════════════════════════

def test_compiled_pattern_is_cached_across_calls():
    m = _make_match("ssh", r"^SSH-")
    p = _make_probe("NULL", [m])
    match_response(p, b"SSH-2.0\r\n")
    cached = m._compiled
    assert cached is not None
    match_response(p, b"SSH-2.0\r\n")
    assert m._compiled is cached  # exact same object, not recompiled


def test_invalid_pattern_logged_and_skipped(caplog):
    bad = _make_match("bad", r"(unclosed group", _vinfo(p="should not match"))
    good = _make_match("good", r"^OK", _vinfo(p="Good"))
    p = _make_probe("NULL", [bad, good])
    with caplog.at_level(logging.WARNING, logger="nmap_probes.matcher"):
        result = match_response(p, b"OK done\r\n")
    assert result is not None
    assert result.product == "Good"
    assert getattr(bad, "_compiled", "missing") is None
    assert any(
        "failed to compile" in record.message and "bad" in record.message
        for record in caplog.records
    )


def test_failed_compile_not_retried(caplog):
    bad = _make_match("bad", r"[unclosed-class")
    p = _make_probe("NULL", [bad])
    with caplog.at_level(logging.WARNING, logger="nmap_probes.matcher"):
        match_response(p, b"x")
        first_count = len(caplog.records)
        match_response(p, b"y")
        match_response(p, b"z")
    assert len(caplog.records) == first_count  # no new warnings


def test_case_insensitive_flag():
    m = _make_match("http", r"^server: nginx", _vinfo(p="nginx"), flags="i")
    p = _make_probe("GetRequest", [m])
    result = match_response(p, b"Server: nginx/1.0\r\n")
    assert result is not None
    assert result.product == "nginx"


def test_dotall_flag_lets_dot_match_newline():
    m_no_flag = _make_match("a", r"^foo.bar", _vinfo(p="A"))
    m_with_s = _make_match("b", r"^foo.bar", _vinfo(p="B"), flags="s")
    payload = b"foo\nbar"
    assert match_response(_make_probe("p", [m_no_flag]), payload) is None
    result = match_response(_make_probe("p", [m_with_s]), payload)
    assert result is not None and result.product == "B"


def test_unimplemented_helper_in_template_skips_match(caplog):
    # A match whose version_info uses $I — should be logged and skipped,
    # not crash the matcher.
    m_skip = _make_match(
        "weird", r"^foo(\d+)", _vinfo(p="never seen", v='9.00.$I(1,">")'),
    )
    m_ok = _make_match("plain", r"^foo", _vinfo(p="plain server"))
    p = _make_probe("NULL", [m_skip, m_ok])
    with caplog.at_level(logging.WARNING, logger="nmap_probes.matcher"):
        result = match_response(p, b"foo123")
    assert result is not None
    assert result.product == "plain server"
    assert any("$I" in r.message for r in caplog.records)
