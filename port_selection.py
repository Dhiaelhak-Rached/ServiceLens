"""Port selection logic for intelligent scanning.

Builds candidate port sets from user intent (quick / standard / category /
manual) and filters them down to ports the probe database can actually
fingerprint. Also exposes Intensity, an enum that bundles the rarity
threshold and connect/probe timeouts for a scan.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum, auto
from typing import Dict, FrozenSet, List, Optional, Set

from nmap_probes.parser import Probe


# ═══════════════════════════════════════════════════════════════
# ENUMS
# ═══════════════════════════════════════════════════════════════

class ScanMode(Enum):
    QUICK = auto()
    STANDARD = auto()
    CUSTOM = auto()


class Intensity(Enum):
    """Bundles the rarity threshold and timeouts for a scan tier."""

    LOW = (1, 3, 0.5, 1.0)
    MEDIUM = (2, 6, 1.0, 2.0)
    HIGH = (3, 9, 3.0, 5.0)

    def __init__(
        self,
        level: int,
        max_rarity: int,
        conn_timeout: float,
        probe_timeout: float,
    ) -> None:
        self.level = level
        self.max_rarity = max_rarity
        self.conn_timeout = conn_timeout
        self.probe_timeout = probe_timeout


# ═══════════════════════════════════════════════════════════════
# PORT SETS
# ═══════════════════════════════════════════════════════════════

# Top 100 derived from probe-database frequency analysis (per plan).
TOP_100_PORTS: FrozenSet[int] = frozenset([
    443, 9001, 1241, 9090, 3128, 8000, 5000, 80, 88, 8888,
    8080, 8443, 53, 1080, 992, 995, 990, 8883, 10001, 8008,
    8009, 50000, 1311, 7000, 500, 853, 465, 6666, 636, 6667,
    6668, 6669, 199, 3333, 5555, 3000, 989, 514, 515, 81,
    31337, 9999, 10000, 4444, 8081, 993, 5061, 4443, 135, 4433,
    7777, 1090, 1100, 5353, 9100, 1194, 1042, 587, 79, 113,
    15000, 5432, 82, 83, 84, 85, 8010, 8085, 8088, 5060,
    60443, 44443, 32768, 2049, 32769, 32770, 32771, 32772, 32773, 32774,
    32775, 32776, 32777, 32778, 32779, 32780, 32781, 32782, 32783, 32784,
    32785, 32786, 32787, 32788, 32789, 32790, 32791, 32792, 32793, 32794,
])

SERVICE_CATEGORIES: Dict[str, Set[str]] = {
    "web": {"http", "https", "http-proxy", "ssl", "websocket", "h2"},
    "database": {"mysql", "postgresql", "mssql", "mongodb", "redis", "oracle", "db2"},
    "mail": {"smtp", "imap", "pop3", "submission", "smtps", "imaps", "pop3s"},
    "remote_access": {"ssh", "telnet", "vnc", "rdp", "teamviewer"},
    "file_transfer": {"ftp", "sftp", "tftp", "nfs", "smb", "rsync"},
    "dns": {"dns", "mdns"},
    "directory": {"ldap", "ldaps", "kerberos-sec"},
    "network_mgmt": {"snmp", "ntp"},
    "gaming": {"minecraft", "steam"},
    "voip": {"sip", "iax2"},
    "printer": {"printer", "ipp"},
    "chat": {"irc", "jabber", "xmpp"},
}


# ═══════════════════════════════════════════════════════════════
# PORT SET DATACLASS
# ═══════════════════════════════════════════════════════════════

@dataclass(frozen=True)
class PortSet:
    """Immutable port set with metadata."""

    ports: FrozenSet[int]
    source: str
    probe_coverage: Dict[int, int]

    def __len__(self) -> int:
        return len(self.ports)

    def get_ports_sorted_by_coverage(self) -> List[int]:
        return sorted(
            self.ports,
            key=lambda p: self.probe_coverage.get(p, 0),
            reverse=True,
        )


# ═══════════════════════════════════════════════════════════════
# PORT SELECTOR
# ═══════════════════════════════════════════════════════════════

class PortSelector:
    """Builds port sets based on user selection and probe database."""

    def __init__(self, probes: List[Probe]):
        self.probes = [p for p in probes if p.protocol == "TCP"]
        self._port_index: Optional[Dict[int, List[Probe]]] = None
        self._ports_with_probes: Optional[Set[int]] = None

    def _build_index(self) -> None:
        if self._port_index is not None:
            return
        index: Dict[int, List[Probe]] = {}
        for probe in self.probes:
            for port in probe.ports:
                index.setdefault(port, []).append(probe)
        self._port_index = index
        self._ports_with_probes = set(index.keys())

    def get_probe_aware_ports(
        self, candidate_ports: Set[int], source: str = "filtered",
    ) -> PortSet:
        """Filter candidate ports down to those with at least one matching probe.

        Note: ports without explicit probes can still be scanned in practice
        (the runner falls back to NULL + intensity-gated probes), but for
        intelligent selection we only surface ports the probe database has
        explicit fingerprints for.
        """
        self._build_index()
        assert self._ports_with_probes is not None
        valid_ports = candidate_ports & self._ports_with_probes
        coverage = {
            port: len(self._port_index.get(port, []))  # type: ignore[union-attr]
            for port in valid_ports
        }
        return PortSet(
            ports=frozenset(valid_ports),
            source=source,
            probe_coverage=coverage,
        )

    def select_by_category(self, category: str) -> PortSet:
        self._build_index()
        service_names = SERVICE_CATEGORIES.get(category)
        if not service_names:
            raise ValueError(f"Unknown category: {category}")
        ports: Set[int] = set()
        for probe in self.probes:
            if any(m.service in service_names for m in probe.matches):
                ports.update(probe.ports)
        return self.get_probe_aware_ports(ports, source=f"category:{category}")

    def select_top_ports(self, count: int) -> PortSet:
        """Select top N ports.

        For 100, uses the curated TOP_100_PORTS list. For 1000, derives the
        list dynamically from the probe database by ranking ports by the
        number of probes that target them (highest coverage first).
        """
        self._build_index()
        assert self._port_index is not None
        if count == 100:
            base_set: Set[int] = set(TOP_100_PORTS)
            source = "top100"
        elif count == 1000:
            ranked = sorted(
                self._port_index.items(),
                key=lambda kv: len(kv[1]),
                reverse=True,
            )
            base_set = {port for port, _ in ranked[:1000]}
            base_set |= set(TOP_100_PORTS)
            source = "top1000"
        else:
            raise ValueError("Only 100 and 1000 supported")
        return self.get_probe_aware_ports(base_set, source=source)

    def parse_manual_ports(self, port_spec: str) -> PortSet:
        """Parse manual port specification (e.g., '80,443,8000-8010').

        Manual ports skip probe-aware filtering — if the user asks for a
        port, we scan it even if no probe targets it.
        """
        ports: Set[int] = set()
        for part in port_spec.split(","):
            part = part.strip()
            if not part:
                continue
            if "-" in part:
                start, end = part.split("-", 1)
                ports.update(range(int(start), int(end) + 1))
            else:
                ports.add(int(part))

        invalid = {p for p in ports if not (1 <= p <= 65535)}
        if invalid:
            raise ValueError(f"Invalid ports: {sorted(invalid)}")

        self._build_index()
        coverage = {
            port: len(self._port_index.get(port, []))  # type: ignore[union-attr]
            for port in ports
        }
        return PortSet(
            ports=frozenset(ports),
            source="manual",
            probe_coverage=coverage,
        )
