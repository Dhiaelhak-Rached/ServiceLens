---
Implementation Plan: Intelligent Port Selection System
High-Level Architecture
┌─────────────────────────────────────────────────────────────────┐
│                     User Interaction Layer                       │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────────────┐  │
│  │ Scan Mode    │  │ Category     │  │ Intensity Selection  │  │
│  │ Selection    │  │ Selection    │  │ (Low/Medium/High)    │  │
│  └──────────────┘  └──────────────┘  └──────────────────────┘  │
└─────────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────────┐
│                    Port Selection Engine                         │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────────────┐  │
│  │ Predefined   │  │ Probe-Aware  │  │ Port Set Builder     │  │
│  │ Port Sets    │  │ Filtering    │  │ (intersection)       │  │
│  └──────────────┘  └──────────────┘  └──────────────────────┘  │
└─────────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────────┐
│                    Scan Execution Layer                          │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────────────┐  │
│  │ Intensity-   │  │ Timeout      │  │ Enhanced Threading   │  │
│  │ Based Probe  │  │ Management   │  │ (port batching)      │  │
│  │ Filtering    │  │              │  │                      │  │
│  └──────────────┘  └──────────────┘  └──────────────────────┘  │
└─────────────────────────────────────────────────────────────────┘
---
Data Structures
1. New Module: scanner/ports.py
"""Predefined port sets and category mappings for intelligent scanning."""
from typing import Set, Dict, List, FrozenSet
# ═══════════════════════════════════════════════════════════════
# TOP PORTS (derived from probe database frequency analysis)
# ═══════════════════════════════════════════════════════════════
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
TOP_1000_PORTS: FrozenSet[int] = frozenset([
    # First 100 (same as TOP_100) + next 900...
    # (Full list generated from probe frequency analysis)
])
# ═══════════════════════════════════════════════════════════════
# SERVICE CATEGORIES (service name → ports with explicit probes)
# ═══════════════════════════════════════════════════════════════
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
# SCAN MODES
# ═══════════════════════════════════════════════════════════════
class ScanMode:
    QUICK = "quick"      # Top 100 ports
    STANDARD = "standard"  # Top 1000 ports  
    CUSTOM = "custom"    # User-defined
class IntensityLevel:
    LOW = 1      # Rarity ≤ 3, aggressive timeouts
    MEDIUM = 2   # Rarity ≤ 6, standard timeouts (default)
    HIGH = 3     # Rarity ≤ 9, patient timeouts
2. Enhanced Probe Cache Structure (scanner.py)
# Add to existing _PROBES_CACHE structure
_PROBE_PORT_INDEX: Optional[Dict[int, List[Probe]]] = None
# Maps port → list of probes that target it (for O(1) lookup)
---
Execution Flow
┌─────────────────────────────────────────────────────────────────────┐
│ 1. USER INPUT PHASE                                                  │
└─────────────────────────────────────────────────────────────────────┘
    │
    ├─► Display menu:
    │   [1] Quick scan (top 100 ports)
    │   [2] Standard scan (top 1000 ports)
    │   [3] Custom scan
    │
    ├─► If [3] Custom:
    │   ├─► Show categories:
    │   │   [1] Web services
    │   │   [2] Databases
    │   │   [3] Mail servers
    │   │   ...
    │   │   [0] Manual port input
    │   │
    │   └─► If [0]: Parse comma-separated port list with validation
    │
    └─► Select intensity:
        [1] Low (fast, minimal probes)
        [2] Medium (balanced)
        [3] High (aggressive)
┌─────────────────────────────────────────────────────────────────────┐
│ 2. PORT SET CONSTRUCTION                                             │
└─────────────────────────────────────────────────────────────────────┘
    │
    ├─► Determine base port set:
    │   • Quick → TOP_100_PORTS
    │   • Standard → TOP_1000_PORTS
    │   • Custom category → Union of ports from probes matching service
    │   • Custom manual → Parsed set
    │
    ├─► Load probes (if not cached)
    │
    ├─► Build probe-aware port index:
    │   For each TCP probe:
    │     For each port in probe.ports:
    │       Add probe to _PROBE_PORT_INDEX[port]
    │
    └─► Filter ports to probe-aware subset:
        ports_to_scan = base_port_set ∩ ports_with_probes
        (Skip ports with zero matching probes)
┌─────────────────────────────────────────────────────────────────────┐
│ 3. INTENSITY CONFIGURATION                                           │
└─────────────────────────────────────────────────────────────────────┘
    │
    ├─► Map intensity to parameters:
    │   ┌──────────┬──────────┬──────────┬──────────┐
    │   │ Level    │ Max      │ Connect  │ Probe    │
    │   │          │ Rarity   │ Timeout  │ Timeout  │
    │   ├──────────┼──────────┼──────────┼──────────┤
    │   │ LOW      │ 3        │ 0.5s     │ 1.0s     │
    │   │ MEDIUM   │ 6        │ 1.0s     │ 2.0s     │
    │   │ HIGH     │ 9        │ 3.0s     │ 5.0s     │
    │   └──────────┴──────────┴──────────┴──────────┘
    │
    └─► Pass intensity to detect_service() via check_port()
┌─────────────────────────────────────────────────────────────────────┐
│ 4. SCAN EXECUTION                                                    │
└─────────────────────────────────────────────────────────────────────┘
    │
    ├─► Sort ports by probe coverage (descending):
    │   Prioritize ports with most probes (better fingerprinting odds)
    │
    ├─► Batch ports for threading:
    │   Process in chunks to avoid memory explosion with large port sets
    │
    └─► For each open port:
        └─► detect_service(sock, port, probes, intensity=intensity)
            (runner.py already supports intensity parameter)
---
Required Code Changes
1. New File: scanner/port_selection.py
"""Port selection logic for intelligent scanning."""
from __future__ import annotations
from typing import Set, Dict, List, Optional, FrozenSet
from dataclasses import dataclass
from enum import Enum, auto
from nmap_probes.parser import Probe
class ScanMode(Enum):
    QUICK = auto()
    STANDARD = auto()
    CUSTOM = auto()
class Intensity(Enum):
    LOW = (1, 3, 0.5, 1.0)      # (level, max_rarity, conn_timeout, probe_timeout)
    MEDIUM = (2, 6, 1.0, 2.0)
    HIGH = (3, 9, 3.0, 5.0)
    
    def __init__(self, level: int, max_rarity: int, 
                 conn_timeout: float, probe_timeout: float):
        self.level = level
        self.max_rarity = max_rarity
        self.conn_timeout = conn_timeout
        self.probe_timeout = probe_timeout
# Port sets (populated from analysis)
TOP_100_PORTS: FrozenSet[int] = frozenset([...])  # Generated list
TOP_1000_PORTS: FrozenSet[int] = frozenset([...])  # Generated list
SERVICE_CATEGORIES: Dict[str, Set[str]] = {
    "web": {"http", "https", "http-proxy", ...},
    # ... etc
}
@dataclass(frozen=True)
class PortSet:
    """Immutable port set with metadata."""
    ports: FrozenSet[int]
    source: str  # "top100", "top1000", "category:web", "manual"
    probe_coverage: Dict[int, int]  # port -> number of applicable probes
    
    def __len__(self) -> int:
        return len(self.ports)
    
    def get_ports_sorted_by_coverage(self) -> List[int]:
        """Return ports sorted by probe coverage (highest first)."""
        return sorted(self.ports, 
                     key=lambda p: self.probe_coverage.get(p, 0), 
                     reverse=True)
class PortSelector:
    """Builds port sets based on user selection and probe database."""
    
    def __init__(self, probes: List[Probe]):
        self.probes = [p for p in probes if p.protocol == "TCP"]
        self._port_index: Optional[Dict[int, List[Probe]]] = None
        self._ports_with_probes: Optional[Set[int]] = None
    
    def _build_index(self) -> None:
        """Build O(1) lookup index: port -> list of probes."""
        if self._port_index is not None:
            return
        
        index: Dict[int, List[Probe]] = {}
        for probe in self.probes:
            for port in probe.ports:
                if port not in index:
                    index[port] = []
                index[port].append(probe)
        
        self._port_index = index
        self._ports_with_probes = set(index.keys())
    
    def get_probe_aware_ports(self, candidate_ports: Set[int]) -> PortSet:
        """Filter ports to only those with matching probes."""
        self._build_index()
        
        valid_ports = candidate_ports & self._ports_with_probes
        
        coverage = {
            port: len(self._port_index.get(port, []))
            for port in valid_ports
        }
        
        return PortSet(
            ports=frozenset(valid_ports),
            source="filtered",
            probe_coverage=coverage
        )
    
    def select_by_category(self, category: str) -> PortSet:
        """Select ports based on service category."""
        self._build_index()
        
        service_names = SERVICE_CATEGORIES.get(category, set())
        if not service_names:
            raise ValueError(f"Unknown category: {category}")
        
        ports: Set[int] = set()
        for probe in self.probes:
            # Check if any match in this probe targets the category services
            if any(m.service in service_names for m in probe.matches):
                ports.update(probe.ports)
        
        return self.get_probe_aware_ports(ports)
    
    def select_top_ports(self, count: int) -> PortSet:
        """Select top N ports by probe coverage."""
        self._build_index()
        
        if count == 100:
            base_set = TOP_100_PORTS
        elif count == 1000:
            base_set = TOP_1000_PORTS
        else:
            raise ValueError("Only 100 and 1000 supported")
        
        return self.get_probe_aware_ports(set(base_set))
    
    def parse_manual_ports(self, port_spec: str) -> PortSet:
        """Parse manual port specification (e.g., '80,443,8000-8010')."""
        ports: Set[int] = set()
        
        for part in port_spec.split(","):
            part = part.strip()
            if "-" in part:
                start, end = part.split("-", 1)
                ports.update(range(int(start), int(end) + 1))
            else:
                ports.add(int(part))
        
        # Validate range
        invalid = {p for p in ports if not (1 <= p <= 65535)}
        if invalid:
            raise ValueError(f"Invalid ports: {invalid}")
        
        return self.get_probe_aware_ports(ports)
2. Modified scanner.py
Changes to check_port():
def check_port(
    target: str, 
    port: int, 
    intensity: Intensity = Intensity.MEDIUM,
    delay: float = 0.0
) -> Optional[Dict]:
    """Try to connect to a single port and identify its service."""
    if delay > 0:
        time.sleep(delay)
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(intensity.conn_timeout)  # ← Use intensity-based timeout
    try:
        if sock.connect_ex((target, port)) != 0:
            return None
        
        # Pass intensity to detect_service
        result = detect_service(
            sock, 
            port, 
            _get_probes(),
            intensity=intensity.max_rarity,  # ← Pass rarity limit
            probe_timeout=intensity.probe_timeout  # ← New parameter needed
        )
        # ... rest unchanged
Changes to scan_ports():
def scan_ports(
    target: str,
    port_set: PortSet,  # ← Changed from start_port/end_port
    intensity: Intensity = Intensity.MEDIUM,
    max_workers: int = 50,
    delay: float = 0.0,
) -> List[Dict]:
    """Scan a port set with configurable concurrency."""
    
    # Eager probe loading
    probes = _get_probes()
    
    # Initialize port selector for this scan
    selector = PortSelector(probes)
    
    # Get ports sorted by coverage (most probes first)
    ports = port_set.get_ports_sorted_by_coverage()
    
    if not ports:
        print("Warning: No ports to scan (empty port set)")
        return []
    
    print(f"Scanning {len(ports)} ports with intensity={intensity.name}")
    
    open_ports: List[Dict] = []
    
    # Process in batches to control memory
    BATCH_SIZE = 1000
    for batch_start in range(0, len(ports), BATCH_SIZE):
        batch = ports[batch_start:batch_start + BATCH_SIZE]
        
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            results = executor.map(
                lambda p: check_port(target, p, intensity, delay),
                batch,
            )
        
        for r in results:
            if r is not None:
                open_ports.append(r)
    
    return open_ports
New CLI flow in __main__:
def _prompt_scan_mode() -> tuple[ScanMode, Optional[str]]:
    """Interactive prompt for scan mode selection."""
    print("\nSelect scan mode:")
    print("  [1] Quick scan (top 100 ports)")
    print("  [2] Standard scan (top 1000 ports)")
    print("  [3] Custom scan")
    
    while True:
        choice = input("Choice (1-3): ").strip()
        if choice == "1":
            return ScanMode.QUICK, None
        elif choice == "2":
            return ScanMode.STANDARD, None
        elif choice == "3":
            return ScanMode.CUSTOM, _prompt_custom_selection()
        print("Invalid choice")
def _prompt_custom_selection() -> str:
    """Handle custom scan category or manual input."""
    print("\nCustom scan options:")
    categories = list(SERVICE_CATEGORIES.keys())
    for i, cat in enumerate(categories, 1):
        print(f"  [{i}] {cat.replace('_', ' ').title()}")
    print("  [0] Manual port input")
    
    while True:
        choice = input(f"Choice (0-{len(categories)}): ").strip()
        if choice == "0":
            return input("Enter ports (e.g., 80,443,8000-8010): ").strip()
        try:
            idx = int(choice) - 1
            if 0 <= idx < len(categories):
                return f"category:{categories[idx]}"
        except ValueError:
            pass
        print("Invalid choice")
def _prompt_intensity() -> Intensity:
    """Prompt for scan intensity."""
    print("\nSelect intensity:")
    print("  [1] Low    - Fast, minimal probes (rarity ≤ 3)")
    print("  [2] Medium - Balanced (rarity ≤ 6)")
    print("  [3] High   - Aggressive, thorough (rarity ≤ 9)")
    
    mapping = {"1": Intensity.LOW, "2": Intensity.MEDIUM, "3": Intensity.HIGH}
    while True:
        choice = input("Choice (1-3) [2]: ").strip() or "2"
        if choice in mapping:
            return mapping[choice]
        print("Invalid choice")
if __name__ == "__main__":
    target = input("Enter target IP or hostname: ")
    
    # Get scan configuration
    mode, custom_spec = _prompt_scan_mode()
    intensity = _prompt_intensity()
    
    # Load probes and build port set
    probes = _get_probes()
    selector = PortSelector(probes)
    
    if mode == ScanMode.QUICK:
        port_set = selector.select_top_ports(100)
    elif mode == ScanMode.STANDARD:
        port_set = selector.select_top_ports(1000)
    else:  # CUSTOM
        if custom_spec.startswith("category:"):
            category = custom_spec.split(":", 1)[1]
            port_set = selector.select_by_category(category)
        else:
            port_set = selector.parse_manual_ports(custom_spec)
    
    # Warn if filtered port set is small
    original_count = len(port_set.ports)
    if original_count == 0:
        print("Error: No valid ports to scan")
        exit(1)
    
    # Execute scan
    open_ports = scan_ports(target, port_set, intensity=intensity)
    
    # Display results (unchanged)
    if open_ports:
        print(f"\nFound {len(open_ports)} open ports:")
        for entry in open_ports:
            print(_format_entry(entry))
            for cpe in entry["cpe"]:
                print(f"    {cpe}")
    else:
        print("No open ports found.")
3. Modified nmap_probes/runner.py
Add probe timeout parameter:
def detect_service(
    sock,
    port: int,
    probes: List[Probe],
    intensity: int = DEFAULT_INTENSITY,
    probe_timeout: Optional[float] = None,  # ← NEW PARAMETER
) -> Optional[MatchResult]:
    """Run NULL plus filtered probes against ``sock``."""
    
    # Use provided timeout or default
    recv_timeout = probe_timeout if probe_timeout is not None else DEFAULT_RECV_TIMEOUT_S
    
    # In _recv_timeout helper:
    # Use probe's total_wait_ms if set, otherwise use the passed probe_timeout
---
Edge Cases and Failure Handling
Scenario
Empty port set after filtering
Invalid manual port input
Unknown category
Probe file missing
All ports filtered out
Single port in set
Port > 65535 or < 1
Zero open ports found
Intensity higher than available probes
Network timeout on connect
---
Performance Impact Analysis
Aspect	Current	New
Port index build	N/A	O(P × avg_ports_per_probe)
Port filtering	N/A	O(candidate_ports)
Memory	Range iterator	Port list in memory
Threading	Sequential range	Batched execution
Probe lookup	O(probes) per port	O(1) via index
Scan ordering	Sequential	By probe coverage
Optimization strategies:
1. Lazy index building: Only build port→probe index when needed
2. Port set caching: Cache filtered port sets for repeated scans
3. Batch processing: Process ports in 1000-port chunks to control memory
4. Early termination: Consider adding --max-open-ports flag for large scans
---
CLI Interaction Design
$ python scanner.py
Enter target IP or hostname: 192.168.1.1
Select scan mode:
  [1] Quick scan (top 100 ports)
  [2] Standard scan (top 1000 ports)
  [3] Custom scan
Choice (1-3): 3
Custom scan options:
  [1] Web
  [2] Database
  [3] Mail
  [4] Remote Access
  [5] File Transfer
  [6] Dns
  [7] Directory
  [8] Network Mgmt
  [9] Gaming
  [10] Voip
  [11] Printer
  [12] Chat
  [0] Manual port input
Choice (0-12): 2
Select intensity:
  [1] Low    - Fast, minimal probes (rarity ≤ 3)
  [2] Medium - Balanced (rarity ≤ 6)
  [3] High   - Aggressive, thorough (rarity ≤ 9)
Choice (1-3) [2]: 2
Scanning 364 ports with intensity=MEDIUM
[5432] postgresql — PostgreSQL 13.4
    cpe:/a:postgresql:postgresql:13.4
[3306] mysql — MySQL 8.0.26
    cpe:/a:mysql:mysql:8.0.26
Found 2 open ports
This plan provides a concrete, implementable redesign that integrates cleanly with your existing architecture while adding intelligent port selection and intensity control.