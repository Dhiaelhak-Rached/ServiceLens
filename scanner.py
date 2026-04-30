import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from nmap_probes import MatchResult, detect_service, load_probes
from port_selection import (
    SERVICE_CATEGORIES,
    Intensity,
    PortSelector,
    PortSet,
    ScanMode,
)


# ═══════════════════════════════════════════════════════════════
# PROBE DATABASE — module-level cache
# ═══════════════════════════════════════════════════════════════

_PROBE_FILE_CANDIDATES = (
    Path(__file__).parent / "data" / "nmap-service-probes",
    Path(__file__).parent / "data" / "nmap-service-probes.txt",
)

_PROBES_CACHE: Optional[List] = None
_PROBES_LOCK = threading.Lock()


def _get_probes() -> List:
    """Return the cached probe list, loading on first call."""
    global _PROBES_CACHE
    if _PROBES_CACHE is not None:
        return _PROBES_CACHE
    with _PROBES_LOCK:
        if _PROBES_CACHE is not None:
            return _PROBES_CACHE
        for path in _PROBE_FILE_CANDIDATES:
            if path.exists():
                _PROBES_CACHE = load_probes(path)
                return _PROBES_CACHE
        raise FileNotFoundError(
            "nmap-service-probes file not found. Looked in: "
            + ", ".join(str(p) for p in _PROBE_FILE_CANDIDATES)
        )


# ═══════════════════════════════════════════════════════════════
# DECODE RESPONSE
# ═══════════════════════════════════════════════════════════════

def decode_response(data: bytes) -> str:
    if not data:
        return ""
    decoded = data.decode("utf-8", errors="ignore").strip()
    if decoded:
        return decoded
    decoded = data.decode("latin-1", errors="ignore").strip()
    if decoded:
        return decoded
    return repr(data[:100])


# ═══════════════════════════════════════════════════════════════
# ORCHESTRATOR
# ═══════════════════════════════════════════════════════════════

def check_port_service(
    sock: socket.socket,
    port: int,
    intensity: Intensity = Intensity.MEDIUM,
) -> Optional[MatchResult]:
    """Detect the service running on an open port via Nmap probe execution."""
    result = detect_service(
        sock,
        port,
        _get_probes(),
        intensity=intensity.max_rarity,
        probe_timeout=intensity.probe_timeout,
    )
    if result is not None:
        product = f" — {result.product}" if result.product else ""
        version = f" {result.version}" if result.version else ""
        print(f"[{port}] {result.service}{product}{version}")
    else:
        print(f"[{port}] Unknown service")
    return result


# ═══════════════════════════════════════════════════════════════
# SCANNER INFRASTRUCTURE
# ═══════════════════════════════════════════════════════════════

def check_port(
    target: str,
    port: int,
    intensity: Intensity = Intensity.MEDIUM,
    delay: float = 0.0,
) -> Optional[Dict]:
    """Try to connect to a single port and identify its service."""
    if delay > 0:
        time.sleep(delay)

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(intensity.conn_timeout)
    try:
        if sock.connect_ex((target, port)) != 0:
            return None
        result = check_port_service(sock, port, intensity)
        return {
            "port": port,
            "service": result.service if result else None,
            "product": result.product if result else None,
            "version": result.version if result else None,
            "info": result.info if result else None,
            "cpe": list(result.cpe) if result else [],
        }
    finally:
        sock.close()


_BATCH_SIZE = 1000


def scan_ports(
    target: str,
    port_set: PortSet,
    intensity: Intensity = Intensity.MEDIUM,
    max_workers: int = 50,
    delay: float = 0.0,
) -> List[Dict]:
    """Scan a port set with configurable concurrency."""
    _get_probes()

    ports = port_set.get_ports_sorted_by_coverage()
    if not ports:
        print("Warning: No ports to scan (empty port set)")
        return []

    print(f"Scanning {len(ports)} ports with intensity={intensity.name}")

    open_ports: List[Dict] = []
    for batch_start in range(0, len(ports), _BATCH_SIZE):
        batch = ports[batch_start:batch_start + _BATCH_SIZE]
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            results = executor.map(
                lambda p: check_port(target, p, intensity, delay),
                batch,
            )
        for r in results:
            if r is not None:
                open_ports.append(r)

    return open_ports


# ═══════════════════════════════════════════════════════════════
# DISPLAY HELPERS
# ═══════════════════════════════════════════════════════════════

def _format_entry(entry: Dict) -> str:
    port = entry["port"]
    svc = entry["service"] or "unknown"
    line = f"[{port}] {svc}"
    if entry["product"]:
        line += f" — {entry['product']}"
        if entry["version"]:
            line += f" {entry['version']}"
    if entry["info"]:
        line += f" ({entry['info']})"
    return line


# ═══════════════════════════════════════════════════════════════
# CLI PROMPTS
# ═══════════════════════════════════════════════════════════════

def _prompt_scan_mode() -> Tuple[ScanMode, Optional[str]]:
    print("\nSelect scan mode:")
    print("  [1] Quick scan (top 100 ports)")
    print("  [2] Standard scan (top 1000 ports)")
    print("  [3] Custom scan")

    while True:
        choice = input("Choice (1-3): ").strip()
        if choice == "1":
            return ScanMode.QUICK, None
        if choice == "2":
            return ScanMode.STANDARD, None
        if choice == "3":
            return ScanMode.CUSTOM, _prompt_custom_selection()
        print("Invalid choice")


def _prompt_custom_selection() -> str:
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


def _build_port_set(
    selector: PortSelector, mode: ScanMode, custom_spec: Optional[str],
) -> PortSet:
    if mode == ScanMode.QUICK:
        return selector.select_top_ports(100)
    if mode == ScanMode.STANDARD:
        return selector.select_top_ports(1000)
    # CUSTOM
    assert custom_spec is not None
    if custom_spec.startswith("category:"):
        category = custom_spec.split(":", 1)[1]
        return selector.select_by_category(category)
    return selector.parse_manual_ports(custom_spec)


# ═══════════════════════════════════════════════════════════════
# ENTRY POINT
# ═══════════════════════════════════════════════════════════════

if __name__ == "__main__":
    target = input("Enter target IP or hostname: ").strip()

    mode, custom_spec = _prompt_scan_mode()
    intensity = _prompt_intensity()

    probes = _get_probes()
    selector = PortSelector(probes)

    try:
        port_set = _build_port_set(selector, mode, custom_spec)
    except ValueError as e:
        print(f"Error: {e}")
        raise SystemExit(1)

    if len(port_set) == 0:
        print("Error: No valid ports to scan after filtering")
        raise SystemExit(1)

    open_ports = scan_ports(target, port_set, intensity=intensity)

    if open_ports:
        print(f"\nFound {len(open_ports)} open ports:")
        for entry in open_ports:
            print(_format_entry(entry))
            for cpe in entry["cpe"]:
                print(f"    {cpe}")
    else:
        print("No open ports found.")
