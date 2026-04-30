"""
Demo script: load the mini probe fixture and print every field so you
can see exactly what the parser produces without reading code.

Run from the repo root:
    python tests/demo_parser_output.py
"""

from __future__ import annotations

from pathlib import Path

import sys
from pathlib import Path

# Ensure the repo root is on the path so `import nmap_probes` works
# regardless of where the script is executed from.
REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from nmap_probes.parser import load_probes


def main() -> None:
    # Try the real probe file first, fall back to the mini fixture.
    repo_root = Path(__file__).resolve().parent.parent
    real_file = repo_root / "data" / "nmap-service-probes.txt"
    fixture = (
        real_file
        if real_file.exists()
        else repo_root / "tests" / "fixtures" / "mini_probes.txt"
    )

    probes = load_probes(fixture)

    print(f"Loaded {len(probes)} probe(s) from {fixture}\n")

    for idx, probe in enumerate(probes, start=1):
        print(f"{'=' * 60}")
        print(f"Probe #{idx}: {probe.name}")
        print(f"{'=' * 60}")
        print(f"  protocol        : {probe.protocol}")
        print(f"  payload (bytes) : {probe.payload!r}")
        print(f"  payload (hex)   : {probe.payload.hex()}")
        print(f"  rarity          : {probe.rarity}")
        print(f"  ports           : {sorted(probe.ports) if probe.ports else '—'}")
        print(
            f"  ssl_ports       : {sorted(probe.ssl_ports) if probe.ssl_ports else '—'}"
        )
        print(f"  total_wait_ms   : {probe.total_wait_ms}")
        print(f"  tcp_wrapped_ms  : {probe.tcp_wrapped_ms}")
        print(f"  fallbacks       : {probe.fallbacks if probe.fallbacks else '—'}")
        print(f"  matches count   : {len(probe.matches)}")

        for m_idx, match in enumerate(probe.matches, start=1):
            print(f"\n  --- Match #{m_idx} ---")
            print(f"    service       : {match.service}")
            print(f"    is_soft       : {match.is_soft}")
            print(f"    pattern       : {match.pattern}")
            print(f"    pattern_flags : {match.pattern_flags!r}")
            print(f"    version_info  :")
            for key in ("p", "v", "i", "h", "o", "d"):
                val = match.version_info.get(key)
                if val is not None:
                    print(f"      {key} = {val}")
            cpes = match.version_info.get("cpe", [])
            if cpes:
                for cpe in cpes:
                    print(f"      cpe = {cpe}")
            else:
                print(f"      cpe = —")

        print()

    print("Done.")


if __name__ == "__main__":
    main()
