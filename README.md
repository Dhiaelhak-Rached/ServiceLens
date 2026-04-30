# V2 Network Port Scanner

A multithreaded TCP port scanner with Nmap-style service and version
detection.

## Quick start

```bash
pip install -r requirements.txt
python scanner.py
```

The scanner prompts for a target host and a port range, opens TCP
connections in a thread pool, and identifies the service on each open
port using the bundled Nmap probe database.

## Service detection

Detection is implemented in the `nmap_probes/` package and follows the
same model as `nmap -sV`:

| Module | Responsibility |
| --- | --- |
| `nmap_probes/parser.py`  | Strict line-driven parser for `nmap-service-probes` |
| `nmap_probes/matcher.py` | Lazy regex compilation + version-info template substitution |
| `nmap_probes/runner.py`  | Probe selection (NULL → port/rarity-filtered → soft fallthrough) |
| `scanner.py`             | Orchestrator (thread pool, socket lifecycle, output) |

### Probe database

The vendored database lives at:

```
data/nmap-service-probes(.txt)
```

It is the `nmap-service-probes` file shipped with the Nmap project, and
covers ~190 probes / ~12,000 match patterns across protocols like SSH,
HTTP(S), MySQL, PostgreSQL, Redis, MongoDB, RDP, LDAP, and many more.

The file is **vendored** — it is not fetched at runtime. If it is
missing the scanner exits at startup with a clear `FileNotFoundError`.

#### Updating the vendored file

```bash
# From the project root:
curl -fsSLo data/nmap-service-probes.txt \
  https://svn.nmap.org/nmap/nmap-service-probes
```

After updating, run the test suite to confirm the parser still accepts
every directive used in the new revision:

```bash
python -m pytest tests/test_parser.py
```

If a new directive has been introduced upstream, the parser will fail
loudly with `ProbeFileError: Unknown directive '<name>' at line N`. Add
the directive to `_SUPPORTED_DIRECTIVES` in `nmap_probes/parser.py` and
extend the parser to handle it.

#### License

The probe database is **not** original to this project. It is © Insecure.Com
LLC and is distributed under the **Nmap Public Source License (NPSL)** —
see [`NOTICE`](./NOTICE) and <https://nmap.org/data/LICENSE>. The Python
source code in this repository is licensed separately.

### Intensity

`runner.detect_service` accepts an `intensity` parameter (1–9, default
**7** to match Nmap's `--version-intensity` default). Probes whose
rarity exceeds the intensity threshold are skipped *unless* the target
port appears in the probe's explicit `ports` set.

| Intensity | Effect |
| --- | --- |
| 1 | Only the most common probes (rarity ≤ 1) and per-port-targeted probes. Fastest. |
| 7 | Default. Catches the vast majority of services without exhausting every rare probe. |
| 9 | Try every probe regardless of rarity. Slowest. |

The CLI does not yet expose this flag; pass it directly when calling
`detect_service` from Python:

```python
from nmap_probes import detect_service, load_probes
probes = load_probes("data/nmap-service-probes.txt")
result = detect_service(sock, port, probes, intensity=9)
```

## Testing

```bash
pip install pytest pytest-cov
python -m pytest tests/ --cov=nmap_probes --cov=scanner
```

The suite is fully offline — no test opens a network socket. Sockets
are replaced with a small fake throughout. The vendored probe file is
read from disk to validate that the parser handles every directive in
the real corpus.

## Future work

The following Nmap features are recognised by the parser but **not yet
acted on at runtime**, or are partially supported. Patches welcome.

### Version-template helpers
- **`$I(N,"<")` / `$I(N,">")`** — byte-order integer extraction. 12
  matches in the current probe file use this. The matcher currently
  raises `NotImplementedError` for this helper, catches it, logs a
  warning, and skips the affected match. Implementing this would
  require parsing the captured bytes as a big- or little-endian integer
  and substituting its decimal representation.
- Any other `$<helper>` we have not seen yet falls into the same
  skip-and-warn path.

### Probe-database directives
- **`Exclude`** — parsed and validated, but the runner does not skip
  excluded ports. The information is currently discarded.
- **`sslports`** — parsed but unused. A real implementation would wrap
  the socket in a TLS handshake before running probes for these ports.
- **`tcpwrappedms`** — parsed but unused. Nmap uses this to flag ports
  that close immediately after `connect()` as `tcpwrapped`.
- **`fallback`** — parsed but unused. On a probe miss, Nmap retries
  with the named fallback probes' match patterns; the runner currently
  stops after the first miss.

### Probe-line modifiers
- **`no-payload`** and **`source=<port>`** are accepted on the `Probe`
  line and discarded (they are UDP-scan hints irrelevant to TCP). Any
  other trailing modifier raises `ProbeFileError`.

### Pattern compatibility
- ~7 patterns in the current probe file fail to compile as PCRE:
  - 3 use Tcl-style `{...}` literal braces that are invalid in PCRE.
  - 4 contain non-latin-1 source characters.

  Each is logged once with the probe and pattern, then skipped — the
  rest of the pipeline continues normally.

### Runner architecture
- **Single socket reuse** — `runner.detect_service` reuses one TCP
  connection across all probes. The NULL probe (banner read) works
  cleanly, but probes 2..N may receive nothing if the server closed
  after responding to the NULL phase. Real Nmap reconnects per probe;
  changing this here would require a new `(host, port)` factory
  parameter on `detect_service`.
- **Soft-match service narrowing** locks to the *first* soft-matched
  service. Subsequent probes that could refine to a different service
  are not tried.

### CLI ergonomics
- No `--intensity`, `--probe-file`, `--threads`, or `--timeout` flags;
  the script uses interactive prompts and hard-coded defaults.
- No JSON / structured output mode.
