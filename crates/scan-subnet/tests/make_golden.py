#!/usr/bin/env python3
"""Generate golden stdout/stderr for the scan-subnet parity fixture.

Runs the real scan-subnet.py against an httpx MockTransport serving canned
/shelly responses for 192.168.50.57-.62 (192.168.50.56/29) and writes
stdout/stderr to tests/golden/. The Rust integration test in parity.rs
replays the same fixture against the Rust implementation and asserts byte
equality of the CSV output.

The Python reference implementation lives in a separate repository. Point
SHELLY_FLEET_PY at it (default: ../shelly-fleet next to this repository).

Usage (from the repository root):
    "$(realpath ../shelly-fleet)/.venv/bin/python" crates/scan-subnet/tests/make_golden.py
    SHELLY_FLEET_PY=/path/to/shelly-fleet python3 crates/scan-subnet/tests/make_golden.py
(Requires httpx, e.g. the Python repo's virtualenv.)
"""

from __future__ import annotations

import importlib.util
import io
import json
import sys
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

import httpx

import os

RUST_REPO_ROOT = Path(__file__).resolve().parents[3]
REPO_ROOT = Path(
    os.environ.get("SHELLY_FLEET_PY", RUST_REPO_ROOT.parent / "shelly-fleet")
).resolve()
if not (REPO_ROOT / "scan-subnet.py").is_file():
    sys.exit(f"scan-subnet.py not found under {REPO_ROOT}; set SHELLY_FLEET_PY")
sys.path.insert(0, str(REPO_ROOT))
GOLDEN = Path(__file__).parent / "golden"

RESPONSES: dict[str, tuple[int, str]] = {
    "http://192.168.50.57/shelly": (404, "not found"),
    "http://192.168.50.58/shelly": (200, "this is not json"),
    # Gen2, auth enabled, name contains a comma (CSV quoting)
    "http://192.168.50.59/shelly": (
        200,
        json.dumps({"gen": 2, "model": "SNSW-001P16EU", "app": "switch",
                    "id": "shellyplus1pm-59", "ver": "1.3.0", "auth_en": True,
                    "name": "Kitchen, Big"}),
    ),
    # Gen1
    "http://192.168.50.60/shelly": (
        200,
        json.dumps({"type": "SHSW-1", "mac": "112233445566", "fw": "20241002", "auth": False}),
    ),
    # Gen4, auth enabled, no name
    "http://192.168.50.61/shelly": (
        200,
        json.dumps({"gen": 4, "model": "S4SW-001P16EU", "app": "switch",
                    "id": "shellypro4-61", "ver": "1.4.0", "auth_en": True}),
    ),
    # Gen2, sparse payload (missing auth_en/name/ver/id)
    "http://192.168.50.62/shelly": (
        200,
        json.dumps({"gen": 2, "model": "SNPL-00112UK", "app": "plug"}),
    ),
}


def load_scan_module():
    spec = importlib.util.spec_from_file_location("scan_subnet", REPO_ROOT / "scan-subnet.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def main() -> None:
    scan = load_scan_module()

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        status, body = RESPONSES.get(url, (404, "not found"))
        return httpx.Response(status, text=body)

    transport = httpx.MockTransport(handler)
    real_client = httpx.AsyncClient

    class PatchedClient(real_client):
        def __init__(self, *args, **kwargs):
            kwargs["transport"] = transport
            super().__init__(*args, **kwargs)

    httpx.AsyncClient = PatchedClient
    try:
        for argv in (["scan-subnet.py", "192.168.50.56/29", "-v"],
                     ["scan-subnet.py", "192.168.50.56/29"]):
            out, err = io.StringIO(), io.StringIO()
            sys.argv = argv
            with redirect_stdout(out), redirect_stderr(err):
                import asyncio
                asyncio.run(scan.main())
            suffix = "verbose" if "-v" in argv else "quiet"
            (GOLDEN / f"scan_subnet_{suffix}.stdout").write_text(out.getvalue(), encoding="utf-8")
            (GOLDEN / f"scan_subnet_{suffix}.stderr").write_text(err.getvalue(), encoding="utf-8")
    finally:
        httpx.AsyncClient = real_client

    # Show summary: order is nondeterministic for stderr under concurrency, so
    # stderr is compared as a sorted line multiset by the Rust test.
    print("golden files written to", GOLDEN)


if __name__ == "__main__":
    main()
