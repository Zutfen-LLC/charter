#!/usr/bin/env python3
"""Run the pinned Go source scan and emit only a sanitized maintenance result."""

from collections import Counter
from datetime import datetime
from http.client import HTTPException
import json
import os
from pathlib import Path
import re
import selectors
import signal
import subprocess
import tempfile
import time
from urllib.request import Request, urlopen


ROOT = Path(__file__).resolve().parents[1]
MODULE = "github.com/Zutfen-LLC/charter"
SCANNER = "v1.10.0"
GO = "go1.27.4"
DATABASE = "https://vuln.go.dev"
SCOPES = (
    ("source", ()),
    ("tests", ("-test",)),
    ("retention-tests", ("-tags", "retention_drill", "-test")),
)
MAX_STREAM = 32 * 1024 * 1024
SCAN_TIMEOUT = 300
REVISION = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?Z")
ADVISORY = re.compile(r"GO-[0-9]{4}-[0-9]{4,}")


class InvalidScan(ValueError):
    pass


def require(condition):
    if not condition:
        raise InvalidScan


def database_revision():
    url = DATABASE + "/index/db.json"
    request = Request(url, headers={"Accept": "application/json", "Cache-Control": "no-cache"})
    with urlopen(request, timeout=15) as response:
        require(response.geturl() == url)
        raw = response.read(4097)
    require(len(raw) <= 4096)
    payload = json.loads(raw)
    require(isinstance(payload, dict))
    revision = payload.get("modified")
    if not isinstance(revision, str) or not REVISION.fullmatch(revision):
        raise InvalidScan
    datetime.fromisoformat(revision.replace("Z", "+00:00"))
    return revision


def is_text(value):
    return isinstance(value, str) and bool(value)


def scan_counts(raw, revision):
    expected_config = {
        "protocol_version": "v1.0.0", "scanner_name": "govulncheck", "scanner_version": SCANNER,
        "db": DATABASE, "db_last_modified": revision, "go_version": GO,
        "scan_level": "symbol", "scan_mode": "source",
    }
    raw = raw.decode("utf-8", errors="strict")
    decoder = json.JSONDecoder()
    offset = 0
    configured = False
    loaded = False
    advisories = set()
    tiers = {}
    while True:
        # The Go encoder writes consecutive (often pretty-printed) JSON objects.
        while offset < len(raw) and raw[offset] in " \t\r\n":
            offset += 1
        if offset == len(raw):
            break
        message, offset = decoder.raw_decode(raw, offset)
        require(isinstance(message, dict) and len(message) == 1)
        kind, body = next(iter(message.items()))
        require(isinstance(body, dict))
        if not configured:
            require(kind == "config" and all(body.get(k) == v for k, v in expected_config.items()))
            configured = True
        elif kind == "SBOM":
            modules, roots = body.get("modules"), body.get("roots")
            require(not loaded and body.get("go_version") == GO)
            require(isinstance(modules, list) and all(
                isinstance(m, dict) and is_text(m.get("path")) for m in modules
            ) and {MODULE, "stdlib"} <= {m["path"] for m in modules})
            require(isinstance(roots, list) and bool(roots) and all(
                isinstance(r, str) and (r == MODULE or r.startswith(MODULE + "/")) for r in roots
            ))
            loaded = True
        elif kind == "osv":
            advisory = body.get("id")
            require(loaded and isinstance(advisory, str) and ADVISORY.fullmatch(advisory))
            advisories.add(advisory)
        elif kind == "finding":
            advisory, trace = body.get("osv"), body.get("trace")
            require(loaded and isinstance(advisory, str) and advisory in advisories)
            require(isinstance(trace, list) and bool(trace) and all(isinstance(f, dict) for f in trace))
            sink = trace[0]
            require(is_text(sink.get("module")))
            require(all(key not in sink or is_text(sink[key]) for key in ("package", "function")))
            require("function" not in sink or "package" in sink)
            # The pinned symbol scanner emits a vulnerable symbol first for a
            # call finding; package/module findings are single-frame records.
            tier = 2 if "function" in sink else 1 if "package" in sink else 0
            require(tier == 2 or len(trace) == 1)
            tiers[advisory] = max(tiers.get(advisory, 0), tier)
        else:
            require(kind == "progress")
    require(configured and loaded)
    counts = Counter(tiers.values())
    return counts[2], counts[1], counts[0]


def go_environment(bindir):
    return dict(os.environ, GOBIN=str(bindir), GOENV="off", GOWORK="off", GOTOOLCHAIN="local",
                GOPROXY="https://proxy.golang.org", GOSUMDB="sum.golang.org", GOPRIVATE="",
                GONOSUMDB="", GONOPROXY="", GOFLAGS="-mod=readonly", GOTELEMETRY="off")


def scanner_output(scanner, flags, env):
    args = [str(scanner), "-json", "-db=" + DATABASE, *flags, "./..."]
    deadline = time.monotonic() + SCAN_TIMEOUT
    raw = bytearray()
    with subprocess.Popen(args, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          env=env, start_new_session=True) as process:
        assert process.stdout is not None
        try:
            with selectors.DefaultSelector() as reader:
                reader.register(process.stdout, selectors.EVENT_READ)
                while True:
                    remaining = deadline - time.monotonic()
                    require(remaining > 0 and reader.select(remaining))
                    # Read at most one byte above the remaining budget. This
                    # distinguishes exact-cap EOF from overflow while running.
                    chunk = os.read(process.stdout.fileno(), min(65536, MAX_STREAM - len(raw) + 1))
                    if not chunk:
                        break
                    require(len(chunk) <= MAX_STREAM - len(raw))
                    raw.extend(chunk)
            status = process.wait(timeout=max(0, deadline - time.monotonic()))
        except BaseException:
            # Terminate the scanner and its Go child processes; the Popen
            # context closes the pipe and reaps the scanner before returning.
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            raise
    # JSON mode exits zero with findings. No nonzero subprocess status is
    # a vulnerability disposition, even if stdout parses.
    require(status == 0)
    return raw


def run_scopes(scanner, env, revision):
    return [(label, scan_counts(scanner_output(scanner, flags, env), revision)) for label, flags in SCOPES]


def main():
    stage = "scanner_install"
    try:
        with tempfile.TemporaryDirectory(prefix="charter-govulncheck-") as bindir:
            env = go_environment(bindir)
            subprocess.run(
                ["go", "install", "golang.org/x/vuln/cmd/govulncheck@" + SCANNER], cwd=ROOT,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env, timeout=180, check=True,
            )
            stage = "database_revision"
            revision = database_revision()
            stage = "scanner_execution_or_protocol"
            results = run_scopes(Path(bindir) / "govulncheck", env, revision)
            stage = "database_revision"
            require(database_revision() == revision)
    except (OSError, HTTPException, subprocess.SubprocessError, ValueError, RecursionError):
        print(f"scanner_failure: {stage}")
        return 2

    print(f"govulncheck={SCANNER} go={GO} db_last_modified={revision}")
    for label, (called, imported, required) in results:
        print(f"{label}: called={called} imported_not_called={imported} required_only={required}")
    if any(counts[0] for _, counts in results):
        print("verdict=called_findings")
        return 3
    print("verdict=findings" if any(any(counts) for _, counts in results) else "verdict=clean")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
