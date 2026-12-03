import contextlib
from http.client import IncompleteRead
import importlib.util
import io
import json
import os
from pathlib import Path
import sys
import tempfile
from typing import Any
import unittest
from unittest.mock import patch


SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "ci-vuln-scan.py"
SENTINEL = "never-publish-this-private-trace"
REVISION = "2026-11-24T15:56:00Z"
SCANNER = '''#!/usr/bin/env python3
import json
import os
from pathlib import Path
import sys
import time
assert sys.argv[1:3] == ['-json', '-db=https://vuln.go.dev']
flags = {(): 'source', ('-test',): 'tests', ('-tags', 'retention_drill', '-test'): 'retention-tests'}
assert sys.argv[-1] == './...'
scope = flags[tuple(sys.argv[3:-1])]
sys.stderr.write(os.environ['VULN_TEST_SENTINEL'])
plan = json.loads(Path(os.environ['VULN_TEST_PLAN']).read_text())[scope]
sys.stdout.write(plan['stream'])
if plan.get('hold_open'):
    sys.stdout.flush()
    time.sleep(0.6)
    Path(os.environ['VULN_TEST_MARKER']).touch()
sys.exit(plan['status'])
'''
GO = '''#!/usr/bin/env python3
import os
from pathlib import Path
import shutil
import sys
assert sys.argv[1:] == ['install', 'golang.org/x/vuln/cmd/govulncheck@v1.10.0']
assert os.environ['GOTOOLCHAIN'] == 'local'
assert os.environ['GOENV'] == os.environ['GOWORK'] == 'off'
sys.stderr.write(os.environ['VULN_TEST_SENTINEL'])
print(os.environ['VULN_TEST_SENTINEL'])
if os.environ.get('VULN_TEST_INSTALL_FAIL'):
    sys.exit(1)
shutil.copy2(os.environ['VULN_TEST_SCANNER'], Path(os.environ['GOBIN']) / 'govulncheck')
'''


@contextlib.contextmanager
def capture_child_descriptors():
    with tempfile.TemporaryFile() as child_output:
        saved = [os.dup(fd) for fd in (1, 2)]
        try:
            for fd in (1, 2):
                os.dup2(child_output.fileno(), fd)
            yield child_output
        finally:
            for fd, original in enumerate(saved, start=1):
                os.dup2(original, fd)
                os.close(original)


def stream(*findings, revision=REVISION, config=None, sbom=True):
    cfg = {
        "protocol_version": "v1.0.0", "scanner_name": "govulncheck", "scanner_version": "v1.10.0",
        "db": "https://vuln.go.dev", "db_last_modified": revision, "go_version": "go1.27.4",
        "scan_level": "symbol", "scan_mode": "source",
    }
    cfg.update(config or {})
    messages: list[dict[str, Any]] = [{"config": cfg}, {"progress": {"message": SENTINEL}}]
    if sbom:
        messages.append({"SBOM": {
            "go_version": "go1.27.4", "roots": ["github.com/Zutfen-LLC/charter/example"],
            "modules": [{"path": "github.com/Zutfen-LLC/charter"}, {"path": "stdlib", "version": "v1.27.4"}],
        }})
    for osv in sorted({f["osv"] for f in findings}):
        messages.append({"osv": {"id": osv, "details": SENTINEL}})
    messages.extend({"finding": finding} for finding in findings)
    return "\n".join(json.dumps(message, indent=2) for message in messages)


def finding(osv, tier):
    frame: dict[str, Any] = {"module": "example.com/" + SENTINEL, "version": "v1.0.0"}
    if tier >= 1:
        frame["package"] = frame["module"] + "/pkg"
    if tier == 2:
        frame.update(function=SENTINEL, position={"filename": SENTINEL, "line": 123})
    trace = [frame]
    if tier == 2:
        trace.append({"module": "github.com/Zutfen-LLC/charter", "package": "github.com/Zutfen-LLC/charter/example", "function": SENTINEL})
    return {"osv": osv, "trace": trace}


class ScanTests(unittest.TestCase):
    def run_scan(self, *, custom=None, revisions=None, install_fail=False, limit=None, expect_stopped=False):
        spec = importlib.util.spec_from_file_location("ci_vuln_scan", SCRIPT)
        assert spec is not None and spec.loader is not None
        app = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(app)
        with tempfile.TemporaryDirectory() as scratch:
            scratch = Path(scratch)
            plan = {label: {"stream": stream(), "status": 0} for label in ("source", "tests", "retention-tests")}
            plan.update(custom or {})
            (scratch / "plan.json").write_text(json.dumps(plan), encoding="utf-8")
            for name, code in [("go", GO), ("fixture-scanner", SCANNER)]:
                (scratch / name).write_text(code, encoding="utf-8")
                (scratch / name).chmod(0o700)
            env = {
                "PATH": f"{scratch}:{os.environ['PATH']}", "VULN_TEST_PLAN": str(scratch / "plan.json"),
                "VULN_TEST_SCANNER": str(scratch / "fixture-scanner"), "VULN_TEST_SENTINEL": SENTINEL,
                "VULN_TEST_INSTALL_FAIL": "1" if install_fail else "",
                "VULN_TEST_MARKER": str(scratch / "scanner-finished"),
            }
            argv = [str(SCRIPT)]
            out, err = io.StringIO(), io.StringIO()
            with capture_child_descriptors() as child, patch.dict(os.environ, env), patch.object(sys, "argv", argv), \
                    patch.object(app, "MAX_STREAM", app.MAX_STREAM if limit is None else limit), \
                    patch.object(app, "database_revision", side_effect=revisions or [REVISION, REVISION]), \
                    contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                status = app.main()
                child.seek(0)
                self.assertFalse(child.read(1), "child process wrote to a public descriptor")
            if expect_stopped:
                self.assertFalse((scratch / "scanner-finished").exists(), "scanner was allowed to finish after crossing the output cap")
        self.assertNotIn(SENTINEL, out.getvalue() + err.getvalue())
        self.assertNotIn("GO-2026-", out.getvalue() + err.getvalue())
        self.assertEqual(err.getvalue(), "")
        return status, out.getvalue()

    def assert_failure(self, **options):
        status, out = self.run_scan(**options)
        self.assertEqual(status, 2)
        self.assertRegex(out, r"\Ascanner_failure: [a-z_]+\n\Z")

    def test_clean_reports_all_scopes_and_db_revision(self):
        status, out = self.run_scan()
        self.assertEqual(status, 0)
        self.assertIn("verdict=clean", out)
        self.assertIn(REVISION, out)
        for label in ("source", "tests", "retention-tests"):
            self.assertIn(f"{label}: called=0 imported_not_called=0 required_only=0", out)

    def test_findings_take_the_strongest_tier_without_duplicate_traces(self):
        a, b, c = (f"GO-2026-{i}" for i in range(1000, 1003))
        raw = stream(finding(a, 0), finding(a, 2), finding(a, 2), finding(a, 0),
                     finding(b, 1), finding(b, 0), finding(c, 0))
        status, out = self.run_scan(custom={"retention-tests": {"stream": raw, "status": 0}})
        self.assertEqual(status, 3)
        self.assertIn("verdict=called_findings", out)
        self.assertIn("retention-tests: called=1 imported_not_called=1 required_only=1", out)

    def test_findings_without_calls_are_distinct_from_clean(self):
        raw = stream(finding("GO-2026-1000", 1), finding("GO-2026-1001", 0))
        status, out = self.run_scan(custom={"tests": {"stream": raw, "status": 0}})
        self.assertEqual(status, 0)
        self.assertIn("verdict=findings", out)
        self.assertIn("tests: called=0 imported_not_called=1 required_only=1", out)

    def test_nonzero_scanner_exit_cannot_publish_partial_or_clean_summary(self):
        for status in (1, 3):
            with self.subTest(status=status):
                self.assert_failure(custom={"retention-tests": {"stream": stream(), "status": status}})

    def test_invalid_streams_cannot_count_as_clean(self):
        for raw in ("", stream(sbom=False), stream() + "\n{", stream(config={"go_version": SENTINEL}),
                    stream(config={"scanner_version": SENTINEL}), stream(config={"scan_level": "module"}),
                    stream({"osv": "GO-2026-1000", "trace": []}), stream(config={"db": SENTINEL})):
            with self.subTest(length=len(raw)):
                self.assert_failure(custom={"source": {"stream": raw, "status": 0}})

    def test_install_failure_does_not_publish_diagnostics(self):
        self.assert_failure(install_fail=True)

    def test_database_mismatch_or_rollover_cannot_count_as_clean(self):
        old = "2026-11-23T15:56:00Z"
        self.assert_failure(custom={"tests": {"stream": stream(revision=old), "status": 0}})
        self.assert_failure(revisions=[REVISION, "2026-11-25T15:56:00Z"])

    def test_database_unavailable_does_not_publish_diagnostics(self):
        for error in (OSError(SENTINEL), IncompleteRead(SENTINEL.encode())):
            with self.subTest(error_type=type(error).__name__):
                self.assert_failure(revisions=[error])

    def test_output_at_limit_still_gets_a_verdict(self):
        status, out = self.run_scan(limit=len(stream().encode()))
        self.assertEqual(status, 0)
        self.assertIn("verdict=clean", out)

    def test_output_over_limit_is_stopped_before_scanner_completion(self):
        raw = stream() + " "
        self.assert_failure(limit=len(raw.encode()) - 1, expect_stopped=True,
                            custom={"source": {"stream": raw, "status": 0, "hold_open": True}})
