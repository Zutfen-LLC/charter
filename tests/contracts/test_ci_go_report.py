"""Focused fixtures for the ordinary CI reporting CLI (no Go or DB needed)."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[2] / "scripts/ci-go-report.py"
PKG = "github.com/Zutfen-LLC/charter/internal/example"
EMPTY = PKG + "/empty"
PARENT = "TestPostgres"
LEAF = PARENT + "/required"


def event(action, test=None, package=PKG, **fields):
    return dict(Action=action, Package=package, **({"Test": test} if test else {}), **fields)


def passed():
    return [event("start"), event("run", PARENT), event("run", LEAF),
            event("pass", LEAF), event("pass", PARENT), event("pass")]


class GoReportTest(unittest.TestCase):
    def report(self, events, *, status=0, packages=(PKG,)):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            stream, required, selected, summary = (root / name for name in
                                                    ("events", "required", "packages", "summary"))
            stream.write_text("".join(e if isinstance(e, str) else json.dumps(e) + "\n"
                                      for e in events))
            required.write_text(f"[internal/example]\n{LEAF}\n")
            selected.write_text("\n".join(packages) + "\n")
            result = subprocess.run([sys.executable, str(SCRIPT), str(stream), str(status),
                                     str(selected), "--required", str(required)],
                                    env={**os.environ, "GITHUB_STEP_SUMMARY": str(summary)},
                                    capture_output=True, text=True, check=False)
            return result.returncode, summary.read_text() if summary.exists() else result.stderr

    def test_exact_leaf_pass(self):
        rc, text = self.report(passed())
        self.assertEqual(rc, 0, text)
        self.assertIn("1/1 mandatory PostgreSQL cases passed", text)

    def test_passing_parent_does_not_cover_omitted_leaf(self):
        rc, text = self.report(passed()[:2] + passed()[4:])
        self.assertEqual(rc, 1, text)
        self.assertIn(f"{LEAF}: missing", text)

    def test_no_db_skip_fails_even_if_go_passed(self):
        rows = passed()
        rows[3:4] = [event("output", LEAF, Output="    pg_test.go:17: CHARTER_TEST_DATABASE_URL not set; skipping DB test\n"),
                     event("skip", LEAF)]
        rc, text = self.report(rows)
        self.assertEqual(rc, 1, text)
        self.assertIn("Go exit: 0", text)
        self.assertIn(f"{LEAF}: skipped", text)
        self.assertIn("CHARTER_TEST_DATABASE_URL not set; skipping DB test", text)

    def test_nonruntime_exclusions_are_not_skips(self):
        rows = passed() + [event("start", package=EMPTY),
                           event("output", package=EMPTY, Output=f"?\t{EMPTY}\t[no test files]\n"),
                           event("skip", package=EMPTY)]
        rc, text = self.report(rows, packages=(PKG, EMPTY))
        self.assertEqual(rc, 0, text)
        self.assertIn("Runtime skips: 0 expected, 0 unexpected", text)
        self.assertIn("Packages with no test files: 1", text)
        self.assertIn("Build-tag exclusions", text)
        self.assertIn("compile-only", text)

    def test_unexpected_runtime_skip_is_visible_and_safe(self):
        rows = passed()
        rows[-1:-1] = [event("run", "TestOptional"),
                       event("output", "TestOptional", Output="    app_test.go:29: postgres://alice:PRIVATE@db/db\n"),
                       event("skip", "TestOptional")]
        rc, text = self.report(rows)
        self.assertEqual(rc, 0, text)
        self.assertIn("Runtime skips: 0 expected, 1 unexpected", text)
        self.assertIn("TestOptional", text)
        self.assertIn("app_test.go:29", text)
        self.assertIn("reason withheld", text)
        self.assertNotIn("PRIVATE", text)

    def test_missing_malformed_or_incomplete_events_fail_closed(self):
        for rows, packages in [(passed() + ['{"Action":\n'], (PKG,)),
                               (passed() + ['{}\n'], (PKG,)),
                               (passed()[:-1] + [json.dumps(passed()[-1])], (PKG,)),
                               (passed()[:-1] + [event("output"), event("pass")], (PKG,)),
                               (passed() + [event("run", "TestTooLate")], (PKG,)),
                               (passed()[:-1], (PKG,)),
                               (passed(), (PKG, EMPTY)),
                               (passed()[:2] + passed()[3:], (PKG,)),
                               (passed()[:1] + passed()[2:4] + passed()[5:], (PKG,)),
                               (passed()[:-1] + [event("output", Output=f"?\t{PKG}\t[no test files]\n"),
                                                 event("skip")], (PKG,)),
                               ([], (PKG,))]:
            with self.subTest(rows=rows, packages=packages):
                rc, text = self.report(rows, packages=packages)
                self.assertEqual(rc, 1, text)
                self.assertIn("Event stream invalid or incomplete", text)
                self.assertNotIn("Coverage verdict: PASS", text)

    def test_nonzero_go_status_is_preserved(self):
        rc, text = self.report(passed(), status=42)
        self.assertEqual(rc, 42, text)
        self.assertIn("Go exit: 42", text)
        self.assertNotIn("Coverage verdict: PASS", text)

    def test_failed_test_diagnostic_contains_location_not_payload(self):
        rows = passed()
        rows[3:] = [event("output", LEAF, Output="    pg_test.go:43: password=PRIVATE\n"),
                    event("fail", LEAF), event("fail", PARENT), event("fail")]
        rc, text = self.report(rows, status=1)
        self.assertEqual(rc, 1, text)
        self.assertIn(f"{LEAF}: failed", text)
        self.assertIn("pg_test.go:43", text)
        self.assertNotIn("PRIVATE", text)

    def test_interleaved_build_failure_does_not_hide_runtime_skip(self):
        rows = passed()
        rows[-1:-1] = [{"Action": "build-output", "ImportPath": EMPTY, "Output": "PRIVATE"},
                       {"Action": "build-fail", "ImportPath": EMPTY},
                       event("run", "TestOptional"), event("skip", "TestOptional")]
        rows.extend([event("start", package=EMPTY), event("fail", package=EMPTY)])
        rc, text = self.report(rows, status=1, packages=(PKG, EMPTY))
        self.assertEqual(rc, 1, text)
        self.assertIn("Failed build", text)
        self.assertIn("Runtime skips: 0 expected, 1 unexpected", text)
        self.assertNotIn("PRIVATE", text)
