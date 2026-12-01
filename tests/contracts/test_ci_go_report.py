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
GO_STREAMS = Path(__file__).resolve().parent / "go_streams"
# Actual `go test -json -count=1` streams captured from go1.24.7
# (golang:1.24.7-bookworm; capture commands and image digest live in the PR
# round evidence). go test emits identities verbatim: subtest names keep
# their punctuation ("retention=locked") and duplicate sibling names gain
# Go's "#01" sequence suffix.
EQUALS_STREAM = GO_STREAMS / "go1.24.7-retention-locked.jsonl"
HASH_STREAM = GO_STREAMS / "go1.24.7-same-siblings.jsonl"


def event(action, test=None, package=PKG, **fields):
    return dict(Action=action, Package=package, **({"Test": test} if test else {}), **fields)


def passed():
    return [event("start"), event("run", PARENT), event("run", LEAF),
            event("pass", LEAF), event("pass", PARENT), event("pass")]


class GoReportTest(unittest.TestCase):
    def report(self, events=(), *, status=0, packages=(PKG,),
               required_rows=(LEAF,), stream_file=None):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            stream, required, selected, summary = (root / name for name in
                                                    ("events", "required", "packages", "summary"))
            if stream_file is None:
                stream.write_text("".join(e if isinstance(e, str) else json.dumps(e) + "\n"
                                          for e in events))
            else:
                stream = Path(stream_file)
            required.write_text("[internal/example]\n"
                                + "".join(f"{row}\n" for row in required_rows))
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

    def test_go_stream_punctuation_name_passes(self):
        rc, text = self.report(stream_file=EQUALS_STREAM,
                               required_rows=("TestPlainRequired/required",
                                              "TestPunctuationNames/retention=locked"))
        self.assertEqual(rc, 0, text)
        self.assertIn("Coverage verdict: PASS", text)
        self.assertIn("2/2 mandatory PostgreSQL cases passed", text)
        self.assertIn("Runtime skips: 0 expected, 0 unexpected", text)

    def test_go_stream_duplicate_suffix_names_pass(self):
        rc, text = self.report(stream_file=HASH_STREAM,
                               required_rows=("TestPlainRequired/required",
                                              "TestDuplicateNames/same",
                                              "TestDuplicateNames/same#01"))
        self.assertEqual(rc, 0, text)
        self.assertIn("Coverage verdict: PASS", text)
        self.assertIn("3/3 mandatory PostgreSQL cases passed", text)

    def test_duplicate_suffix_names_are_distinct_identities(self):
        # Requiring one sibling stays green while both run, and a required
        # case that never ran stays missing: "#01" is part of the identity.
        rc, text = self.report(stream_file=HASH_STREAM,
                               required_rows=("TestPlainRequired/required",
                                              "TestDuplicateNames/same"))
        self.assertEqual(rc, 0, text)
        self.assertIn("2/2 mandatory PostgreSQL cases passed", text)
        rc, text = self.report(stream_file=HASH_STREAM,
                               required_rows=("TestPlainRequired/required",
                                              "TestDuplicateNames/same#02"))
        self.assertEqual(rc, 1, text)
        self.assertIn("TestDuplicateNames/same#02: missing", text)

    def test_punctuation_name_is_required_and_matched_exactly(self):
        leaf = PARENT + "/retention=locked"
        rows = [event("start"), event("run", PARENT), event("run", leaf),
                event("pass", leaf), event("pass", PARENT), event("pass")]
        rc, text = self.report(rows, required_rows=(leaf,))
        self.assertEqual(rc, 0, text)
        self.assertIn("1/1 mandatory PostgreSQL cases passed", text)
        near_miss = PARENT + "/retention"
        rows = [event("start"), event("run", PARENT), event("run", near_miss),
                event("pass", near_miss), event("pass", PARENT), event("pass")]
        rc, text = self.report(rows, required_rows=(leaf,))
        self.assertEqual(rc, 1, text)
        self.assertIn(f"{leaf}: missing", text)

    def test_backtick_name_renders_inside_the_code_span(self):
        guarded = PARENT + "/gain`t"
        rows = [event("start"), event("run", PARENT), event("run", guarded),
                event("output", guarded, Output="    pg_test.go:7: postgres://u:***@db/db\n"),
                event("skip", guarded), event("pass", PARENT), event("pass")]
        rc, text = self.report(rows, required_rows=(guarded,))
        self.assertEqual(rc, 1, text)
        self.assertIn(f"{guarded}: skipped", text)
        # The fence must outrank the backtick inside the name, and the raw
        # output behind the skip is still withheld from the summary.
        self.assertIn("- Unexpected skip `` ", text)
        self.assertIn("reason withheld", text)
        self.assertNotIn("postgres://u", text)
        self.assertNotIn("PRIVATE", text)

    def test_malformed_names_fail_closed(self):
        for name in ("TestPostgres/bad name", "TestPostgres/bad\tname",
                     "TestPostgres/bad\nname", "", 42):
            rows = [event("start"),
                    {"Action": "run", "Package": PKG, "Test": name},
                    {"Action": "pass", "Package": PKG, "Test": name},
                    event("pass")]
            with self.subTest(name=name):
                rc, text = self.report(rows)
                self.assertEqual(rc, 1, text)
                self.assertIn("Event stream invalid or incomplete", text)
        for row in ("Test Postgres", "TestPostgres/bad name", "TestPostgres/bad\x07name"):
            with self.subTest(row=row):
                rc, text = self.report(passed(), required_rows=(row,))
                self.assertEqual(rc, 1, text)
                self.assertIn("invalid or duplicate coverage inventory row", text)
