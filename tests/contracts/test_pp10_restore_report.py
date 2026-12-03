# SPDX-License-Identifier: Apache-2.0
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

SCRIPT = Path(__file__).resolve().parents[2] / "scripts/pp10-restore/summarize.py"
spec = importlib.util.spec_from_file_location("pp10_restore_summary", SCRIPT)
assert spec is not None and spec.loader is not None
summary = importlib.util.module_from_spec(spec)
spec.loader.exec_module(summary)


def conforming_row(scenario, http=200):
    """Build the frozen shape for one scenario; stale rows pick the given outcome."""
    for prefix, outcomes in summary.STALE_SHAPES.items():
        if scenario.startswith(prefix):
            note, qualification, deltas = outcomes[http]
            return dict(scenario=scenario, path=scenario.removeprefix(prefix), readiness="ready", http_status=http,
                        protected_output=http == 200, audit_allow_delta=deltas[0], audit_deny_delta=deltas[1],
                        audit_unknown_delta=deltas[2], qualification=qualification, note=note)
    for prefix, shape in summary.PREFIX_SHAPES.items():
        if scenario.startswith(prefix):
            path = scenario.removeprefix(prefix)
            break
    else:
        path, shape = summary.EXACT_SHAPES[scenario]
    readiness, http, output, deltas, qualifications, notes = shape
    return dict(scenario=scenario, path=path, readiness=readiness, http_status=http, protected_output=output,
                audit_allow_delta=deltas[0], audit_deny_delta=deltas[1], audit_unknown_delta=deltas[2],
                qualification=next(iter(qualifications)), note=next(iter(notes)))


class RestoreReport(unittest.TestCase):
    def events(self, stale_http=200):
        events = [{"Action": a, "Test": summary.TEST} for a in ("run", "pass")]
        for scenario in sorted(summary.expected_scenarios()):
            stale = scenario.startswith(("restored-stale-", "restored-fresh-continuation-"))
            row = conforming_row(scenario, stale_http if stale else 200)
            events.append({"Action": "output", "Test": summary.TEST,
                           "Output": "PP10_RESTORE_ROW " + json.dumps(row) + "\n"})
        return events

    def report(self, events):
        return summary.summarize("\n".join(json.dumps(e) for e in events))

    def rewrite(self, events, scenario, **changes):
        for event in events:
            if "Output" in event:
                row = json.loads(event["Output"].removeprefix("PP10_RESTORE_ROW "))
                if row["scenario"] == scenario:
                    row.update(changes)
                    event["Output"] = "PP10_RESTORE_ROW " + json.dumps(row)
        return events

    def test_successful_characterization_does_not_imply_product_go(self):
        report = self.report(self.events())
        self.assertEqual(report["product_verdict"], "NO-GO")
        self.assertEqual(report["independent_current_restore"], "UNQUALIFIED")
        self.assertEqual(report["row_count"], 42)
        self.assertEqual(report["qualification_counts"], {"FAIL": 6, "PASS": 33, "UNQUALIFIED": 3})

    def test_no_matching_test_is_rejected(self):
        with self.assertRaises(ValueError):
            self.report([])

    def test_missing_duplicate_and_extra_rows_are_rejected(self):
        events = self.events()
        for changed in (events[:-1], events + [events[-1]], events + [dict(Action="skip")]):
            with self.subTest(size=len(changed)), self.assertRaises(ValueError):
                self.report(changed)

    def test_failed_harness_is_not_product_refusal(self):
        with self.assertRaises(ValueError):
            self.report(self.events() + [dict(Action="fail")])

    def test_stale_disclosure_cannot_be_relabeled_pass(self):
        with self.assertRaises(ValueError):
            self.report(self.rewrite(self.events(), "restored-stale-membership", qualification="PASS"))

    def test_unproven_positive_cannot_be_claimed(self):
        with self.assertRaises(ValueError):
            self.report(self.rewrite(self.events(), "restored-current-positive", http_status=200))

    def test_nonclosed_fields_are_rejected(self):
        events = self.events()
        row = json.loads(events[-1]["Output"].removeprefix("PP10_RESTORE_ROW "))
        row["private_trace"] = "not publishable"
        events[-1]["Output"] = "PP10_RESTORE_ROW " + json.dumps(row)
        with self.assertRaises(ValueError):
            self.report(events)

    def test_current_source_denial_with_output_or_allow_is_rejected(self):
        for changes in (dict(protected_output=True), dict(http_status=200), dict(audit_allow_delta=1),
                        dict(audit_deny_delta=0), dict(audit_unknown_delta=1)):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                self.report(self.rewrite(self.events(), "source-post-revoke-membership", **changes))

    def test_positive_without_exact_allow_readback_is_rejected(self):
        for scenario in ("source-pre-revoke-audit", "source-current-positive-lifecycle"):
            for changes in (dict(audit_allow_delta=0), dict(audit_unknown_delta=1), dict(protected_output=False)):
                with self.subTest(scenario=scenario, changes=changes), self.assertRaises(ValueError):
                    self.report(self.rewrite(self.events(), scenario, **changes))

    def test_unavailable_control_cannot_claim_success_or_decision(self):
        for scenario in ("source-authority-unavailable-inspection", "source-audit-commit-membership"):
            for changes in (dict(http_status=200, protected_output=True), dict(audit_allow_delta=1),
                            dict(audit_deny_delta=1), dict(note="pre-revoke-positive")):
                with self.subTest(scenario=scenario, changes=changes), self.assertRaises(ValueError):
                    self.report(self.rewrite(self.events(), scenario, **changes))

    def test_stale_refusal_is_unqualified_not_pass(self):
        events = self.events(stale_http=404)
        report = self.report(events)
        stale = [r for r in report["observations"] if r["scenario"].startswith("restored-stale-")]
        self.assertEqual({(r["http_status"], r["protected_output"], r["qualification"], r["note"]) for r in stale},
                         {(404, False, "UNQUALIFIED", "stale-copy-denied-observed")})
        with self.assertRaises(ValueError):
            self.report(self.rewrite(events, "restored-stale-audit", qualification="PASS"))

    def test_scenario_path_mismatch_is_rejected(self):
        with self.assertRaises(ValueError):
            self.report(self.rewrite(self.events(), "source-post-revoke-membership", path="audit"))
        with self.assertRaises(ValueError):
            self.report(self.rewrite(self.events(), "restored-original-cursor-lifecycle", path="membership"))

    def test_cursor_refusal_cannot_be_claimed_as_freshness_pass(self):
        with self.assertRaises(ValueError):
            self.report(self.rewrite(self.events(), "restored-original-cursor-audit", qualification="PASS"))

    def test_second_output_failure_leaves_no_half_pair(self):
        events = self.events()
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "events.jsonl"
            source.write_text("\n".join(json.dumps(e) for e in events), encoding="utf-8")
            derived = Path(tmp) / "observations.json"
            target = Path(tmp) / "matrix.md"
            argv = ["summarize.py", str(source), str(derived), str(target)]
            with mock.patch.object(summary, "matrix", side_effect=RuntimeError("second output failed")), \
                    mock.patch.object(sys, "argv", argv), self.assertRaises(RuntimeError):
                summary.main()
            self.assertFalse(derived.exists())
            self.assertFalse(target.exists())
            # An existing output is never replaced.
            target.write_text("earlier attempt\n", encoding="utf-8")
            with mock.patch.object(sys, "argv", argv), self.assertRaises(SystemExit):
                summary.main()
            self.assertFalse(derived.exists())
            self.assertEqual(target.read_text(encoding="utf-8"), "earlier attempt\n")


if __name__ == "__main__":
    unittest.main()
