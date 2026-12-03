# SPDX-License-Identifier: Apache-2.0
import importlib.util
import json
from pathlib import Path
import unittest

SCRIPT = Path(__file__).resolve().parents[2] / "scripts/pp10-restore/summarize.py"
spec = importlib.util.spec_from_file_location("pp10_restore_summary", SCRIPT)
assert spec is not None and spec.loader is not None
summary = importlib.util.module_from_spec(spec)
spec.loader.exec_module(summary)


class RestoreReport(unittest.TestCase):
    def events(self):
        events = [{"Action": a, "Test": summary.TEST} for a in ("run", "pass")]
        for scenario in sorted(summary.expected_scenarios()):
            stale = scenario.startswith(("restored-stale-", "restored-fresh-continuation-"))
            unqualified = scenario.startswith("restored-original-cursor-") or scenario == "restored-current-positive"
            row = dict(scenario=scenario, path="lifecycle", readiness="ready", http_status=200 if stale else 0,
                       protected_output=stale, audit_allow_delta=int(stale), audit_deny_delta=0, audit_unknown_delta=0,
                       qualification="FAIL" if stale else "UNQUALIFIED" if unqualified else "PASS",
                       note="stale-copy-released-output" if stale else "no-independent-freshness-boundary")
            events.append({"Action": "output", "Test": summary.TEST,
                           "Output": "PP10_RESTORE_ROW " + json.dumps(row) + "\n"})
        return events

    def report(self, events):
        return summary.summarize("\n".join(json.dumps(e) for e in events))

    def test_successful_characterization_does_not_imply_product_go(self):
        report = self.report(self.events())
        self.assertEqual(report["product_verdict"], "NO-GO")
        self.assertEqual(report["row_count"], 42)
        self.assertEqual(report["qualification_counts"]["FAIL"], 6)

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
        events = self.events()
        for event in events:
            if "Output" in event:
                row = json.loads(event["Output"].removeprefix("PP10_RESTORE_ROW "))
                if row["scenario"] == "restored-stale-membership":
                    row["qualification"] = "PASS"
                    event["Output"] = "PP10_RESTORE_ROW " + json.dumps(row)
        with self.assertRaises(ValueError):
            self.report(events)

    def test_unproven_positive_cannot_be_claimed(self):
        events = self.events()
        for event in events:
            if "Output" in event:
                row = json.loads(event["Output"].removeprefix("PP10_RESTORE_ROW "))
                if row["scenario"] == "restored-current-positive":
                    row["http_status"] = 200
                    event["Output"] = "PP10_RESTORE_ROW " + json.dumps(row)
        with self.assertRaises(ValueError):
            self.report(events)

    def test_nonclosed_fields_are_rejected(self):
        events = self.events()
        row = json.loads(events[-1]["Output"].removeprefix("PP10_RESTORE_ROW "))
        row["private_trace"] = "not publishable"
        events[-1]["Output"] = "PP10_RESTORE_ROW " + json.dumps(row)
        with self.assertRaises(ValueError):
            self.report(events)
