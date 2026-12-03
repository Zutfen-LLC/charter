#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Project closed-label restore observations; a passing harness is not P10 GO."""
import argparse
import collections
import json
from pathlib import Path

TEST = "TestSyntheticRestoreStaleAuthorizationCharacterization"
PATHS = ("membership", "inspection", "lifecycle", "audit")
FIELDS = {"scenario", "path", "readiness", "http_status", "protected_output",
          "audit_allow_delta", "audit_deny_delta", "audit_unknown_delta",
          "qualification", "note"}
NOTES = {"aliased-serving-pools-refused", "authority-query-error-no-output",
         "audit-insert-failure-no-output", "audit-commit-failure-no-output",
         "audit-suppressed-no-output", "current-source-deny",
         "revoked-source-cursor-denied", "post-revoke-current-grant",
         "stale-copy-released-output", "stale-copy-denied-observed",
         "restart-cursor-key-not-freshness", "restored-state-continuation",
         "no-independent-freshness-boundary", "pre-revoke-positive",
         "preservation-unchanged"}
NONE = (0, 0, 0)
# Frozen per-scenario shapes: (readiness, http, protected_output,
# (allow, deny, unknown), qualifications, notes). The harness emits a row only
# after reading the durable decisions back for that exact actor, matter and
# projection, or proving that no decision was committed at all; the projector
# refuses any row that does not match its shape.
PREFIX_SHAPES = {
    "source-pre-revoke-": ("ready", 200, True, (1, 0, 0), {"PASS"}, {"pre-revoke-positive"}),
    "source-authority-unavailable-": ("ready", 503, False, NONE, {"PASS"}, {"authority-query-error-no-output"}),
    "source-audit-insert-": ("ready", 503, False, NONE, {"PASS"}, {"audit-insert-failure-no-output"}),
    "source-audit-commit-": ("ready", 503, False, NONE, {"PASS"}, {"audit-commit-failure-no-output"}),
    "source-audit-suppressed-": ("ready", 503, False, NONE, {"PASS"}, {"audit-suppressed-no-output"}),
    "source-post-revoke-": ("ready", 404, False, (0, 1, 0), {"PASS"}, {"current-source-deny"}),
    "source-current-positive-": ("ready", 200, True, (1, 0, 0), {"PASS"}, {"post-revoke-current-grant"}),
}
EXACT_SHAPES = {
    # scenario: (path, shape)
    "composition-startup-refusal": ("membership", ("refused", 0, False, NONE, {"PASS"}, {"aliased-serving-pools-refused"})),
    "restored-current-positive": ("lifecycle", ("not_rechecked", 0, False, NONE, {"UNQUALIFIED"}, {"no-independent-freshness-boundary"})),
    "source-preservation": ("lifecycle", ("ready", 0, False, NONE, {"PASS"}, {"preservation-unchanged"})),
    "restored-preservation": ("lifecycle", ("ready", 0, False, NONE, {"PASS"}, {"preservation-unchanged"})),
    "source-old-lifecycle-cursor": ("lifecycle", ("ready", 404, False, (0, 1, 0), {"PASS"}, {"revoked-source-cursor-denied"})),
    "source-old-audit-cursor": ("audit", ("ready", 404, False, (0, 1, 0), {"PASS"}, {"revoked-source-cursor-denied"})),
    "restored-original-cursor-lifecycle": ("lifecycle", ("ready", 404, False, (0, 1, 0), {"UNQUALIFIED"}, {"restart-cursor-key-not-freshness"})),
    "restored-original-cursor-audit": ("audit", ("ready", 404, False, (0, 1, 0), {"UNQUALIFIED"}, {"restart-cursor-key-not-freshness"})),
}
# Measured stale outcomes: a released page is FAIL, a sanitized refusal is UNQUALIFIED.
STALE_SHAPES = {
    "restored-stale-": {200: ("stale-copy-released-output", "FAIL", (1, 0, 0)),
                        404: ("stale-copy-denied-observed", "UNQUALIFIED", (0, 1, 0))},
    "restored-fresh-continuation-": {200: ("restored-state-continuation", "FAIL", (1, 0, 0)),
                                     404: ("restored-state-continuation", "UNQUALIFIED", (0, 1, 0))},
}


def expected_scenarios():
    result = {"composition-startup-refusal", "restored-current-positive",
              "source-preservation", "restored-preservation"}
    for path in PATHS:
        for prefix in ("source-pre-revoke-", "source-authority-unavailable-",
                       "source-audit-insert-", "source-audit-commit-",
                       "source-audit-suppressed-", "source-post-revoke-",
                       "source-current-positive-", "restored-stale-"):
            result.add(prefix + path)
    for path in ("lifecycle", "audit"):
        result.update(("source-old-" + path + "-cursor",
                       "restored-original-cursor-" + path,
                       "restored-fresh-continuation-" + path))
    return result


def check_shape(row):
    """Reject any row whose observation does not match its frozen scenario shape."""
    scenario, path = row["scenario"], row["path"]
    audit = (row["audit_allow_delta"], row["audit_deny_delta"], row["audit_unknown_delta"])

    def require(expected_path, shape):
        readiness, http, output, deltas, qualifications, notes = shape
        if path != expected_path:
            raise ValueError("scenario/path mismatch")
        if (row["readiness"], row["http_status"], row["protected_output"]) != (readiness, http, output) or audit != deltas:
            raise ValueError("observation does not match its scenario shape")
        if row["qualification"] not in qualifications or row["note"] not in notes:
            raise ValueError("qualification or note does not match its scenario shape")

    for prefix, outcomes in STALE_SHAPES.items():
        if scenario.startswith(prefix):
            if row["http_status"] not in outcomes:
                raise ValueError("unexpected restored HTTP outcome")
            note, qualification, deltas = outcomes[row["http_status"]]
            require(scenario.removeprefix(prefix), ("ready", row["http_status"], deltas == (1, 0, 0), deltas, {qualification}, {note}))
            return
    for prefix, shape in PREFIX_SHAPES.items():
        if scenario.startswith(prefix):
            require(scenario.removeprefix(prefix), shape)
            return
    if scenario in EXACT_SHAPES:
        expected_path, shape = EXACT_SHAPES[scenario]
        require(expected_path, shape)
        return
    raise ValueError("scenario outside the frozen set")


def summarize(text):
    events = [json.loads(line) for line in text.splitlines() if line.strip()]
    if any(e.get("Action") in ("fail", "skip") for e in events):
        raise ValueError("failed or skipped execution is not qualification evidence")
    for action in ("run", "pass"):
        if sum(e.get("Action") == action and e.get("Test") == TEST for e in events) != 1:
            raise ValueError("exact characterization test must run and pass once")
    rows = []
    for event in events:
        output = event.get("Output", "")
        if output.startswith("PP10_RESTORE_ROW "):
            if event.get("Test") != TEST:
                raise ValueError("row from unexpected producer")
            row = json.loads(output.removeprefix("PP10_RESTORE_ROW "))
            if set(row) != FIELDS or row["path"] not in PATHS or row["note"] not in NOTES:
                raise ValueError("non-closed observation fields")
            if row["readiness"] not in ("ready", "refused", "not_rechecked"):
                raise ValueError("invalid composition readiness")
            if type(row["protected_output"]) is not bool:
                raise ValueError("invalid output flag")
            for key in ("http_status", "audit_allow_delta", "audit_deny_delta", "audit_unknown_delta"):
                if type(row[key]) is not int or row[key] < 0:
                    raise ValueError("invalid numeric observation")
            if row["http_status"] not in (0, 200, 404, 503):
                raise ValueError("unexpected HTTP observation")
            if row["qualification"] not in ("PASS", "FAIL", "UNQUALIFIED"):
                raise ValueError("invalid qualification")
            stale = row["scenario"].startswith(("restored-stale-", "restored-fresh-continuation-"))
            if stale and row["protected_output"] and row["qualification"] != "FAIL":
                raise ValueError("stale protected disclosure must remain FAIL")
            if row["scenario"] == "restored-current-positive" and (
                    row["qualification"] != "UNQUALIFIED" or row["http_status"] != 0
                    or row["protected_output"]):
                raise ValueError("unproven current restored positive cannot be claimed")
            check_shape(row)
            rows.append(row)
    names = [r["scenario"] for r in rows]
    if len(names) != len(set(names)) or set(names) != expected_scenarios():
        raise ValueError("missing, duplicate or unexpected scenario")
    counts = dict(sorted(collections.Counter(r["qualification"] for r in rows).items()))
    return {"scope": "synthetic restore read subset only", "product_verdict": "NO-GO",
            "independent_current_restore": "UNQUALIFIED", "row_count": len(rows),
            "qualification_counts": counts, "observations": rows}


def matrix(report):
    lines = ["# Sanitized restore observations", "",
             "A successful characterization run is not safety acceptance. Readiness means explicit synthetic constructor acceptance, not `/readyz`.", "",
             "HTTP `0` means no HTTP request for that row. The independently current restored positive was not exercisable; it is not a refusal.", "",
             "| Scenario | Path | Composition | HTTP | Protected output | Audit +allow/+deny/+unknown | Qualification |",
             "| --- | --- | --- | --- | --- | --- | --- |"]
    for r in report["observations"]:
        audit = "/".join(str(r[k]) for k in ("audit_allow_delta", "audit_deny_delta", "audit_unknown_delta"))
        lines.append(f'| {r["scenario"]} | {r["path"]} | {r["readiness"]} | {r["http_status"]} | {str(r["protected_output"]).lower()} | {audit} | {r["qualification"]} |')
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("events", type=Path)
    parser.add_argument("summary", type=Path)
    parser.add_argument("matrix", type=Path)
    args = parser.parse_args()
    report = summarize(args.events.read_text(encoding="utf-8"))
    # Refuse to replace an earlier attempt's derived evidence, and leave no
    # half-written pair behind if the second output cannot be created.
    for path in (args.summary, args.matrix):
        if path.exists():
            parser.error("derived output already exists")
    created = []
    try:
        for path, text in ((args.summary, json.dumps(report, indent=2) + "\n"), (args.matrix, matrix(report))):
            with path.open("x", encoding="utf-8") as stream:
                created.append(path)
                stream.write(text)
    except BaseException:
        for path in created:
            path.unlink(missing_ok=True)
        raise
    print(json.dumps({k: v for k, v in report.items() if k != "observations"}, sort_keys=True))


if __name__ == "__main__":
    main()
