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
    # Refuse to replace an earlier attempt's derived evidence.
    for path in (args.summary, args.matrix):
        if path.exists():
            parser.error("derived output already exists")
    with args.summary.open("x", encoding="utf-8") as stream:
        stream.write(json.dumps(report, indent=2) + "\n")
    with args.matrix.open("x", encoding="utf-8") as stream:
        stream.write(matrix(report))
    print(json.dumps({k: v for k, v in report.items() if k != "observations"}, sort_keys=True))


if __name__ == "__main__":
    main()
