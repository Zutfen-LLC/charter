#!/usr/bin/env python3
"""Adjudicate in-scope C09 matrix coverage from one pilot run's receipts.

Exit 0 only when every integrated-lane matrix row (A, B, C, G, P, E, H)
appears exactly once across the run's receipt files with status PASS and the
workflow scenario receipts report no partial or failed row. N/V rows are
adjudicated separately (native probe and offline verifier outputs); Q rows
require independent reproduction, review and publication records outside a
single pilot run and are deliberately not decided here.
"""
import json
import sys
from pathlib import Path

root = Path(sys.argv[1])
receipt_files = ["c09-faults.json", "c09-races.json", "c09-disposal.json"]
problems = []
seen = {}


def rows_of(doc, name):
    if isinstance(doc, list):
        return doc
    for key in ("rows", "scenarios", "receipts"):
        if isinstance(doc, dict) and isinstance(doc.get(key), list):
            return doc[key]
    problems.append(f"{name}: no rows/scenarios/receipts list")
    return []


for name in receipt_files:
    path = root / name
    if not path.is_file() or path.stat().st_size == 0:
        problems.append(f"missing receipt file: {name}")
        continue
    doc = json.loads(path.read_text())
    for row in rows_of(doc, name):
        rid = row.get("id")
        if not rid:
            problems.append(f"{name}: row without id")
            continue
        if rid in seen:
            problems.append(f"duplicate receipt row {rid} ({seen[rid]} and {name})")
        seen[rid] = name
        status = str(row.get("status", "")).upper()
        if status != "PASS":
            problems.append(f"{name}: {rid} status={row.get('status')!r}")

workflow_path = root / "c09-workflow.json"
if not workflow_path.is_file() or workflow_path.stat().st_size == 0:
    problems.append("missing c09-workflow.json")
else:
    workflow = json.loads(workflow_path.read_text())
    rows = rows_of(workflow, "c09-workflow.json")
    if not rows:
        problems.append("c09-workflow.json: no scenario receipts")
    for row in rows:
        rid = row.get("id")
        status = str(row.get("status", "")).upper()
        if status not in ("PASS", "EXERCISED"):
            problems.append(f"c09-workflow.json: {rid} status={row.get('status')!r}")
        if rid in seen:
            problems.append(f"duplicate receipt row {rid} (workflow and {seen[rid]})")
        seen.setdefault(rid, "c09-workflow.json")

required_prefixes = ("A", "B", "C", "G", "P", "E", "H")
required = {
    "A01", "A02", "A03", "A04", "A05",
    "B01", "B02", "B03",
    "C01", "C02", "C03",
    "H01", "H02", "H03", "H04",
}
for n in range(1, 12):
    required.add(f"G{n:02}")
for n in range(1, 9):
    required.add(f"P{n:02}")
for n in range(1, 9):
    required.add(f"E{n:02}")
missing = sorted(required - set(seen))
extra = sorted(r for r in seen if r.startswith(required_prefixes) and r not in required)
for rid in missing:
    problems.append(f"no receipt for required matrix row {rid}")
for rid in extra:
    problems.append(f"unexpected non-matrix receipt row {rid}")

verdict = {
    "receipt_rows": len(seen),
    "required_rows": len(required),
    "missing": missing,
    "problems": problems,
    "complete": not problems,
}
(root / "matrix-status.json").write_text(json.dumps(verdict, indent=2, sort_keys=True) + "\n")
if problems:
    print(json.dumps(verdict, sort_keys=True))
    sys.exit(2)
print(json.dumps({"receipt_rows": len(seen), "complete": True}, sort_keys=True))
