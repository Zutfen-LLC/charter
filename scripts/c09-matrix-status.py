#!/usr/bin/env python3
"""Reconcile one C09 integrated run's receipts against the frozen matrix.

Required rows are derived from docs/c09-qualification-matrix-v1.tsv: every row
whose backend is NATIVE and whose lane the integrated pilot executes. A row is
complete only with exactly one PASS receipt in its lane's receipt list. The
workflow writer's "scenarios" list is a summary and is accepted as PASS or
EXERCISED, but a scenario never satisfies a row by itself and every scenario
must be backed by a PASS receipt. EXERCISED is never a qualification status.

The run identity is reconciled too: the recorded clean checkout, the staged
payload manifest and the binary binding the guest wrote from the verified
payload must all name the same candidate commit.
"""
import csv
import json
import sys
from pathlib import Path

LANES = {
    'c09-faults.json': ('scenarios', [f'G{n:02}' for n in range(1, 9)] + ['P06', 'P07', 'P08']),
    'c09-restart.json': ('scenarios', ['G09', 'G10', 'G11']),
    'c09-races.json': (None, ['P01', 'P02', 'P03', 'P04', 'P05'] + [f'E{n:02}' for n in range(1, 9)]),
    'c09-disposal.json': ('rows', ['H01', 'H02', 'H03', 'H04']),
}
WORKFLOW = ['A01', 'A02', 'A03', 'A04', 'A05', 'B01', 'B02', 'B03', 'C01', 'C02', 'C03']


def lane_rows(doc, fname, key):
    rows = doc if key is None else (doc.get(key) if isinstance(doc, dict) else None)
    if not isinstance(rows, list) or not rows:
        return [], f'{fname}: no {key or "top-level"} list'
    bad = [r for r in rows if not isinstance(r, dict) or not r.get('id')]
    if bad:
        return [], f'{fname}: {key or "rows"} row without id'
    return rows, None


def main(run_dir, matrix_path):
    problems, seen, claimed = [], {}, {}
    matrix = {}
    with open(matrix_path, newline='') as handle:
        for row in csv.DictReader(handle, delimiter='\t'):
            matrix[row['id']] = row
    required = sorted(rid for rid, row in matrix.items() if row['backend'] == 'NATIVE' and not rid.startswith('N'))
    lane_ids = {rid for _, (_, ids) in LANES.items() for rid in ids} | set(WORKFLOW)
    if lane_ids != set(required):
        problems.append(f'lane membership {sorted(lane_ids ^ set(required))} differs from frozen matrix')
    for fname, (key, ids) in LANES.items():
        path = run_dir / fname
        if not path.is_file():
            problems.append(f'missing {fname}')
            continue
        doc = json.loads(path.read_text())
        if isinstance(doc, dict):
            for claim in ('candidate', 'candidate_head'):
                if doc.get(claim):
                    claimed[f'{fname}:{claim}'] = doc[claim]
        rows, err = lane_rows(doc, fname, key)
        if err:
            problems.append(err)
            continue
        for row in rows:
            rid = row['id']
            is_control = rid.endswith('-control')
            if is_control:
                if str(row.get('status', '')).upper() != 'PASS':
                    problems.append(f'{fname}: control {rid} status {row.get("status")!r} is not PASS')
                continue
            if rid not in ids:
                problems.append(f'{fname}: unexpected receipt row {rid}')
            if rid in seen:
                problems.append(f'duplicate receipt row {rid} ({seen[rid]}, {fname})')
            seen.setdefault(rid, fname)
            if str(row.get('status', '')).upper() != 'PASS':
                problems.append(f'{fname}: {rid} status {row.get("status")!r} is not PASS')
    workflow_path = run_dir / 'c09-workflow.json'
    candidate = None
    scenarios = set()
    if not workflow_path.is_file():
        problems.append('missing c09-workflow.json')
    else:
        doc = json.loads(workflow_path.read_text())
        candidate = doc.get('candidate_head')
        rows, err = lane_rows(doc, 'c09-workflow.json', 'scenarios')
        if err:
            problems.append(err)
        else:
            for row in rows:
                rid = row['id']
                if rid.endswith('-control'):
                    if str(row.get('status', '')).upper() != 'PASS':
                        problems.append(f'c09-workflow.json: control {rid} status {row.get("status")!r} is not PASS')
                    continue
                if rid not in WORKFLOW:
                    problems.append(f'c09-workflow.json: unexpected scenario row {rid}')
                if rid in scenarios:
                    problems.append(f'duplicate scenario row {rid}')
                scenarios.add(rid)
                if str(row.get('status', '')).upper() not in ('PASS', 'EXERCISED'):
                    problems.append(f'c09-workflow.json: scenario {rid} status {row.get("status")!r}')
        rows, err = lane_rows(doc, 'c09-workflow.json', 'receipts')
        if err:
            problems.append(err)
        else:
            for row in rows:
                rid = row['id']
                if rid.endswith('-control'):
                    if str(row.get('status', '')).upper() != 'PASS':
                        problems.append(f'c09-workflow.json: control {rid} status {row.get("status")!r} is not PASS')
                    continue
                if rid not in WORKFLOW:
                    problems.append(f'c09-workflow.json: unexpected receipt row {rid}')
                if rid in seen:
                    problems.append(f'duplicate receipt row {rid} ({seen[rid]}, c09-workflow.json)')
                seen.setdefault(rid, 'c09-workflow.json')
                if str(row.get('status', '')).upper() != 'PASS':
                    problems.append(f'c09-workflow.json: {rid} status {row.get("status")!r} is not PASS')
    missing = [rid for rid in required if rid not in seen]
    problems.extend(f'no receipt for required matrix row {rid}' for rid in missing)
    problems.extend(f'scenario {rid} has no PASS receipt' for rid in sorted(scenarios - set(seen)))

    inputs = sorted(run_dir.glob('inputs-*.txt'))
    binding_path = run_dir / 'binary-binding.json'
    head, kv = None, {}
    if len(inputs) != 1:
        problems.append('expected exactly one inputs-*.txt')
    else:
        kv = dict(line.split('=', 1) for line in inputs[0].read_text().splitlines() if '=' in line)
        head = kv.get('repo_head')
        if kv.get('repo_status') != 'clean':
            problems.append('inputs record a dirty checkout')
        if kv.get('payload_source') != f'git-archive:{head}':
            problems.append('inputs do not record an immutable git-archive payload source')
        if kv.get('mode') != 'full':
            problems.append(f'inputs mode {kv.get("mode")!r} is not a full integrated run')
        manifest = sorted(run_dir.glob('payload-*.sha256'))
        if len(manifest) != 1 or manifest_sha256(manifest[0]) != kv.get('manifest_sha256'):
            problems.append('recorded payload manifest digest does not match the evidence copy')
    if not binding_path.is_file():
        problems.append('missing binary-binding.json')
    else:
        binding = json.loads(binding_path.read_text())
        if binding.get('repo_head') != head or binding.get('payload_source') != f'git-archive:{head}':
            problems.append('binary binding does not name the recorded candidate')
        if inputs and binding.get('manifest_sha256') != kv.get('manifest_sha256'):
            problems.append('binary binding manifest digest differs from the recorded manifest')
        if not binding.get('c09_pilot_test_sha256') or not binding.get('charter_sha256'):
            problems.append('binary binding lacks executable digests')
    if candidate != head:
        problems.append(f'workflow candidate_head {candidate!r} differs from recorded head {head!r}')
    problems.extend(f'{where} names {value!r}, not the recorded head' for where, value in sorted(claimed.items()) if value != head)
    result = {'complete': not problems, 'missing': missing, 'problems': problems, 'receipt_rows': len(seen), 'required_rows': len(required), 'candidate': head}
    print(json.dumps(result, indent=2))
    return 0 if result['complete'] else 2


def manifest_sha256(path):
    import hashlib
    return hashlib.sha256(path.read_bytes()).hexdigest()


if __name__ == '__main__':
    if len(sys.argv) != 3:
        sys.exit('usage: c09-matrix-status.py <run-dir> <matrix.tsv>')
    sys.exit(main(Path(sys.argv[1]), sys.argv[2]))
