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
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

RUN_UUID_RE = re.compile(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}')

LANES = {
    'c09-faults.json': ('scenarios', [f'G{n:02}' for n in range(1, 9)] + ['P06', 'P07', 'P08']),
    'c09-restart.json': ('scenarios', ['G09', 'G10', 'G11']),
    'c09-races.json': (None, ['P01', 'P02', 'P03', 'P04', 'P05'] + [f'E{n:02}' for n in range(1, 9)]),
    'c09-disposal.json': ('rows', ['H01', 'H02', 'H03', 'H04']),
}
WORKFLOW = ['A01', 'A02', 'A03', 'A04', 'A05', 'B01', 'B02', 'B03', 'C01', 'C02', 'C03']
# N rows are proven by the native probe receipt (scripts/retention-lab/native-probe.py)
# rather than by a lane; each row names the probe checks that constitute it.
PROBE_ROWS = {
    'N01': ('configure_compliance_default', 'default_applied_by_storage', 'protected_initial_readback'),
    'N02': ('legal_hold_set_and_readback', 'legal_hold_blocks_delete', 'legal_hold_release_allows_delete'),
}
# Binding fields the workflow receipt must carry and what each must equal.
WORKFLOW_BINDING = (('source_tree', 'repo_tree'), ('payload_manifest_sha256', 'manifest_sha256'))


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
    required = sorted(rid for rid, row in matrix.items() if row['backend'] == 'NATIVE')
    offline_required = sorted(rid for rid, row in matrix.items() if row['backend'] in ('OFFLINE', 'NATIVE+OFFLINE') and rid != 'Q01')
    # Q01 (independent reproduction from a clean checkout) is proven by a separate
    # reviewer's run directory, never by the candidate's own run.
    review_rows = sorted(rid for rid, row in matrix.items() if rid == 'Q01')
    # V13's native half is the history lane artifact pair the offline driver consumes.
    HISTORY_ARTIFACTS = ('c08-history-export.json', 'c08-history-transport.json', 'c09-historical-anchor.txt')
    lane_ids = {rid for _, (_, ids) in LANES.items() for rid in ids} | set(WORKFLOW) | set(PROBE_ROWS)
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
    workflow_doc = None
    scenarios = set()
    if not workflow_path.is_file():
        problems.append('missing c09-workflow.json')
    else:
        doc = json.loads(workflow_path.read_text())
        workflow_doc = doc
        candidate = doc.get('candidate_head')
        # D-2: the receipt itself is bound to the exact source tree, the staged
        # payload manifest and the executing drill binary.
        for field, _ in WORKFLOW_BINDING + (('binary_sha256', ''),):
            if not doc.get(field):
                problems.append(f'c09-workflow.json lacks binding field {field}')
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

    inputs = sorted(run_dir.glob('inputs-*.txt'))
    binding_path = run_dir / 'binary-binding.json'
    binding = {}
    head, kv = None, {}
    if len(inputs) != 1:
        problems.append('expected exactly one inputs-*.txt')
    else:
        kv = dict(line.split('=', 1) for line in inputs[0].read_text().splitlines() if '=' in line)
        head = kv.get('repo_head')
        # The run identifier must be a well-formed UUID and the inputs file
        # must carry exactly that id in its name; the probe receipt's run
        # binding is derived from it, so a malformed or renamed identifier
        # must not reconcile.
        run_val = kv.get('run')
        if not run_val or not RUN_UUID_RE.fullmatch(run_val):
            problems.append(f'inputs run identifier {run_val!r} is not a UUID')
        elif inputs[0].name != f'inputs-{run_val}.txt':
            problems.append('inputs file name does not match its recorded run identifier')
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
    # Lane receipts that carry a candidate identity must name the recorded head.
    for fname in ('c09-faults.json', 'c09-restart.json'):
        lane_path = run_dir / fname
        if lane_path.is_file():
            lane_doc = json.loads(lane_path.read_text())
            if lane_doc.get('candidate') != head:
                problems.append(f'{fname}: receipt candidate {lane_doc.get("candidate")!r} differs from recorded head {head!r}')
    problems.extend(f'{where} names {value!r}, not the recorded head' for where, value in sorted(claimed.items()) if value != head)
    # Workflow receipt binding against the independently recorded inputs and binary.
    if workflow_doc is not None:
        for field, source in WORKFLOW_BINDING:
            if workflow_doc.get(field) and kv.get(source) and workflow_doc[field] != kv[source]:
                problems.append(f'c09-workflow.json {field} differs from the recorded {source}')
        if workflow_doc.get('binary_sha256') and binding.get('c09_pilot_test_sha256') and \
                workflow_doc['binary_sha256'] != binding['c09_pilot_test_sha256']:
            problems.append('c09-workflow.json binary_sha256 differs from the guest binary binding')
    # N rows: the native probe receipt, one named check set per row.
    probes = sorted(run_dir.glob('native-*.json'))
    if len(probes) != 1:
        problems.append(f'expected exactly one native-*.json probe receipt, found {len(probes)}')
    else:
        probe_doc = json.loads(probes[0].read_text())
        # Named checks must be unique: a duplicate name silently overwriting
        # could hide a failed or missing check.
        checks = {}
        for c in probe_doc.get('checks', []):
            if not isinstance(c, dict):
                continue
            name = c.get('name')
            if name in checks:
                problems.append(f'native probe has duplicate check name {name!r}')
            checks[name] = c
        # The probe receipt must name the recorded candidate, be bound to this
        # run (the run identifier recorded in inputs-*.txt), and carry the
        # probe script digest recorded in the payload binding; a receipt from
        # another run or head, or a missing binding digest, must not satisfy
        # the N rows.
        probe_ident = probe_doc.get('identity') or {}
        if probe_ident.get('repo_head') != head:
            problems.append('native probe receipt does not name the recorded candidate')
        if not binding.get('native_probe_sha256'):
            problems.append('binary binding lacks the native probe script digest')
        elif probe_ident.get('probe_sha256') != binding['native_probe_sha256']:
            problems.append('native probe script digest differs from the payload binding')
        run_short = (kv.get('run') or '').replace('-', '')[:16]
        if not run_short or probe_doc.get('run') != run_short or probes[0].stem != f'native-{run_short}':
            problems.append('native probe receipt is not from this run')
        for rid, names in PROBE_ROWS.items():
            ok = True
            for name in names:
                if not isinstance(checks.get(name), dict):
                    problems.append(f'native probe lacks check {name} for {rid}')
                    ok = False
                elif checks[name].get('passed') is not True:
                    problems.append(f'native probe check {name} for {rid} did not pass')
                    ok = False
            if ok:
                seen.setdefault(rid, probes[0].name)
        problems.extend(f'native probe check {name} did not pass'
                        for name, c in checks.items() if c.get('passed') is not True)
    # Offline rows: the offline driver's own strict receipts, bound to the same candidate.
    offline_rows = 0
    offline_dir = run_dir / 'offline-output'
    if not offline_dir.is_dir():
        problems.append('missing offline-output directory')
    else:
        ob_path = offline_dir / 'candidate-binding.json'
        ob = None
        if not ob_path.is_file():
            problems.append('offline-output lacks candidate-binding.json')
        else:
            ob = json.loads(ob_path.read_text())
            if ob.get('repo_head') != head or ob.get('payload_source') != f'git-archive:{head}':
                problems.append('offline candidate binding does not name the recorded candidate')
            if kv.get('repo_tree') and ob.get('source_tree') != kv['repo_tree']:
                problems.append('offline candidate binding source tree differs from the recorded tree')
            # The offline binding's manifest names the offline stage's own
            # input list (transport, anchors, unsafe-path pair, replacement
            # and historical fixtures), which the offline driver verifies
            # member-by-member; it is not the guest payload manifest. Verify
            # it against the recorded offline inputs the receipts were
            # produced from.
            offline_inputs = offline_dir / 'inputs.sha256'
            if not offline_inputs.is_file() or manifest_sha256(offline_inputs) != ob.get('manifest_sha256'):
                problems.append('offline candidate binding manifest differs from the recorded manifest')
            binding_sha = offline_dir / 'binding.sha256'
            if not binding_sha.is_file():
                problems.append('offline-output lacks the candidate binding digest record')
            else:
                want = binding_sha.read_text().split()[0]
                if manifest_sha256(offline_dir / 'candidate-binding.json') != want:
                    problems.append('offline candidate binding digest differs from the recorded binding digest')
            # The binding's source identity is anchored to the repository the
            # matrix TSV lives in, not merely to adjacent recorded files: the
            # source tree and the archive snapshot digest must re-derive from
            # a git archive of the exact recorded candidate. A checkout that
            # is not exactly at the candidate cannot corroborate the binding.
            repo_dir = Path(matrix_path).resolve().parent.parent
            if not (repo_dir / '.git').exists():
                problems.append('matrix TSV does not identify a repository checkout for source re-derivation')
            else:
                def git_out(*args):
                    return subprocess.run(['git', '-C', str(repo_dir), *args], capture_output=True, text=True).stdout.strip()
                if git_out('rev-parse', 'HEAD') != head:
                    problems.append('repository checkout is not at the recorded candidate; cannot re-derive the offline source snapshot')
                else:
                    if git_out('rev-parse', head + '^{tree}') != ob.get('source_tree'):
                        problems.append('offline candidate binding source tree does not re-derive from the candidate')
                    archive = subprocess.run(['git', '-C', str(repo_dir), 'archive', head], capture_output=True)
                    if hashlib.sha256(archive.stdout).hexdigest() != ob.get('source_snapshot_sha256'):
                        problems.append('offline candidate binding source snapshot does not re-derive from the candidate')
        offline_pass = set()
        for path in sorted(offline_dir.glob('V*.json')):
            try:
                rec = json.loads(path.read_text())
            except (OSError, ValueError) as exc:
                problems.append(f'{path.name}: unreadable offline receipt ({exc})')
                continue
            rid = str(rec.get('case', '')).split('-')[0]
            if rid not in offline_required:
                problems.append(f'{path.name}: offline receipt for unexpected row {rid!r}')
                continue
            if rec.get('status') != 'PASS':
                problems.append(f'{path.name}: offline receipt status {rec.get("status")!r} is not PASS')
                continue
            if (rec.get('candidate_identity') or {}).get('repo_head') != head:
                problems.append(f'{path.name}: offline receipt is not bound to the recorded candidate')
                continue
            # The receipts embed the binding the docker cases actually
            # consumed; it must equal the recorded binding byte-for-structure,
            # so a post-run binding edit (with its digest record recomputed)
            # is caught by the docker-produced receipts disagreeing.
            if ob is not None and rec.get('candidate_identity') != ob:
                problems.append(f'{path.name}: candidate identity differs from the offline candidate binding')
                continue
            offline_pass.add(rid)
        problems.extend(f'no PASS offline receipt for required matrix row {rid}'
                        for rid in sorted(set(offline_required) - offline_pass))
        offline_rows = len(offline_pass)
    # V13's native half: the history-lane artifacts that the offline driver verified.
    problems.extend(f'missing history-lane artifact {name} for V13'
                    for name in HISTORY_ARTIFACTS if not (run_dir / name).is_file())
    missing = [rid for rid in required if rid not in seen]
    problems.extend(f'no receipt for required matrix row {rid}' for rid in missing)
    problems.extend(f'scenario {rid} has no PASS receipt' for rid in sorted(scenarios - set(seen)))
    result = {'complete': not problems, 'lane_rows': {fname: len(ids) for fname, (_, ids) in LANES.items()},
              'missing': missing, 'offline_rows': offline_rows, 'offline_required_rows': len(offline_required),
              'review_rows': review_rows,
              'problems': problems, 'receipt_rows': len(set(seen) & set(required)), 'required_rows': len(required), 'candidate': head}
    print(json.dumps(result, indent=2))
    return 0 if result['complete'] else 2


def manifest_sha256(path):
    import hashlib
    return hashlib.sha256(path.read_bytes()).hexdigest()


if __name__ == '__main__':
    if len(sys.argv) != 3:
        sys.exit('usage: c09-matrix-status.py <run-dir> <matrix.tsv>')
    sys.exit(main(Path(sys.argv[1]), sys.argv[2]))
