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
    'c09-races.json': ('rows', ['P01', 'P02', 'P03', 'P04', 'P05'] + [f'E{n:02}' for n in range(1, 9)]),
    'c09-disposal.json': ('rows', ['H01', 'H02', 'H03', 'H04']),
}
WORKFLOW = ['A01', 'A02', 'A03', 'A04', 'A05', 'B01', 'B02', 'B03', 'C01', 'C02', 'C03']
# N rows are proven by the native probe receipt (scripts/retention-lab/native-probe.py)
# rather than by a lane; each row names the probe checks that constitute it.
PROBE_ROWS = {
    'N01': ('configure_compliance_default', 'default_applied_by_storage', 'protected_initial_readback'),
    'N02': ('legal_hold_set_and_readback', 'legal_hold_blocks_delete', 'legal_hold_release_allows_delete'),
}
# Trusted expectations, from the frozen matrix and the pinned case driver's
# calls. Never derive expected exits or membership from submitted receipts.
OFFLINE_CASES = {
    'V01-intact-positive-control': (0, 'complete'),
    'V02-remove-object': (3, None),
    'V03-modify-object': (3, None),
    'V04-substitute-object': (3, None),
    'V05-modify-event': (3, None),
    'V06-truncate-event-chain': (3, None),
    'V07-changed-scope-original-anchor': (3, None),
    'V07-changed-scope-semantic-control': (3, None),
    'V08-change-manifest': (3, None),
    'V09-unsafe-path-original-anchor': (3, None),
    'V09-unsafe-path-authenticated-semantic-control': (3, None),
    'V10-symlink-member': (3, None),
    'V10-hardlink-member': (3, None),
    'V11-wrong-anchor': (3, None),
    'V12-replacement-own-anchor': (0, 'complete'),
    'V12-replacement-original-anchor-refusal': (3, None),
    'V13-historical-gap': (2, 'declared_gap'),
    'V13-historical-tamper-reaches-verifier': (3, None),
}
OFFLINE_NATIVE_FIXTURES = {
    'transport.json': 'c09-transport.json', 'anchor.txt': 'c09-anchor.txt',
    'unsafe-manifest.json': 'c09-unsafe-manifest.json', 'unsafe-anchor.txt': 'c09-unsafe-anchor.txt',
    'replacement-transport.json': 'c09-replacement.json', 'replacement-anchor.txt': 'c09-replacement-anchor.txt',
    'historical-transport.json': 'c08-history-transport.json', 'historical-anchor.txt': 'c09-historical-anchor.txt',
}
OFFLINE_INPUT_JSON = {'candidate-binding.json', 'transport.json', 'replacement-transport.json',
                      'historical-transport.json', 'unsafe-manifest.json'}
OFFLINE_METADATA = {'anchor.txt', 'binding.sha256', 'cleanup.txt', 'exit', 'historical-anchor.txt',
                    'identity.txt', 'input-readback.txt', 'inputs.sha256', 'invocation.txt',
                    'qualification-status.txt', 'replacement-anchor.txt', 'run.log',
                    'source-binding.txt', 'unsafe-anchor.txt'}
OFFLINE_BUNDLES = {
    'positive-bundle', 'replacement-bundle', 'historical-bundle',
    'V02-remove-object-bundle', 'V03-modify-object-bundle', 'V04-substitute-object-bundle',
    'V05-modify-event-bundle', 'V06-truncate-event-chain-bundle', 'V07-change-scope-bundle',
    'V08-change-manifest-bundle', 'V09-unsafe-member-path-bundle', 'V10-symlink-member-bundle',
    'V10-hardlink-member-bundle', 'V13-historical-tampered-bundle',
}
PAYLOAD_MEMBERS = {
    'c09_pilot_test_sha256': 'c09-pilot.test', 'charter_sha256': 'charter', 'weed_sha256': 'weed',
    'native_probe_sha256': 'native-probe.py', 'lab_qualification_sha256': 'lab-qualification.py',
    'guest_script_sha256': 'run.sh',
}


def object_json(path, problems):
    def unique(pairs):
        out = {}
        for key, value in pairs:
            if key in out:
                raise ValueError(f'duplicate JSON key {key!r}')
            out[key] = value
        return out

    try:
        if path.is_symlink() or not path.is_file():
            raise ValueError('not a regular receipt file')
        doc = json.loads(path.read_bytes(), object_pairs_hook=unique)
        if not isinstance(doc, dict):
            raise ValueError('expected a JSON object')
        return doc
    except (OSError, ValueError) as exc:
        problems.append(f'{path.name}: unreadable receipt ({exc})')
        return {}


def lane_rows(doc, fname, key):
    rows = doc.get(key)
    if not isinstance(rows, list) or not rows:
        return [], f'{fname}: no {key} list'
    if any(not isinstance(r, dict) or not isinstance(r.get('id'), str) or not r['id'] for r in rows):
        return [], f'{fname}: {key} row without id'
    return rows, None


def receipt_shaped_file(path):
    # Use the JSON decoder's actual UTF-8/16/32 acceptance, including BOMs;
    # a filename, encoding, or prefix optimization must not hide a copy.
    try:
        data = json.loads(path.read_bytes())
    except ValueError:
        return False
    return isinstance(data, dict) and {'case', 'expected_exit', 'actual_exit', 'candidate_identity', 'result'} <= data.keys()


def nested_offline_receipts(bundle):
    # The retained fixtures may contain arbitrary data, including V10's
    # deliberately dangling symlink. Never dereference that link.
    for member in sorted(bundle.rglob('*')):
        if member.is_symlink():
            if (bundle.name, member.parent.name, member.readlink().as_posix()) != (
                    'V10-symlink-member-bundle', 'events', 'synthetic-link-target.jsonl'):
                yield f'{member.relative_to(bundle.parent)}: unexpected fixture symlink'
        elif member.is_file() and receipt_shaped_file(member):
            yield f'{member.relative_to(bundle.parent)}: offline receipt nested in fixture bundle'


def offline_receipts(directory, binding, offline_required, problems):
    by_row = {rid: {case for case in OFFLINE_CASES if case.split('-', 1)[0] == rid}
              for rid in offline_required}
    if {case.split('-', 1)[0] for case in OFFLINE_CASES} != set(offline_required):
        problems.append('offline contract membership differs from frozen matrix')
    seen, passed = set(), {}
    for path in sorted(directory.iterdir()):
        # Only known metadata and bundle directories are exempt from the
        # receipt census; a copy renamed outside the V*.json pattern fails.
        if path.name in OFFLINE_METADATA:
            if not path.is_file() or path.is_symlink():
                problems.append(f'{path.name}: expected regular offline metadata')
            elif receipt_shaped_file(path):
                problems.append(f'{path.name}: offline receipt under metadata filename')
            continue
        if path.is_dir() and not path.is_symlink():
            if path.name not in OFFLINE_BUNDLES:
                problems.append(f'{path.name}: unexpected offline artifact directory')
            else:
                problems.extend(nested_offline_receipts(path))
            continue
        if path.name in OFFLINE_INPUT_JSON:
            if 'case' in object_json(path, problems):
                problems.append(f'{path.name}: unexpected offline case in input file')
            continue
        rec = object_json(path, problems)
        case = rec.get('case')
        if not isinstance(case, str) or case not in OFFLINE_CASES:
            problems.append(f'{path.name}: unexpected offline case {case!r}')
            continue
        before = len(problems)
        if case in seen:
            problems.append(f'{path.name}: duplicate offline case {case}')
            passed.pop(case, None)
        seen.add(case)
        if path.name != case + '.json':
            problems.append(f'{path.name}: does not match offline case filename {case}.json')
        if rec.get('status') != 'PASS':
            problems.append(f'{path.name}: receipt status is not PASS')
        if not binding or rec.get('candidate_identity') != binding:
            problems.append(f'{path.name}: candidate identity differs from the offline candidate binding')
        expected_exit, expected_status = OFFLINE_CASES[case]
        result = rec.get('result')
        result = result if isinstance(result, dict) else {}
        for field, value in (('expected_exit', rec.get('expected_exit')), ('actual_exit', rec.get('actual_exit')),
                             ('structured exit', result.get('exit_code'))):
            if type(value) is not int or value != expected_exit:
                problems.append(f'{path.name}: {field} {value!r} must be {expected_exit}')
        if expected_status is not None:
            semantic = result.get('result')
            if not isinstance(semantic, dict) or semantic.get('status') != expected_status:
                problems.append(f'{path.name}: structured status must be {expected_status}')
        if len(problems) == before:
            passed[case] = path.name
    problems.extend(f'missing offline case {case}' for case in sorted(OFFLINE_CASES.keys() - seen))
    rows = {rid: [passed[case] for case in sorted(cases)] for rid, cases in sorted(by_row.items())
            if cases and cases.issubset(passed)}
    return rows, passed


def check_offline_inputs(directory, manifest, run_dir, problems):
    members = {}
    for line in manifest.read_text().splitlines():
        m = re.fullmatch(r'([0-9a-f]{64})  \./([a-zA-Z0-9_.-]+)', line)
        if not m or m[2] in members:
            problems.append('malformed or duplicate offline input manifest member')
        else:
            members[m[2]] = m[1]
    for staged, native in OFFLINE_NATIVE_FIXTURES.items():
        paths = (directory / staged, run_dir / native)
        if (staged not in members or any(not path.is_file() or path.is_symlink() or
                manifest_sha256(path) != members[staged] for path in paths)):
            problems.append(f'offline input {staged} differs from current native fixture {native} or staged manifest')


def payload_identity(run_dir, kv, binding, problems):
    run = kv.get('run', '')
    head, tree = kv.get('repo_head'), kv.get('repo_tree')
    guest_name = '/c09-run-' + run.replace('-', '')
    guest_path = run_dir / f'guest-identity-{run}.json'
    if list(run_dir.glob('guest-identity-*.json')) != [guest_path]:
        problems.append('expected one guest identity record named for the recorded run')
    guest_record = object_json(guest_path, problems)
    guest = guest_record.get('hostname')
    if (not isinstance(guest, str) or not re.fullmatch(r'[0-9a-f]{12}', guest) or
            guest_record.get('name') != guest_name or guest_record.get('image') != kv.get('runner_image') or
            not re.fullmatch(r'[0-9a-f]{64}', str(guest_record.get('container_id'))) or
            type(guest_record.get('exit_code')) is not int or guest_record['exit_code'] != 0):
        problems.append('guest container identity does not match the recorded successful run')
    manifest_path = run_dir / f'payload-{run}.sha256'
    manifests = list(run_dir.glob('payload-*.sha256'))
    if manifests != [manifest_path] or not manifest_path.is_file():
        problems.append('expected one payload manifest named for the recorded run')
        return {}
    raw = manifest_path.read_bytes()
    manifest_sha = hashlib.sha256(raw).hexdigest()
    if manifest_sha != kv.get('manifest_sha256') or manifest_sha != binding.get('manifest_sha256'):
        problems.append('recorded payload manifest digest differs from host/guest evidence')
    members = {}
    for line in raw.decode('utf-8', errors='replace').splitlines():
        m = re.fullmatch(r'([0-9a-f]{64})  ([a-zA-Z0-9_.-]+)', line)
        if not m or m[2] in members:
            problems.append('malformed or duplicate payload manifest member')
        else:
            members[m[2]] = m[1]
    sources = list(run_dir.glob('source-*.txt'))
    source = run_dir / f'source-{run}.txt'
    expected_source = (f'repo_head={head}\nrepo_tree={tree}\npayload_source=git-archive:{head}\n'
                       f'run_uuid={run}\nguest_container_name={guest_name[1:]}\n').encode()
    if (sources != [source] or not source.is_file() or source.read_bytes() != expected_source or
            members.get('source.txt') != hashlib.sha256(expected_source).hexdigest()):
        problems.append('payload source record does not bind the manifest to the recorded candidate and run')
    for field, member in PAYLOAD_MEMBERS.items():
        if member not in members or binding.get(field) != members[member]:
            problems.append(f'binary binding {field} does not match payload member {member}')
    for field, expected in (('repo_tree', tree), ('run_uuid', run), ('guest_hostname', guest)):
        if binding.get(field) != expected:
            problems.append(f'binary binding {field} differs from recorded payload identity')
    return dict(candidate_sha=head, source_tree=tree, run_uuid=run, payload_manifest_sha256=manifest_sha,
                binary_sha256=members.get('c09-pilot.test'), guest_hostname=guest)


def check_lane_binding(fname, doc, identity, problems):
    binding = doc.get('binding')
    binding = binding if isinstance(binding, dict) else {}
    for field in ('candidate_sha', 'source_tree', 'run_uuid', 'payload_manifest_sha256', 'binary_sha256', 'guest_hostname'):
        if not identity.get(field) or binding.get(field) != identity[field]:
            problems.append(f'{fname}: binding {field} is missing or differs from recorded payload identity')
    if binding.keys() - identity.keys():
        problems.append(f'{fname}: unexpected receipt binding fields')


def main(run_dir, matrix_path):
    problems, seen, lane_docs = [], {}, {}
    matrix = {}
    with open(matrix_path, newline='') as handle:
        for row in csv.DictReader(handle, delimiter='\t'):
            if row['id'] in matrix:
                problems.append(f'duplicate frozen matrix row {row["id"]}')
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
        doc = object_json(path, problems)
        lane_docs[fname] = doc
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
        doc = object_json(workflow_path, problems)
        lane_docs[workflow_path.name] = doc
        workflow_doc = doc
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

    inputs = sorted(run_dir.glob('inputs-*.txt'))
    binding_path = run_dir / 'binary-binding.json'
    binding = {}
    head, kv = None, {}
    if len(inputs) != 1:
        problems.append('expected exactly one inputs-*.txt')
    else:
        for line in inputs[0].read_text().splitlines():
            key, has_equals, value = line.partition('=')
            if has_equals:
                if key in kv:
                    problems.append(f'duplicate inputs field {key}')
                kv[key] = value
        head = kv.get('repo_head')
        if not re.fullmatch(r'[0-9a-f]{40}', head or '') or not re.fullmatch(r'[0-9a-f]{40}', kv.get('repo_tree', '')):
            problems.append('inputs lack an exact candidate SHA or source tree')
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
    if not binding_path.is_file():
        problems.append('missing binary-binding.json')
    else:
        binding = object_json(binding_path, problems)
        if binding.get('repo_head') != head or binding.get('payload_source') != f'git-archive:{head}':
            problems.append('binary binding does not name the recorded candidate')
    identity = payload_identity(run_dir, kv, binding, problems)
    if candidate != head:
        problems.append(f'workflow candidate_head {candidate!r} differs from recorded head {head!r}')
    for fname in ('c09-faults.json', 'c09-restart.json'):
        if fname in lane_docs and (not head or lane_docs[fname].get('candidate') != head):
            problems.append(f'{fname}: legacy candidate claim differs from the recorded head')
    if workflow_doc is not None:
        for field in ('source_tree', 'payload_manifest_sha256', 'binary_sha256'):
            if not identity.get(field) or workflow_doc.get(field) != identity[field]:
                problems.append(f'c09-workflow.json legacy {field} differs from recorded payload identity')
    history_name = 'c08-history-export.json'
    lane_docs[history_name] = object_json(run_dir / history_name, problems)
    for fname, doc in lane_docs.items():
        check_lane_binding(fname, doc, identity, problems)
        for field in ('candidate', 'candidate_head'):
            if field in doc and doc[field] != head:
                problems.append(f'{fname}: {field} conflicts with recorded candidate')
    history = lane_docs[history_name]
    hist_anchor = run_dir / 'c09-historical-anchor.txt'
    hist_transport = run_dir / 'c08-history-transport.json'
    if not hist_anchor.is_file() or hist_anchor.read_text().strip() != history.get('trusted_manifest_digest'):
        problems.append('V13 native history anchor differs from the bound receipt')
    if not hist_transport.is_file() or 'sha256:' + manifest_sha256(hist_transport) != history.get('transport_sha256'):
        problems.append('V13 native history transport digest differs from the bound receipt')
    # N rows: the native probe receipt, one named check set per row.
    probes = sorted(run_dir.glob('native-*.json'))
    if len(probes) != 1:
        problems.append(f'expected exactly one native-*.json probe receipt, found {len(probes)}')
    else:
        probe_doc = object_json(probes[0], problems)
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
    offline_pass, offline_cases = {}, {}
    offline_dir = run_dir / 'offline-output'
    if not offline_dir.is_dir():
        problems.append('missing offline-output directory')
    else:
        ob_path = offline_dir / 'candidate-binding.json'
        ob = None
        if not ob_path.is_file():
            problems.append('offline-output lacks candidate-binding.json')
        else:
            ob = object_json(ob_path, problems)
            if ob.get('repo_head') != head or ob.get('payload_source') != f'git-archive:{head}':
                problems.append('offline candidate binding does not name the recorded candidate')
            if not kv.get('run') or ob.get('native_run_uuid') != kv['run']:
                problems.append('offline candidate binding native run UUID differs from the recorded run')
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
            else:
                check_offline_inputs(offline_dir, offline_inputs, run_dir, problems)
            binding_sha = offline_dir / 'binding.sha256'
            if not binding_sha.is_file():
                problems.append('offline-output lacks the candidate binding digest record')
            else:
                want = f'{manifest_sha256(ob_path)}  candidate-binding.json\n'
                if binding_sha.read_text() != want:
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
                    git_tree = git_out('rev-parse', head + '^{tree}')
                    if not git_tree or git_tree != ob.get('source_tree') or git_tree != kv.get('repo_tree'):
                        problems.append('offline candidate binding source tree does not re-derive from the candidate')
                    archive = subprocess.run(['git', '-C', str(repo_dir), 'archive', head], capture_output=True)
                    if archive.returncode or hashlib.sha256(archive.stdout).hexdigest() != ob.get('source_snapshot_sha256'):
                        problems.append('offline candidate binding source snapshot does not re-derive from the candidate')
        offline_pass, offline_cases = offline_receipts(offline_dir, ob, offline_required, problems)
    # V13's native half: the history-lane artifacts that the offline driver verified.
    problems.extend(f'missing history-lane artifact {name} for V13'
                    for name in HISTORY_ARTIFACTS if not (run_dir / name).is_file())
    missing = [rid for rid in required if rid not in seen]
    problems.extend(f'no receipt for required matrix row {rid}' for rid in missing)
    problems.extend(f'scenario {rid} has no PASS receipt' for rid in sorted(scenarios - set(seen)))
    result = {'complete': not problems, 'lane_rows': {fname: len(ids) for fname, (_, ids) in LANES.items()},
              'missing': missing, 'offline_rows': len(offline_pass), 'offline_required_rows': len(offline_required),
              'offline_cases': len(offline_cases), 'offline_required_cases': len(OFFLINE_CASES),
              'offline_receipts_by_row': offline_pass,
              'native_receipts_by_row': {rid: seen[rid] for rid in required if rid in seen},
              'review_rows': review_rows,
              'problems': problems, 'receipt_rows': len(set(seen) & set(required)), 'required_rows': len(required), 'candidate': head}
    print(json.dumps(result, indent=2))
    return 0 if result['complete'] else 2


def manifest_sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


if __name__ == '__main__':
    if len(sys.argv) != 3:
        sys.exit('usage: c09-matrix-status.py <run-dir> <matrix.tsv>')
    sys.exit(main(Path(sys.argv[1]), sys.argv[2]))
