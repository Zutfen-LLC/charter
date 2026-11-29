#!/usr/bin/env python3
"""Disconnected verifier controls over explicitly supplied synthetic exports."""
import hashlib
import stat
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

ROOT = Path('/input')
RESULT = Path('/result')
PROFILE = 'charter-s3-compliance-v1'
ANCHOR = (ROOT / 'anchor.txt').read_text().strip()
TRANSPORT = json.loads((ROOT / 'transport.json').read_text())
REPLACEMENT = json.loads((ROOT / 'replacement-transport.json').read_text()) if (ROOT / 'replacement-transport.json').exists() else None
REPLACEMENT_ANCHOR = (ROOT / 'replacement-anchor.txt').read_text().strip() if REPLACEMENT else None
HISTORICAL = json.loads((ROOT / 'historical-transport.json').read_text()) if (ROOT / 'historical-transport.json').exists() else None
HISTORICAL_ANCHOR = (ROOT / 'historical-anchor.txt').read_text().strip() if HISTORICAL else None
CANDIDATE_BINDING = json.loads((ROOT / 'candidate-binding.json').read_text())
UNSAFE_MANIFEST = (ROOT / 'unsafe-manifest.json').read_bytes()
UNSAFE_ANCHOR = (ROOT / 'unsafe-anchor.txt').read_text().strip()


def digest(data):
    return 'sha256:' + hashlib.sha256(data).hexdigest()


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':')).encode()


def unpack(transport, anchor, destination):
    return subprocess.run(
        ['/input/unpack', '-out', str(destination), '-profile', PROFILE, '-manifest-sha256', anchor],
        input=json.dumps(transport, separators=(',', ':')).encode(), capture_output=True, env={}, timeout=30)


def inventory(directory):
    result = []
    for path in sorted(directory.rglob('*')):
        meta = path.lstat()
        name = path.relative_to(directory).as_posix()
        if stat.S_ISLNK(meta.st_mode):
            result.append({'path': name, 'type': 'symlink', 'target_sha256': digest(os.readlink(path).encode())})
        elif stat.S_ISREG(meta.st_mode):
            result.append({'path': name, 'type': 'file', 'links': meta.st_nlink, 'bytes': meta.st_size, 'sha256': digest(path.read_bytes())})
        elif not stat.S_ISDIR(meta.st_mode):
            raise RuntimeError('unexpected special fixture member')
    return result


def verify(name, directory, expected, trusted=ANCHOR):
    before = inventory(directory)
    proc = subprocess.run(
        ['/input/verify', '-bundle', str(directory), '-profile', PROFILE, '-manifest-sha256', trusted],
        capture_output=True, text=True, env={}, timeout=30)
    if len(proc.stdout) + len(proc.stderr) > (1 << 20) or inventory(directory) != before:
        raise RuntimeError(f'{name}: verifier changed input inventory or exceeded synthetic log bounds')
    try:
        value = json.loads(proc.stdout)
    except Exception:
        raise RuntimeError(f'{name}: verifier did not emit structured JSON') from None
    if proc.returncode != expected or value.get('exit_code') != expected:
        raise RuntimeError(f'{name}: expected {expected}, got {proc.returncode}: {value}')
    if name in ('V01-intact-positive-control', 'V12-replacement-own-anchor') and value.get('result', {}).get('status') != 'complete':
        raise RuntimeError(f'{name}: expected complete positive result')
    if name == 'V13-historical-gap' and value.get('result', {}).get('status') != 'declared_gap':
        raise RuntimeError(f'{name}: expected declared_gap result')
    row = {'case': name, 'status': 'PASS', 'candidate_identity': CANDIDATE_BINDING, 'expected_exit': expected, 'actual_exit': proc.returncode, 'result': value, 'verified_input_members': before, 'trusted_manifest_sha256': trusted, 'argv': ['/input/verify','-bundle',str(directory),'-profile',PROFILE,'-manifest-sha256',trusted]}
    (RESULT / (name + '.json')).write_text(json.dumps(row, sort_keys=True, indent=2) + '\n')
    print(f'{name}: PASS expected={expected} actual={proc.returncode}', flush=True)
    return value


def mutate_case(name, base, edit, expected=3, trusted=ANCHOR):
    target = RESULT / (name + '-bundle')
    shutil.copytree(base, target)
    edit(target)
    verify(name, target, expected, trusted)


with tempfile.TemporaryDirectory(prefix='c09-offline-', dir='/tmp') as temporary:
    WORK = Path(temporary)
    if sorted(os.listdir('/sys/class/net')) != ['lo'] or len(Path('/proc/net/route').read_text().splitlines()) != 1:
        raise RuntimeError('runner is not isolated to loopback with no IPv4 routes')
    base = WORK / 'positive'
    proc = unpack(TRANSPORT, ANCHOR, base)
    if proc.returncode != 0:
        raise RuntimeError(f'positive unpack expected 0, got {proc.returncode}: {proc.stderr.decode(errors="replace")}')
    manifest_path = base / 'manifest.json'
    original_manifest = json.loads(manifest_path.read_bytes())
    if 'custody_audit' not in original_manifest:
        raise RuntimeError('positive control fixture lacks custody_audit')
    verify('V01-intact-positive-control', base, 0)

    event_rel = Path(original_manifest['turns'][0]['event_path'])
    object_rel = Path('objects') / original_manifest['objects'][0]['sha256'].removeprefix('sha256:')
    mutate_case('V02-remove-object', base, lambda d: (d / object_rel).unlink())
    mutate_case('V03-modify-object', base, lambda d: (d / object_rel).write_bytes(b'changed'))
    donor_rel = next(Path('objects') / entry['sha256'].removeprefix('sha256:') for entry in original_manifest['objects'][1:] if entry['sha256'] != original_manifest['objects'][0]['sha256'])
    mutate_case('V04-substitute-object', base, lambda d: (d / object_rel).write_bytes((base / donor_rel).read_bytes()))
    mutate_case('V05-modify-event', base, lambda d: (d / event_rel).write_bytes(b'{}\n'))
    mutate_case('V06-truncate-event-chain', base, lambda d: (d / event_rel).write_bytes(b''))

    # Re-anchor scope substitution so the test reaches scope/event consistency validation.
    def scope_change(d):
        m = json.loads((d / 'manifest.json').read_bytes())
        m['scope']['tenant_id'] = '235f8b70-2a1d-4c83-9c3c-000000000001'
        raw = canonical(m)
        (d / 'manifest.json').write_bytes(raw)
        return digest(raw)
    target = RESULT / 'V07-change-scope-bundle'
    shutil.copytree(base, target)
    changed_anchor = scope_change(target)
    verify('V07-changed-scope-original-anchor', target, 3)
    verify('V07-changed-scope-semantic-control', target, 3, changed_anchor)
    mutate_case('V08-change-manifest', base, lambda d: (d / 'manifest.json').write_bytes(b'{}'))

    # The trusted V09 manifest/anchor pair is supplied and authenticated outside this verifier harness.
    target = RESULT / 'V09-unsafe-member-path-bundle'
    shutil.copytree(base, target)
    authenticated_unsafe = json.loads(UNSAFE_MANIFEST)
    if authenticated_unsafe['turns'][0]['event_path'] != '../unsafe.jsonl':
        raise RuntimeError('independently prepared V09 manifest lacks the unsafe path')
    (target / 'manifest.json').write_bytes(UNSAFE_MANIFEST)
    verify('V09-unsafe-path-original-anchor', target, 3)
    verify('V09-unsafe-path-authenticated-semantic-control', target, 3, UNSAFE_ANCHOR)

    def symlink_member(d):
        p = d / event_rel
        p.unlink()
        p.symlink_to('synthetic-link-target.jsonl')
    mutate_case('V10-symlink-member', base, symlink_member)

    def hardlink_member(d):
        p = d / event_rel
        os.link(p, d / 'events' / 'unexpected-hardlink.jsonl')
    mutate_case('V10-hardlink-member', base, hardlink_member)
    verify('V11-wrong-anchor', base, 3, 'sha256:' + '0' * 64)

    if REPLACEMENT is None or HISTORICAL is None:
        raise RuntimeError('V12 and V13 require authentic replacement and historical fixture pairs')
    assert REPLACEMENT_ANCHOR is not None and HISTORICAL_ANCHOR is not None

    replacement = WORK / 'replacement'
    proc = unpack(REPLACEMENT, REPLACEMENT_ANCHOR, replacement)
    if proc.returncode != 0:
        raise RuntimeError(f'V12 replacement unpack expected 0, got {proc.returncode}: {proc.stderr.decode(errors="replace")}')
    replacement_manifest = json.loads((replacement / 'manifest.json').read_bytes())
    if 'custody_audit' not in replacement_manifest:
        raise RuntimeError('V12 authentic replacement lacks custody_audit')
    verify('V12-replacement-own-anchor', replacement, 0, REPLACEMENT_ANCHOR)
    verify('V12-replacement-original-anchor-refusal', replacement, 3, ANCHOR)

    historical = WORK / 'historical'
    proc = unpack(HISTORICAL, HISTORICAL_ANCHOR, historical)
    if proc.returncode != 2:
        raise RuntimeError(f'V13 history unpack expected distinct incomplete exit 2, got {proc.returncode}: {proc.stderr.decode(errors="replace")}')
    result = verify('V13-historical-gap', historical, 2, HISTORICAL_ANCHOR)
    if result.get('result', {}).get('status') != 'declared_gap':
        raise RuntimeError(f'V13 expected declared_gap status, got {result}')

    # Modify a history event after the authenticated unpack. The retained anchor is still valid,
    # so the negative has to reach event verification and fail as an integrity refusal.
    history_tampered = RESULT / 'V13-historical-tampered-bundle'
    shutil.copytree(historical, history_tampered)
    history_event = next((history_tampered / 'events').iterdir())
    history_event.write_bytes(history_event.read_bytes() + b'{}\n')
    verify('V13-historical-tamper-reaches-verifier', history_tampered, 3, HISTORICAL_ANCHOR)

    # Retain actual authenticated input bytes and unpacked positives in the evidence directory.
    for name, source in [('positive', base), ('replacement', replacement), ('historical', historical)]:
        shutil.copytree(source, RESULT / (name + '-bundle'))
print('V01–V13 complete on supplied fixtures; consult source and input bindings for provenance', flush=True)
(RESULT / 'qualification-status.txt').write_text('OFFLINE_CHECKS_COMPLETE; does not imply C09 qualification\n')
