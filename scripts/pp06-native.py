#!/usr/bin/env python3
"""Run only PP06 probe + verifier on a fresh, disposable Linux amd64 runner."""
import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import signal
import subprocess
import tempfile
import time


class Refused(Exception):
    pass


GO = 'da18191ddb7db8a9339816f3e2b54bdded8047cdc2a5d67059478f8d1595c43f'
CURRENT_GO_VERSION = 'go1.27.4'
CURRENT_GO_SHA256 = '7226736c2339719cda28fbf3a54d71aa63bcefe376e98cef00034268dab24840'
TOOLCHAINS = {'historical-c09': ('go1.24.7', GO), 'current-main': (CURRENT_GO_VERSION, CURRENT_GO_SHA256)}
WEED = 'b0e48a0d0bd26d206cc4e96b3edcfebded8086b47d77f619b9a676f4f51abd36'
IMAGES = {
    'postgres': ('f2f98726820d0342055351c6e9d36e705f5bfffb3dd53ff556325114b08afb6d',
                 'a3c40a6a77a9a545ed6d766860c45f82ab8bc254148266e56c4139f91beec635'),
    'runner': ('4ebd099cae89439fff17af404a9c724079d439b4d92178819318735312ee9eb3',
               '700238531223c52ae1d664d7568dd343614e8cc9752a11520123519c636f85a8'),
}
# The exact outputs expected of the unchanged C09 drivers, not inferred from
# whatever receipts the invocation happened to produce.
VERIFIER: dict[str, int] = dict((name, 3) for name in '''
V02-remove-object V03-modify-object V04-substitute-object V05-modify-event
V06-truncate-event-chain V07-changed-scope-original-anchor V07-changed-scope-semantic-control
V08-change-manifest V09-unsafe-path-original-anchor V09-unsafe-path-authenticated-semantic-control
V10-symlink-member V10-hardlink-member V11-wrong-anchor V12-replacement-original-anchor-refusal
V13-historical-tamper-reaches-verifier
'''.split())
VERIFIER.update({'V01-intact-positive-control': 0, 'V12-replacement-own-anchor': 0,
                 'V13-historical-gap': 2})
FIXTURES = {'positive-anchor.txt': 'anchor.txt', 'positive-transport.json': 'transport.json',
            **{f'{kind}-{suffix}': f'{kind}-{suffix}' for kind in ('replacement', 'historical')
               for suffix in ('anchor.txt', 'transport.json')},
            'unsafe-anchor.txt': 'unsafe-anchor.txt', 'unsafe-manifest.json': 'unsafe-manifest.json'}


def need(condition, reason):
    if not condition:
        raise Refused(reason)


def digest(path):
    sha = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            sha.update(block)
    return sha.hexdigest()


def probe_names(run):
    return [f'{op}_charter-c04-{bucket}-{run}' for bucket in ('protected', 'control', 'plain')
            for op in ('create', 'enable_versioning')] + '''
configure_compliance_default actual_runtime_bucket_config actual_runtime_protected_put
 default_applied_by_storage protected_initial_readback admin_unprotected_exact_delete_positive
 admin_set_retention_on_unprotected_version admin_delete_exact admin_bypass_compliance admin_shorten_to_future
 runtime_delete_exact runtime_delete_marker runtime_shorten_to_future runtime_downgrade runtime_remove_retention
 runtime_bypass_compliance new_latest_never_substitutes_exact_version runtime_bucket_delete runtime_suspend_versioning
 runtime_remove_lock_default runtime_write_policy runtime_write_lifecycle runtime_write_other_bucket
 runtime_unqualified_latest_read wrong_initial_mode explicit_short_retention runtime_admin_key_creation
 runtime_cannot_change_legal_hold legal_hold_set_and_readback legal_hold_blocks_delete legal_hold_release_allows_delete
 records_delete_expired records_bucket_delete records_suspend_versioning records_remove_lock_default
 runtime_cannot_delete_expired
'''.split() + [f'conditional_create_32_round_{i}' for i in range(6)]


def passed_probe(rows, run):
    need(Counter(row['name'] for row in rows) == Counter(probe_names(run)), 'probe-census')
    need(all(row['passed'] is True for row in rows), 'probe-check-failed')
    return len(rows)


def passed_verifier(out, binding):
    need({p.stem for p in out.glob('V*.json')} == VERIFIER.keys(), 'verifier-census')
    for name, rc in VERIFIER.items():
        row = json.loads((out / f'{name}.json').read_text())
        need(row['case'] == name and row['status'] == 'PASS' and row['candidate_identity'] == binding
             and all(type(code) is int and code == rc for code in
                     (row['expected_exit'], row['actual_exit'], row['result']['exit_code'])), 'verifier-result')
        if rc != 3:
            need(row['result'].get('result', {}).get('status') == {0: 'complete', 2: 'declared_gap'}[rc],
                 'verifier-semantics')
    return len(VERIFIER)


def read(cmd, *, env=None):
    return subprocess.check_output(cmd, env=env, stderr=subprocess.DEVNULL, timeout=15, text=True).strip()


def inventory(env):
    return {key: set(read(['docker', key, 'ls', *flags], env=env).splitlines())
            for key, flags in [('container', ['-aq', '--no-trunc']), ('volume', ['-q']),
                               ('network', ['-q', '--no-trunc'])]}


def run_phase(report, key, work, env, seconds, *cmd):
    report['stage'] = key
    start = time.monotonic()
    with (work / (key + '.log')).open('wb') as log:
        with subprocess.Popen(cmd, env=env, stdout=log, stderr=subprocess.STDOUT,
                              start_new_session=True) as process:
            try:
                report[key + '_exit'] = process.wait(timeout=seconds)
            except (subprocess.TimeoutExpired, Refused):
                # The historical drivers own normal teardown. Give their EXIT
                # traps a chance before the disposable-VM inventory backstop.
                try:
                    os.killpg(process.pid, signal.SIGTERM)
                    process.wait(timeout=15)
                except ProcessLookupError:
                    pass
                except subprocess.TimeoutExpired:
                    pass
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                raise
            finally:
                report[key + '_seconds'] = round(time.monotonic() - start, 2)
    need(report[key + '_exit'] == 0, key + '-nonzero')


def verified_inputs(work, report, env, fixtures):
    logs = (work / 'prep/pp06-prepare.txt').read_text().splitlines()
    profile = env['PP06_TOOLCHAIN_PROFILE']
    release, archive = TOOLCHAINS[profile]
    version_string = f'{release} linux/amd64'
    need(any(line.endswith(' result=PREPARED') for line in logs) and
         any(line.endswith(' repo_head=' + report['candidate']) for line in logs) and
         f'toolchain_profile={profile}' in logs and
         f'go_tarball_sha256={archive} verified=go.dev-published' in logs and
         any(line.startswith(f'go_tree_byte_verified=ok distribution={archive} files=') for line in logs) and
         f'go_version=go version {version_string}' in logs and
         'weed_member=weed-only digest_verified_before_install=yes' in logs and
         f'weed_sha256={WEED}' in logs and 'offline_build=ok GOPROXY=off' in logs and
         any(line.startswith('module_cache=') and line.endswith(' go_mod_verify=ok GOPROXY=off') for line in logs),
         'prepare-receipt')
    need(digest(work / f'tools/downloads/{release}.linux-amd64.tar.gz') == archive, 'go-distribution-digest')
    need(digest(work / 'tools/weed') == WEED, 'weed-digest')
    images = {}
    for name, (registry, image) in IMAGES.items():
        ref = f'{"golang" if name == "runner" else name}@sha256:{registry}'
        image_id = 'sha256:' + image
        need(f'{name} image_id_verified={image_id} ref={ref}' in logs and
             read(['docker', 'image', 'inspect', '--format', '{{.Id}} {{.Os}}/{{.Architecture}}',
                   image_id], env=env) == image_id + ' linux/amd64', 'image-identity')
        images[name] = {'ref': ref, 'id': image_id}
    manifest = json.loads((fixtures / 'identity.json').read_text())
    version = 'pp06-offline-fixtures-v1'
    files = {name: 'sha256:' + digest(fixtures / name) for name in FIXTURES}
    need(manifest['fixture_version'] == version and manifest['files'] == files and
         f'offline_fixtures=verified fixture_version={version}' in logs, 'fixture-identity')
    return dict(go_version=version_string, go_distribution_sha256=archive, go_tree_verified=True,
                weed_sha256=WEED, images=images, go_modules_verified=True,
                go_mod_sha256=digest(Path('go.mod')), go_sum_sha256=digest(Path('go.sum')),
                fixture_version=version, fixture_identity_sha256=digest(fixtures / 'identity.json'),
                fixture_files=files)


def binary_proof(path, expected_digest):
    need(isinstance(expected_digest, str) and re.fullmatch(r'[0-9a-f]{64}', expected_digest) and
         path.is_file() and path.read_text() == f'{CURRENT_GO_VERSION}\t{expected_digest}\n',
         'build-toolchain-binding')
    return dict(go_version=CURRENT_GO_VERSION, sha256=expected_digest)


def probe_evidence(out, report, work):
    need((out / 'status.txt').read_text().strip() ==
         'probe-only completed; integrated C09 test/offline matrix not claimed', 'probe-status')
    binding = json.loads((out / 'binary-binding.json').read_text())
    run = binding['run_uuid']
    need(re.fullmatch(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}', run), 'probe-run-id')
    suffix = run.replace('-', '')
    short = suffix[:16]
    need(binding['repo_head'] == report['candidate'] and binding['repo_tree'] == report['tree'] and
         binding['payload_source'] == 'git-archive:' + report['candidate'] and binding['weed_sha256'] == WEED and
         binding['c09_pilot_test_sha256'] is None, 'probe-binding')
    if report.get('toolchain_profile') == 'current-main':
        report['built_programs']['charter'] = binary_proof(work / 'build-evidence/charter.txt',
                                                            binding['charter_sha256'])
    native = json.loads((out / f'native-{short}.json').read_text())
    need(native['run'] == short and native['identity'] == dict(repo_head=report['candidate'],
         probe_sha256=digest(Path('scripts/retention-lab/native-probe.py'))) and
         binding['native_probe_sha256'] == native['identity']['probe_sha256'], 'probe-identity')
    report['probe_passed'] = passed_probe(native['checks'], short)
    for name in (f'qualification-{short}', f'qualification-foreign-{short}'):
        canary = json.loads((out / (name + '.json')).read_text())['canary_readback']
        need(canary['mode'] == 'COMPLIANCE' and canary['get']['status'] == canary['retention']['status'] == 200,
             'probe-canary')
    lines = (out / f'teardown-{run}.txt').read_text().splitlines()
    need(len(lines) == 4 and lines[:2] == [f'absent c09-run-{suffix}', f'absent c09-pg-{suffix}'] and
         lines[2].startswith(f'absent scratch {work}/tmp/c09-{run}.') and lines[3].endswith(' exit=0'),
         'probe-driver-teardown')
    report['probe_driver_teardown'] = True


def verifier_evidence(out, report, work):
    need((out / 'exit').read_text() == '0\n' and (out / 'qualification-status.txt').read_text().strip() ==
         'OFFLINE_CHECKS_COMPLETE; does not imply C09 qualification', 'verifier-status')
    binding = json.loads((out / 'candidate-binding.json').read_text())
    need(binding['repo_head'] == report['candidate'] and binding['source_tree'] == report['tree'] and
         binding['payload_source'] == 'git-archive:' + report['candidate'] and 'native_run_uuid' not in binding and
         binding['manifest_sha256'] == digest(out / 'inputs.sha256'), 'verifier-binding')
    members = dict(line.split('  ./', 1)[::-1] for line in (out / 'inputs.sha256').read_text().splitlines())
    fixture_hashes = report['inputs']['fixture_files']
    need(members == {**{staged: fixture_hashes[src].removeprefix('sha256:') for src, staged in FIXTURES.items()},
                     'cases.py': digest(Path('scripts/c09-offline-cases.py')),
                     'unpack': binding['unpack_sha256'], 'verify': binding['verify_sha256']} and
         binding['cases_sha256'] == members['cases.py'] and
         (out / 'binding.sha256').read_text() == f'{digest(out / "candidate-binding.json")}  candidate-binding.json\n' and
         Counter((out / 'input-readback.txt').read_text().splitlines()) ==
         Counter([f'./{name}: OK' for name in members] + ['candidate-binding.json: OK']), 'verifier-input-readback')
    if report.get('toolchain_profile') == 'current-main':
        for name in ('unpack', 'verify'):
            report['built_programs'][name] = binary_proof(work / f'build-evidence/{name}.txt', members[name])
    report['verifier_passed'] = passed_verifier(out, binding)
    lines = (out / 'cleanup.txt').read_text().splitlines()
    need(len(lines) == 3 and re.fullmatch(r'container absent: charter-c09-offline-[a-zA-Z0-9]{8}', lines[0]) and
         lines[1] == f'absent scratch {work}/tmp/c09-offline.{lines[0][-8:]}' and
         lines[2].startswith(f'absent scratch {work}/tmp/c09-offline-src.'), 'verifier-driver-teardown')
    report['verifier_driver_teardown'] = True
    # The unchanged driver's --network none and the cases' in-container
    # loopback/no-IPv4-route assertion precede all case receipts.
    report['verifier_network'] = 'none; in-container loopback only, no IPv4 routes'


def teardown(work, env, baseline):
    # The drivers should leave no deltas. If they failed to clean up, remove
    # only new containers on this disposable runner, then read back again.
    # A repaired leak still fails the lane.
    try:
        final = inventory(env)
        if final == baseline:
            return 'clean'
        extras = final['container'] - baseline['container']
        for container in sorted(extras):
            read(['docker', 'container', 'rm', '-fv', container], env=env)
        return 'recovered-leak' if inventory(env) == baseline else 'resources-remain'
    except (OSError, subprocess.SubprocessError):
        return 'inventory-or-removal-failed'


def remove_scratch(work):
    # Go makes extracted module directories read-only. Make only these
    # run-owned directories writable, without following links, before removal.
    modules = work / 'modules'
    try:
        if not modules.is_symlink():
            for directory, _, _ in os.walk(modules, followlinks=False):
                os.chmod(directory, 0o700, follow_symlinks=False)
        shutil.rmtree(work)
    except OSError:
        pass
    return not os.path.lexists(work)


def qualify(candidate, scratch, report, profile):
    start = time.monotonic()
    scratch.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix='pp06-native-', dir=scratch)).resolve()
    env = {'PATH': os.environ['PATH'], 'LANG': 'C.UTF-8', 'HOME': str(work / 'home'),
           'TMPDIR': str(work / 'tmp'), 'GOMODCACHE': str(work / 'modules'), 'GOCACHE': str(work / 'gocache'),
           'PP06_TOOLS': str(work / 'tools'), 'PP06_RECEIPTS': str(work / 'prep'),
           'PP06_TOOLCHAIN_PROFILE': profile,
           'CHARTER_C09_CANDIDATE': candidate}
    baseline = None
    try:
        Path(env['HOME']).mkdir()
        Path(env['TMPDIR']).mkdir()
        report['stage'] = 'preflight'
        need(re.fullmatch(r'[0-9a-f]{40}', candidate) and read(['git', 'rev-parse', 'HEAD']) == candidate and
             not read(['git', 'status', '--porcelain=v1', '--untracked-files=all']), 'candidate-checkout')
        report['tree'] = read(['git', 'rev-parse', 'HEAD^{tree}'])
        info = '{{json .OSType}} {{json .Architecture}} {{json .Driver}} {{json .ServerVersion}} {{json .DriverStatus}}'
        os_type, arch, driver, version, status = read(['docker', 'info', '--format', info], env=env).split(' ', 4)
        need(platform.system() == 'Linux' and platform.machine() == 'x86_64' and os_type == '"linux"' and
             arch == '"x86_64"' and driver == '"overlay2"' and
             'io.containerd.snapshotter.v1' not in status, 'runner-classic-store-required')
        version = json.loads(version)
        need(re.fullmatch(r'[0-9A-Za-z.+~_-]+', version), 'docker-version-format')
        report['runner'] = dict(platform='linux/amd64', docker=version, image_store='classic/overlay2')
        baseline = inventory(env)
        need(not baseline['container'] and not baseline['volume'], 'runner-not-disposable-fresh')
        fixtures = Path('fixtures/pp06-offline')
        run_phase(report, 'prepare', work, env, 600, 'bash', 'scripts/pp06-prepare.sh')
        report['stage'] = 'verify-inputs'
        report['inputs'] = verified_inputs(work, report, env, fixtures)
        offline = dict(env, GOPROXY='off', GOSUMDB='off', C09_GO=str(work / 'tools/go/bin/go'))
        bind = ('bash', '-euc', 'source "$PP06_TOOLS/go-env.sh"; exec "$@"', 'pp06')
        weed = str(work / 'tools/weed')
        if profile == 'current-main':
            proofs = work / 'build-evidence'
            proofs.mkdir()
            offline.update(C09_GO=str(Path('scripts/pp06-build-go').resolve()), PP06_BUILD_EVIDENCE=str(proofs))
            probe_cmd = ('scripts/pp06-probe.sh', offline['C09_GO'], weed)
        else:
            probe_cmd = ('scripts/c09-pilot.sh', '--probe-only', '--go', offline['C09_GO'], '--weed', weed)
        probe = work / 'probe-evidence'
        probe.mkdir()
        run_phase(report, 'probe', work, dict(offline, CHARTER_C09_EVIDENCE=str(probe)), 300,
                  *bind, *probe_cmd)
        report['stage'] = 'probe-evidence'
        probe_evidence(probe, report, work)
        verifier = work / 'verifier-evidence'
        run_phase(report, 'verifier', work, offline, 240, *bind, 'scripts/c09-offline.sh',
                  str(fixtures / 'positive-transport.json'), str(fixtures / 'positive-anchor.txt'), str(verifier),
                  '--unsafe-path', str(fixtures / 'unsafe-manifest.json'), str(fixtures / 'unsafe-anchor.txt'),
                  '--replacement', str(fixtures / 'replacement-transport.json'), str(fixtures / 'replacement-anchor.txt'),
                  '--historical', str(fixtures / 'historical-transport.json'), str(fixtures / 'historical-anchor.txt'))
        report['stage'] = 'verifier-evidence'
        verifier_evidence(verifier, report, work)
        report['stage'] = 'complete'
    except Refused as error:
        report['failure'] = str(error)
    except subprocess.TimeoutExpired:
        report['failure'] = 'phase-timeout'
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError, AttributeError):
        # No raw driver stdout, failing file content, env or argv in the receipt.
        report['failure'] = 'command-or-evidence-error'
    finally:
        report['docker_teardown'] = teardown(work, env, baseline) if baseline is not None else 'not-started'
        report['scratch_absent'] = remove_scratch(work)
        if not report['scratch_absent'] or report['docker_teardown'] not in ('clean', 'not-started'):
            report.setdefault('failure', 'teardown')
        report['wall_seconds'] = round(time.monotonic() - start, 2)
        report['verdict'] = ('PASS' if report['stage'] == 'complete' and report['docker_teardown'] == 'clean'
                             and report['scratch_absent'] and 'failure' not in report else 'FAIL')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--candidate', required=True)
    parser.add_argument('--scratch', required=True, type=Path)
    parser.add_argument('--receipt', required=True, type=Path)
    parser.add_argument('--toolchain', choices=tuple(TOOLCHAINS), default='historical-c09')
    args = parser.parse_args()
    if not re.fullmatch(r'[0-9a-f]{40}', args.candidate):
        parser.error('candidate must be a full commit SHA')
    if os.environ.get('GITHUB_ACTIONS') == 'true':
        need(args.toolchain == 'current-main' and os.environ.get('GITHUB_REPOSITORY') == 'Zutfen-LLC/charter' and
             os.environ.get('GITHUB_REF') == 'refs/heads/main' and
             os.environ.get('GITHUB_EVENT_NAME') in ('schedule', 'workflow_dispatch') and
             os.environ.get('GITHUB_SHA') == args.candidate, 'not-trusted-main-event')
    os.umask(0o077)
    args.receipt.parent.mkdir(parents=True, exist_ok=True)
    report: dict[str, object] = dict(schema='pp06-native-v1', verdict='FAIL', stage='initialization',
                                    candidate=args.candidate, probe_expected=48, verifier_expected=18,
                                    probe_passed=0, verifier_passed=0)
    if args.toolchain == 'current-main':
        report.update(schema='pp06-native-v2', toolchain_profile=args.toolchain, built_programs={})
    # Convert ordinary cancellation into the same cleanup path as timeouts.
    def interrupted(signum, frame):
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        raise Refused('interrupted')

    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGINT, interrupted)
    try:
        qualify(args.candidate, args.scratch, report, args.toolchain)
    finally:
        args.receipt.write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    print(f"PP06 native: {report['verdict']} ({report['stage']}; {report.get('failure', 'see receipt')})")
    return 0 if report['verdict'] == 'PASS' else 1


if __name__ == '__main__':
    raise SystemExit(main())
