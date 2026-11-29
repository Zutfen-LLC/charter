"""Exercise the integrated receipt adjudicator without Docker or product fixtures."""
import copy
import csv
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MATRIX = ROOT / 'docs/c09-qualification-matrix-v1.tsv'
SCRIPT = ROOT / 'scripts/c09-matrix-status.py'
CASES = {
    'V01-intact-positive-control': (0, 'complete'),
    **dict.fromkeys(('V02-remove-object', 'V03-modify-object', 'V04-substitute-object',
                     'V05-modify-event', 'V06-truncate-event-chain',
                     'V07-changed-scope-original-anchor', 'V07-changed-scope-semantic-control',
                     'V08-change-manifest', 'V09-unsafe-path-original-anchor',
                     'V09-unsafe-path-authenticated-semantic-control', 'V10-hardlink-member',
                     'V10-symlink-member', 'V11-wrong-anchor',
                     'V12-replacement-original-anchor-refusal',
                     'V13-historical-tamper-reaches-verifier'), (3, None)),
    'V12-replacement-own-anchor': (0, 'complete'),
    'V13-historical-gap': (2, 'declared_gap'),
}
LANES = {'c09-faults.json': 'scenarios', 'c09-restart.json': 'scenarios',
         'c09-races.json': 'rows', 'c09-disposal.json': 'rows',
         'c09-workflow.json': 'receipts', 'c08-history-export.json': None}
UUID = 'aabbccdd-eeff-4411-8811-123456789abc'
SHORT = UUID.replace('-', '')[:16]
NAME = 'c09-run-' + UUID.replace('-', '')
HOST = '0123456789ab'
IMAGE = 'sha256:' + 'a'*64


def sha(data):
    return hashlib.sha256(data).hexdigest()


class C09ReceiptTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.repo = Path(cls.tmp.name) / 'repo'
        cls.repo.mkdir()
        cls.matrix = cls.repo / 'docs' / MATRIX.name
        cls.matrix.parent.mkdir()
        shutil.copyfile(MATRIX, cls.matrix)
        cls.git('init', '-q')
        cls.git('add', '.')
        cls.git('-c', 'user.name=C09 fixture', '-c', 'user.email=c09@example.invalid',
                '-c', 'commit.gpgsign=false', 'commit', '-qm', 'qualification fixture')
        cls.head = cls.git('rev-parse', 'HEAD').decode().strip()
        cls.tree = cls.git('rev-parse', 'HEAD^{tree}').decode().strip()
        cls.snapshot = sha(cls.git('archive', cls.head))

    @classmethod
    def git(cls, *args):
        return subprocess.check_output(['git', '-C', str(cls.repo), *args])

    def setUp(self):
        td = tempfile.TemporaryDirectory(dir=self.tmp.name)
        self.addCleanup(td.cleanup)
        self.run_dir = Path(td.name)
        self.off = self.run_dir / 'offline-output'
        self.off.mkdir()
        source = (f'repo_head={self.head}\nrepo_tree={self.tree}\npayload_source=git-archive:{self.head}\n'
                  f'run_uuid={UUID}\nguest_container_name={NAME}\n')
        self.text(f'source-{UUID}.txt', source)
        self.digests = {n: sha(n.encode()) for n in
                        ('c09-pilot.test', 'charter', 'weed', 'native-probe.py', 'lab-qualification.py', 'run.sh')}
        self.digests['source.txt'] = sha(source.encode())
        manifest = ''.join(f'{d}  {n}\n' for n, d in self.digests.items())
        self.text(f'payload-{UUID}.sha256', manifest)
        m = sha(manifest.encode())
        self.text(f'inputs-{UUID}.txt', source + f'run={UUID}\nmode=full\nrepo_status=clean\nmanifest_sha256={m}\nrunner_image={IMAGE}\n')
        self.put(f'guest-identity-{UUID}.json', dict(container_id='d'*64, name='/'+NAME, hostname=HOST, image=IMAGE, exit_code=0))
        self.identity = dict(candidate_sha=self.head, source_tree=self.tree, run_uuid=UUID,
                             payload_manifest_sha256=m, binary_sha256=self.digests['c09-pilot.test'], guest_hostname=HOST)
        self.put('binary-binding.json', dict(repo_head=self.head, payload_source='git-archive:'+self.head,
                  manifest_sha256=m, repo_tree=self.tree, run_uuid=UUID, guest_hostname=HOST, c09_pilot_test_sha256=self.digests['c09-pilot.test'],
                  charter_sha256=self.digests['charter'], weed_sha256=self.digests['weed'],
                  native_probe_sha256=self.digests['native-probe.py'], lab_qualification_sha256=self.digests['lab-qualification.py'],
                  guest_script_sha256=self.digests['run.sh']))
        groups = [([f'G{i:02}' for i in range(1, 9)] + ['P06', 'P07', 'P08']), ['G09', 'G10', 'G11'],
                  [f'P{i:02}' for i in range(1, 6)] + [f'E{i:02}' for i in range(1, 9)],
                  [f'H{i:02}' for i in range(1, 5)],
                  [r['id'] for r in csv.DictReader(self.matrix.read_text().splitlines(), delimiter='\t') if r['id'][0] in 'ABC']]
        for (name, key), ids in zip(LANES.items(), groups):
            rows = [dict(id=i, status='PASS') for i in ids]
            doc = {key: rows, 'binding': self.identity}
            if name in ('c09-faults.json', 'c09-restart.json'):
                doc['candidate'] = self.head
            elif name == 'c09-workflow.json':
                doc.update(scenarios=rows, candidate_head=self.head, source_tree=self.tree,
                           payload_manifest_sha256=m, binary_sha256=self.identity['binary_sha256'])
            self.put(name, doc)
        self.fixtures = {'c09-transport.json': 'transport.json', 'c09-anchor.txt': 'anchor.txt',
                         'c09-unsafe-manifest.json': 'unsafe-manifest.json', 'c09-unsafe-anchor.txt': 'unsafe-anchor.txt',
                         'c09-replacement.json': 'replacement-transport.json', 'c09-replacement-anchor.txt': 'replacement-anchor.txt',
                         'c08-history-transport.json': 'historical-transport.json', 'c09-historical-anchor.txt': 'historical-anchor.txt'}
        for host, offline in self.fixtures.items():
            data = json.dumps({'fixture': host}) if host.endswith('.json') else 'sha256:' + sha(host.encode()) + '\n'
            self.text(host, data)
            self.text('offline-output/'+offline, data)
        self.put('c08-history-export.json', {'binding': self.identity,
                 'trusted_manifest_digest': (self.run_dir/'c09-historical-anchor.txt').read_text().strip(),
                 'transport_sha256': 'sha256:' + sha((self.run_dir/'c08-history-transport.json').read_bytes())})
        checks = ('configure_compliance_default', 'default_applied_by_storage', 'protected_initial_readback',
                  'legal_hold_set_and_readback', 'legal_hold_blocks_delete', 'legal_hold_release_allows_delete')
        self.put(f'native-{SHORT}.json', dict(run=SHORT, identity=dict(repo_head=self.head, probe_sha256=self.digests['native-probe.py']),
                 checks=[dict(name=n, passed=True) for n in checks]))
        offline_manifest = ''.join(f'{sha((self.off/name).read_bytes())}  ./{name}\n'
                                   for name in sorted(self.fixtures.values()))
        self.text('offline-output/inputs.sha256', offline_manifest)
        self.ob = dict(repo_head=self.head, source_tree=self.tree, payload_source='git-archive:'+self.head,
                       manifest_sha256=sha(offline_manifest.encode()), source_snapshot_sha256=self.snapshot, native_run_uuid=UUID)
        self.put('offline-output/candidate-binding.json', self.ob)
        self.text('offline-output/binding.sha256', sha((self.off/'candidate-binding.json').read_bytes())+'  candidate-binding.json\n')
        for case, (rc, status) in CASES.items():
            result = dict(exit_code=rc)
            if status:
                result['result'] = dict(status=status)
            self.put(self.filename(case), dict(case=case, status='PASS', expected_exit=rc, actual_exit=rc,
                                               result=result, candidate_identity=self.ob))

    def filename(self, case):
        return f'offline-output/{case}.json'

    def text(self, name, text):
        (self.run_dir / name).write_text(text)

    def put(self, name, data):
        self.text(name, json.dumps(data))

    def get(self, name):
        return json.loads((self.run_dir / name).read_text())

    def call(self, legacy=False):
        if legacy:
            self.put('c09-races.json', self.get('c09-races.json')['rows'])
        p = subprocess.run([sys.executable, str(SCRIPT), str(self.run_dir), str(self.matrix)],
                           capture_output=True, text=True)
        self.assertIn(p.returncode, (0, 2), p.stderr)
        result = json.loads(p.stdout)
        self.assertEqual(p.returncode, 0 if result['complete'] else 2)
        return result

    def refusal(self, message):
        result = self.call()
        self.assertFalse(result['complete'])
        self.assertTrue(any(message in p for p in result['problems']), result['problems'])

    def test_complete_matrix_reports_cases_separately(self):
        result = self.call()
        self.assertTrue(result['complete'], result['problems'])
        self.assertEqual((result['receipt_rows'], result['offline_rows'], result['offline_cases']), (44, 13, 18))

    def test_every_variant_is_required(self):
        for case in CASES:
            with self.subTest(case=case):
                path = self.run_dir / self.filename(case)
                raw = path.read_bytes()
                path.unlink()
                try:
                    self.refusal(f'missing offline case {case}')
                finally:
                    path.write_bytes(raw)

    def test_duplicate_unexpected_and_filename_mismatch(self):
        name = self.filename('V01-intact-positive-control')
        doc = self.get(name)
        for alt, changes, expected in [
            ('duplicate', {}, 'duplicate offline case'),
            ('V01-unexpected', {'case': 'V01-unexpected'}, 'unexpected offline case'),
            ('V01-rename', {}, 'does not match offline case filename'),
        ]:
            with self.subTest(alt=alt):
                self.put(self.filename(alt), dict(doc, **changes))
                if alt == 'V01-rename':
                    (self.run_dir / name).unlink()
                try:
                    self.refusal(expected)
                finally:
                    (self.run_dir / self.filename(alt)).unlink()
                    self.put(name, doc)

    def test_expected_actual_structured_exits_and_candidate_are_independent(self):
        name = self.filename('V01-intact-positive-control')
        doc = self.get(name)
        for changes, expected in [({'expected_exit': 3}, 'expected_exit'), ({'actual_exit': 3}, 'actual_exit'),
                                  ({'actual_exit': False}, 'actual_exit'),
                                  ({'result': dict(doc['result'], exit_code=3)}, 'structured exit'),
                                  ({'candidate_identity': dict(self.ob, repo_head='0'*40)}, 'candidate identity'),
                                  ({'candidate_identity': dict(self.ob, manifest_sha256='0'*64)}, 'candidate identity'),
                                  ({'status': 'FAIL'}, 'not PASS')]:
            with self.subTest(changes=changes):
                self.put(name, dict(doc, **changes))
                self.refusal(expected)

    def test_required_result_semantics(self):
        for case, (rc, status) in CASES.items():
            if status is not None:
                with self.subTest(case=case):
                    name = self.filename(case)
                    doc = self.get(name)
                    self.put(name, dict(doc, result=dict(exit_code=rc, result=dict(status='wrong'))))
                    self.refusal('structured status')
                    self.put(name, doc)

    def test_all_mandatory_lanes_reject_missing_and_conflicting_binding_fields(self):
        for name in LANES:
            original = self.get(name)
            for field in self.identity:
                for remove in (False, True):
                    with self.subTest(lane=name, field=field, remove=remove):
                        doc = copy.deepcopy(original)
                        if remove:
                            del doc['binding'][field]
                        else:
                            doc['binding'][field] = {'candidate_sha': 'b'*40, 'source_tree': 'c'*40,
                                'run_uuid': 'aabbccdd-eeff-4411-8811-123456789abd',
                                'payload_manifest_sha256': 'd'*64, 'binary_sha256': 'e'*64,
                                'guest_hostname': HOST[:-1]+'d'}[field]
                        self.put(name, doc)
                        self.refusal(f'{name}: binding {field}')
            self.put(name, original)

    def test_guest_binary_binding_must_match_payload_manifest(self):
        name = 'binary-binding.json'
        doc = self.get(name)
        self.put(name, dict(doc, c09_pilot_test_sha256='a'*64))
        self.refusal('binary binding c09_pilot_test_sha256')

    def test_manifest_covered_source_binds_run_and_guest(self):
        self.text(f'source-{UUID}.txt', 'unbound source\n')
        self.refusal('payload source record')

    def test_metadata_name_cannot_hide_a_duplicate_receipt(self):
        self.put('offline-output/run.log', self.get(self.filename('V01-intact-positive-control')))
        self.refusal('offline receipt under metadata filename')

    def test_bundle_directories_cannot_hide_a_duplicate_receipt(self):
        doc = self.get(self.filename('V01-intact-positive-control'))
        for name, problem in [('positive-bundle', 'offline receipt nested in fixture bundle'),
                              ('unlisted-bundle', 'unexpected offline artifact directory')]:
            with self.subTest(bundle=name):
                target = self.off / name
                target.mkdir()
                self.put(f'offline-output/{name}/hidden-copy', doc)
                self.refusal(problem)
                shutil.rmtree(target)

    def test_encoded_copies_cannot_evade_the_census(self):
        bundle = self.off / 'positive-bundle'
        bundle.mkdir()
        doc = json.dumps(self.get(self.filename('V01-intact-positive-control')))
        for path, problem in [(bundle/'hidden-copy', 'offline receipt nested in fixture bundle'),
                              (self.off/'run.log', 'offline receipt under metadata filename')]:
            for encoding in ('utf-8-sig', 'utf-16', 'utf-32'):
                with self.subTest(path=path.name, encoding=encoding):
                    path.write_bytes(doc.encode(encoding))
                    try:
                        self.refusal(problem)
                    finally:
                        path.unlink()

    def test_legacy_candidate_claims_cannot_conflict_with_binding(self):
        name = 'c09-races.json'
        self.put(name, dict(self.get(name), candidate_head='0'*40))
        self.refusal('candidate_head conflicts')

    def test_coherent_offline_run_relabel_is_not_current_run(self):
        self.rebind_offline(dict(self.ob, native_run_uuid='aabbccdd-eeff-4411-8811-123456789abd'))
        self.refusal('offline candidate binding native run UUID')

    def test_offline_copied_inputs_must_match_primary_native_bytes(self):
        source = 'transport.json'
        self.put('offline-output/'+source, {'fixture': 'from other run'})
        manifest = ''.join(f'{sha((self.off/name).read_bytes())}  ./{name}\n' for name in sorted(self.fixtures.values()))
        self.text('offline-output/inputs.sha256', manifest)
        self.rebind_offline(dict(self.ob, manifest_sha256=sha(manifest.encode())))
        self.refusal('offline input transport.json differs from current native fixture')

    def test_native_history_binding_covers_anchor_and_transport(self):
        self.put('c08-history-export.json', dict(self.get('c08-history-export.json'), transport_sha256='sha256:'+'0'*64))
        self.refusal('V13 native history transport digest')

    def rebind_offline(self, binding):
        self.put('offline-output/candidate-binding.json', binding)
        self.text('offline-output/binding.sha256', sha((self.off/'candidate-binding.json').read_bytes())+'  candidate-binding.json\n')
        for case in CASES:
            name = self.filename(case)
            self.put(name, dict(self.get(name), candidate_identity=binding))

    def test_unbound_legacy_race_shape_cannot_pass(self):
        self.assertFalse(self.call(legacy=True)['complete'])
