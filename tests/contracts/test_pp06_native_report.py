"""Fail-closed evidence census for the targeted native lane (no Docker needed)."""
import importlib.util
import hashlib
import json
from pathlib import Path
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / 'scripts/pp06-native.py'
SPEC = importlib.util.spec_from_file_location('pp06_native', SCRIPT)
assert SPEC is not None and SPEC.loader is not None
lane = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(lane)


class NativeEvidence(unittest.TestCase):
    def test_current_main_selects_only_the_published_toolchain(self):
        result = subprocess.run([sys.executable, '-B', str(SCRIPT), '--toolchain', 'current-main',
                                 '--help'], text=True, capture_output=True, check=True)
        self.assertIn('--toolchain {historical-c09,current-main}', result.stdout)
        self.assertEqual(lane.CURRENT_GO_VERSION, 'go1.27.4')
        self.assertEqual(lane.CURRENT_GO_SHA256,
                         '7226736c2339719cda28fbf3a54d71aa63bcefe376e98cef00034268dab24840')
        self.assertIn('--toolchain current-main', (ROOT / '.github/workflows/pp06-native.yml').read_text())

    def test_prepare_rejects_an_unknown_toolchain_before_creating_outputs(self):
        with tempfile.TemporaryDirectory() as temp:
            tools, receipts = Path(temp) / 'tools', Path(temp) / 'receipts'
            result = subprocess.run(['bash', 'scripts/pp06-prepare.sh'], cwd=ROOT, text=True,
                                    capture_output=True, env=dict(os.environ, PP06_TOOLS=str(tools),
                                    PP06_RECEIPTS=str(receipts), PP06_TOOLCHAIN_PROFILE='arbitrary'))
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('unknown toolchain profile', result.stderr)
            self.assertFalse(tools.exists())
            self.assertFalse(receipts.exists())

    def test_current_binary_proof_requires_exact_compiler_and_staged_digest(self):
        digest = 'a' * 64
        with tempfile.TemporaryDirectory() as temp:
            proof = Path(temp) / 'charter.txt'
            proof.write_text(f'go1.27.4\t{digest}\n')
            self.assertEqual(lane.binary_proof(proof, digest),
                             {'go_version': 'go1.27.4', 'sha256': digest})
            for data in (f'go1.24.7\t{digest}\n', f'go1.27.4\t{"b" * 64}\n',
                         f'go1.27.4\t{digest}\nextra\n', ''):
                proof.write_text(data)
                with self.assertRaisesRegex(lane.Refused, 'build-toolchain-binding'):
                    lane.binary_proof(proof, digest)
            proof.unlink()
            with self.assertRaisesRegex(lane.Refused, 'build-toolchain-binding'):
                lane.binary_proof(proof, digest)

    def test_build_adapter_accepts_exact_probe_and_verifier_command_shapes(self):
        go = shutil.which('go')
        self.assertIsNotNone(go)
        assert go is not None
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source, tools, evidence = (root / name for name in ('source', 'tools', 'proof'))
            (tools / 'go/bin').mkdir(parents=True)
            (tools / 'go/bin/go').symlink_to(go)
            evidence.mkdir()
            wrapper = ROOT / 'scripts/pp06-build-go'
            env = dict(os.environ, GOENV='off', GOTOOLCHAIN='local', GOWORK='off',
                       GOPROXY='off', GOSUMDB='off', GOFLAGS='', CGO_ENABLED='0',
                       PP06_TOOLS=str(tools), PP06_BUILD_EVIDENCE=str(evidence))
            env.pop('GOROOT', None)
            env['GOROOT'] = subprocess.check_output([go, 'env', 'GOROOT'], env=env, text=True).strip()
            for target, name in (('charter', 'charter'), ('charter-export-unpack', 'unpack'),
                                 ('charter-verify', 'verify')):
                pkg = source / 'cmd' / target
                pkg.mkdir(parents=True)
                (pkg / 'main.go').write_text('package main\nfunc main() {}\n')
                (source / 'go.mod').write_text('module example.org/pp06\n\ngo 1.24.7\n')
                output = root / name
                directory = ['-C', str(source)] if name == 'charter' else []
                result = subprocess.run([wrapper, 'build', *directory, '-o', output, f'./cmd/{target}'],
                                        cwd=root if directory else source, env=env, text=True,
                                        capture_output=True, timeout=120)
                self.assertEqual(result.returncode, 0, result.stderr)
                version = subprocess.check_output([go, 'version', str(output)], env=env, text=True)
                version = version.strip().removeprefix(f'{output}: ')
                self.assertEqual((evidence / (name + '.txt')).read_text(),
                                 f'{version}\t{hashlib.sha256(output.read_bytes()).hexdigest()}\n')

    def test_removes_read_only_go_module_tree_without_following_links(self):
        with tempfile.TemporaryDirectory() as temp:
            work = Path(temp) / 'run'
            sub = work / 'modules/example.org/mod@v1.0.0/pkg'
            sub.mkdir(parents=True)
            sentinel = Path(temp) / 'keep'
            sentinel.mkdir(mode=0o500)
            (sub / 'foreign').symlink_to(sentinel, target_is_directory=True)
            (sub / 'go.mod').write_text('module example.org/mod\n')
            try:
                sub.chmod(0o500)
                sub.parent.chmod(0o500)
                self.assertTrue(lane.remove_scratch(work))
                self.assertFalse(work.exists())
                self.assertEqual(sentinel.stat().st_mode & 0o777, 0o500)
            finally:
                for path in (sub.parent, sub, sentinel):
                    if path.exists():
                        path.chmod(0o700)

    def test_probe_missing_duplicate_and_failed_rows(self):
        rows = [{'name': name, 'passed': True} for name in lane.probe_names('a' * 16)]
        self.assertEqual(lane.passed_probe(rows, 'a' * 16), 48)
        for bad in (rows[:-1], rows[:-1] + rows[:1],
                    rows[:-1] + [dict(rows[-1], passed=1)]):
            with self.assertRaises(lane.Refused):
                lane.passed_probe(bad, 'a' * 16)

    def test_verifier_missing_wrong_exit_wrong_source_and_failed_rows(self):
        with tempfile.TemporaryDirectory() as temp:
            out = Path(temp)
            binding = {'repo_head': 'a' * 40}
            for name, rc in lane.VERIFIER.items():
                status = {0: 'complete', 2: 'declared_gap'}.get(rc, 'invalid')
                row = dict(case=name, status='PASS', candidate_identity=binding,
                           expected_exit=rc, actual_exit=rc,
                           result={'exit_code': rc, 'result': {'status': status}})
                (out / (name + '.json')).write_text(json.dumps(row))
            self.assertEqual(lane.passed_verifier(out, binding), 18)
            path = out / 'V13-historical-gap.json'
            original = json.loads(path.read_text())
            for override in ({'actual_exit': 0}, {'candidate_identity': {}},
                             {'status': 'FAIL'}, {'result': {'exit_code': 2}}):
                path.write_text(json.dumps(dict(original, **override)))
                with self.assertRaises(lane.Refused):
                    lane.passed_verifier(out, binding)
            path.unlink()
            with self.assertRaises(lane.Refused):
                lane.passed_verifier(out, binding)
