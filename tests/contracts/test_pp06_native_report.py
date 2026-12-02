"""Fail-closed evidence census for the targeted native lane (no Docker needed)."""
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

SPEC = importlib.util.spec_from_file_location(
    'pp06_native', Path(__file__).resolve().parents[2] / 'scripts/pp06-native.py')
assert SPEC is not None and SPEC.loader is not None
lane = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(lane)


class NativeEvidence(unittest.TestCase):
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
