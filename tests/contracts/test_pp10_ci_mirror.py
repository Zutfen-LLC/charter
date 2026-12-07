import os
import pathlib
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
DRIVER = ROOT / 'scripts/pp10-ci-mirror.sh'

class MirrorTests(unittest.TestCase):
    def run_case(self, fault=None):
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d)
            fake = p / 'bin'; fake.mkdir()
            for name in ('gofmt', 'go', 'python3', 'staticcheck'):
                f = fake / name
                f.write_text('#!/bin/sh\ncase "' + (fault or '') + ':$0:$1" in\n'
                    ' fmt:*/gofmt:*) exit 7;;\n'
                    ' list:*/go:list) exit 8;;\n'
                    ' test:*/go:test) [ "$2" = -json ] && exit 9;;\n'
                    ' report:*/python3:scripts/ci-go-report.py) exit 10;;\n'
                    'esac\nexit 0\n')
                f.chmod(0o755)
            env = dict(os.environ, PATH=str(fake)+':'+os.environ['PATH'], PP10_STATICCHECK=str(fake/'staticcheck'))
            run = subprocess.run(['bash', str(DRIVER), str(p/'logs')], cwd=ROOT, env=env, text=True, capture_output=True)
            logs = {x.name:x.read_text() for x in (p/'logs').glob('*.log')}
            return run, logs

    def test_positive_and_twelve_gates(self):
        run, logs = self.run_case()
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertEqual(len(logs), 12)
        self.assertIn('G12 PASS', run.stdout)

    def test_each_independent_failure_propagates(self):
        for fault, gate in [('fmt','01'),('list','11'),('test','11'),('report','11')]:
            with self.subTest(fault=fault):
                run, logs = self.run_case(fault)
                self.assertNotEqual(run.returncode, 0, run.stdout)
                self.assertIn('G'+gate+' FAIL', run.stdout)
                self.assertNotIn('G'+gate+' PASS', run.stdout)
                self.assertNotIn('G'+gate+'_PASS', logs['gate-'+gate+'.log'])
                self.assertNotIn('EXIT=0', logs['gate-'+gate+'.log'].splitlines())

if __name__ == '__main__': unittest.main()
