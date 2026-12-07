import os
import pathlib
import shutil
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
            for name in ('gofmt', 'go', 'python3', 'staticcheck', 'git', 'tee'):
                f = fake / name
                f.write_text('''#!/bin/sh
case "$FAULT:${0##*/}:$1" in
 fmt:gofmt:*) exit 7;;
 list:go:list) exit 8;;
 test:go:test) [ "$2" != -json ] || exit 9;;
 report:python3:scripts/ci-go-report.py) exit 10;;
 lost-log:go:test) if [ "$2" = -json ]; then rm -f "$EVIDENCE/gate-11.log"; mkdir "$EVIDENCE/gate-11.log"; fi;;
 lost-summary:tee:*) for arg do case "$arg" in *summary*) exit 17;; esac; done;;
 status-start:git:status) exit 18;;
 status-end:git:status) if [ -f "$STATUS_SEEN" ]; then exit 19; fi; touch "$STATUS_SEEN";;
esac
case "${0##*/}" in
 git) exec "$REAL_GIT" "$@";;
 tee) exec "$REAL_TEE" "$@";;
esac
exit 0
''')
                f.chmod(0o755)
            git, tee = shutil.which('git'), shutil.which('tee')
            assert git and tee, 'git and tee are required by the mirror fixture'
            env = dict(os.environ, PATH=str(fake)+':'+os.environ['PATH'], PP10_STATICCHECK=str(fake/'staticcheck'),
                       FAULT=fault or '', EVIDENCE=str(p/'logs'), STATUS_SEEN=str(p/'status-seen'),
                       REAL_GIT=git, REAL_TEE=tee)
            fixture = p/'repo'
            fixture.mkdir()
            (fixture/'mirror.sh').write_bytes(DRIVER.read_bytes())
            for args in (('init', '-q'), ('add', 'mirror.sh'),
                         ('-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid', 'commit', '-qm', 'fixture')):
                subprocess.run([env['REAL_GIT'], *args], cwd=fixture, check=True)
            run = subprocess.run(['bash', 'mirror.sh', str(p/'logs')], cwd=fixture, env=env, text=True, capture_output=True)
            logs = {x.name:x.read_text() for x in (p/'logs').glob('*.log') if x.is_file()}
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
                self.assertIn('EXIT=1' if gate == '11' else 'EXIT=7', logs['gate-'+gate+'.log'].splitlines())
                if gate == '11':
                    self.assertIn({'list': 'LIST_EXIT=8', 'test': 'TEST_EXIT=9', 'report': 'REPORT_EXIT=10'}[fault],
                                  logs['gate-11.log'])

    def test_gate_log_and_summary_write_fail_closed(self):
        for fault in ('lost-log', 'lost-summary'):
            with self.subTest(fault=fault):
                run, _ = self.run_case(fault)
                self.assertNotEqual(run.returncode, 0, run.stdout)
                if fault == 'lost-log':
                    self.assertNotIn('G11 PASS', run.stdout)
                    self.assertIn('G11 FAIL', run.stdout)
                    self.assertIn('gate-11.log', run.stderr)
                else:
                    self.assertIn('summary', run.stderr)
                    self.assertNotIn('FAILURES=0', run.stdout)

    def test_git_failure_is_not_a_clean_tree(self):
        for fault in ('status-start', 'status-end'):
            with self.subTest(fault=fault):
                run, logs = self.run_case(fault)
                self.assertNotEqual(run.returncode, 0, run.stdout)
                self.assertIn('git status', run.stderr)
                self.assertEqual(bool(logs),fault == 'status-end')
                self.assertNotIn('FAILURES=0', run.stdout)

if __name__ == '__main__': unittest.main()
