# SPDX-License-Identifier: Apache-2.0
"""Offline actual-handler controls; fake Docker does not prove PostgreSQL auth."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[2] / 'scripts/pp10_drill.sh'
SENTINEL = 'synthetic_password_sentinel_7284'


class ArchivePasswordTransport(unittest.TestCase):
    def run_handler(self, mode):
        source = SCRIPT.read_text()
        handler = source[source.index('handle() {'):source.index('\n# Build the AC binary first')]
        with tempfile.TemporaryDirectory(dir=os.environ.get('TMPDIR')) as tmp:
            root = Path(tmp)
            for name in ('markers', 'snaps', 'out'):
                (root / name).mkdir()
            (root / 'markers/dump.request').touch()
            (root / 'markers/dump.payload').write_text(json.dumps({'schema': 'fixture', 'roles': [
                {'name': 'charter_syn_test', 'password': SENTINEL, 'group': None}]}))
            psql = root / 'psql'
            psql.write_text('''#!/usr/bin/python3
import os, sys
if os.environ.get('PGPASSWORD') != os.environ['EXPECTED']: sys.exit(31)
if sys.argv[1:] != ['-U', 'charter_syn_test', '-d', 'postgres', '-h', 'pgB', '-tAc', 'SELECT 1']: sys.exit(32)
''')
            psql.chmod(0o700)
            docker = root / 'docker'
            docker.write_text('''#!/usr/bin/python3
import os, pathlib, subprocess, sys
root = pathlib.Path(os.environ['W'])
args = sys.argv[1:]
with (root / 'argv').open('a') as f: f.write(repr(args) + '\\n')
if '-Atq' in args:
    sys.stdin.read()
    print('owned')
elif 'SELECT 1' in args or any('SELECT 1' in a for a in args):
    if os.environ['MODE'] == 'failure': sys.exit(35)
    sys.exit(subprocess.run(args[args.index('fixture-b') + 1:], stdin=sys.stdin).returncode)
elif 'pg_restore' in args and os.environ['MODE'] == 'restore':
    sys.exit(42)
''')
            docker.chmod(0o700)
            env = dict(os.environ, W=str(root), PGA='fixture-a', PGB='fixture-b', RUN_ID='fixture',
                       PATH=f"{root}:{os.environ['PATH']}", MODE=mode,
                       EXPECTED='wrong_synthetic' if mode == 'wrong' else SENTINEL)
            if mode == 'import':
                (root / 'subprocess.py').write_text("raise ImportError('synthetic import fault')\n")
                env['PYTHONPATH'] = str(root)
            elif mode == 'spawn':
                (root / 'sitecustomize.py').write_text('''import subprocess
original = subprocess.run
def fault(args, *a, **kw):
    if len(args) > 4 and args[:4] == ['docker', 'exec', '-i', 'fixture-b'] and args[4] == 'sh':
        raise OSError('synthetic spawn fault')
    return original(args, *a, **kw)
subprocess.run = fault
''')
                env['PYTHONPATH'] = str(root)
            else:
                env.pop('PYTHONPATH', None)
            result = subprocess.run(['bash', '-c', 'set -euo pipefail\nlog() { :; }\n' + handler + '\nhandle dump\n'],
                                    env=env, capture_output=True, text=True)
            actions = (root / 'argv').read_text() if (root / 'argv').exists() else ''
            if mode not in ('import', 'spawn'):
                actual = {str(p.relative_to(root)) for p in root.rglob('*') if p.is_file()}
                allowed = {'psql', 'docker', 'argv', 'markers/dump.payload', 'markers/dump.request',
                           'markers/dump.done', 'snaps/dump.custom', 'out/restore.log'}
                self.assertFalse(actual - allowed, 'unexpected file retained by probe')
            return result.returncode, result.stdout + result.stderr, actions, (root / 'markers/dump.request').exists(), (root / 'markers/dump.done').exists()

    def test_probe_uses_private_stdin_and_succeeds(self):
        code, output, actions, request, done = self.run_handler('success')
        self.assertNotIn(SENTINEL, actions + output)
        self.assertEqual(code, 0, output)
        self.assertFalse(request)
        self.assertTrue(done)
        self.assertIn('pg_restore', actions)

    def test_failed_authentication_never_acknowledges_or_restores(self):
        code, output, actions, request, done = self.run_handler('failure')
        self.assertNotIn(SENTINEL, actions + output)
        self.assertNotEqual(code, 0)
        self.assertIn('role authentication probe failed', output)
        self.assertNotIn('pg_restore', actions)
        self.assertTrue(request)
        self.assertFalse(done)

    def test_wrong_credential_is_rejected(self):
        code, output, actions, request, done = self.run_handler('wrong')
        self.assertNotIn(SENTINEL, actions + output)
        self.assertNotEqual(code, 0)
        self.assertIn('role authentication probe failed', output)
        self.assertNotIn('pg_restore', actions)
        self.assertTrue(request)
        self.assertFalse(done)

    def test_probe_spawn_failure_is_sanitized_and_not_acknowledged(self):
        code, output, actions, request, done = self.run_handler('spawn')
        self.assertNotEqual(code, 0)
        self.assertIn('role authentication probe failed', output)
        self.assertNotIn('synthetic spawn fault', output)
        self.assertNotIn(SENTINEL, output + actions)
        self.assertNotIn('pg_restore', actions)
        self.assertTrue(request)
        self.assertFalse(done)

    def test_python_import_failure_stops_before_docker(self):
        code, output, actions, request, done = self.run_handler('import')
        self.assertNotEqual(code, 0)
        self.assertIn('synthetic import fault', output)
        self.assertEqual(actions, '')
        self.assertTrue(request)
        self.assertFalse(done)

    def test_restore_failure_preserves_exit_and_no_ack(self):
        code, output, actions, request, done = self.run_handler('restore')
        self.assertNotIn(SENTINEL, actions + output)
        self.assertEqual(code, 42, output)
        self.assertTrue(request)
        self.assertFalse(done)


if __name__ == '__main__':
    unittest.main()
