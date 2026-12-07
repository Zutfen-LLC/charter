"""Offline execution controls for the actual hosted CI Bash run blocks."""

import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / '.github/workflows/ci.yml'


def workflow_run(name):
    text = WORKFLOW.read_text()
    match = re.search(r'^      - name: ' + re.escape(name) + r'\n(.*?)(?=^      - name: |\Z)', text, re.M | re.S)
    if not match:
        raise AssertionError(f'missing unique workflow step: {name}')
    step = match.group(1)
    run = re.search(r'^        run: (.*)$', step, re.M)
    if not run:
        raise AssertionError(f'missing run block: {name}')
    if run.group(1) != '|':
        return run.group(1) + '\n'
    lines = step[run.end() + 1:].splitlines()
    if not lines or any(line and not line.startswith('          ') for line in lines):
        raise AssertionError(f'invalid run indentation: {name}')
    return '\n'.join(line[10:] for line in lines) + '\n'


class HostedStatus(unittest.TestCase):
    def run_step(self, name, **faults):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            binary = root / 'bin'
            binary.mkdir()
            commands = root / 'commands'
            scripts = {
                'gofmt': '''#!/bin/bash
printf 'gofmt %s\\n' "$*" >>"$COMMANDS"
printf '%s' "$FMT_OUTPUT"
exit "${FMT_EXIT:-0}"
''',
                'go': '''#!/bin/bash
printf 'go %s\\n' "$*" >>"$COMMANDS"
case "$1" in
  list) printf 'example/package\\n'; exit "${LIST_EXIT:-0}" ;;
  test) printf '{"Action":"pass"}\\n'; exit "${TEST_EXIT:-0}" ;;
  *) exit 99 ;;
esac
''',
                'python3': '''#!/bin/bash
printf 'python3 %s\\n' "$1" >>"$COMMANDS"
[ "$1" = scripts/ci-go-report.py ] || exit 99
printf 'report go_status=%s packages=' "$3" >>"$COMMANDS"
if [ -s "$4" ]; then printf 'present\\n' >>"$COMMANDS"; else printf 'empty\\n' >>"$COMMANDS"; fi
exit "${REPORT_EXIT:-0}"
''',
            }
            for command, body in scripts.items():
                file = binary / command
                file.write_text(body)
                file.chmod(0o755)
            script = root / 'workflow-step.sh'
            script.write_text(workflow_run(name))
            env = {'PATH': f'{binary}:/usr/bin:/bin', 'COMMANDS': str(commands),
                   'TMPDIR': directory, **{k: str(v) for k, v in faults.items()}}
            # GitHub's unspecified Linux shell is bash -e; explicit bash also
            # supplies --noprofile --norc and -o pipefail.
            argv = ['/bin/bash', '-e', str(script)] if name == 'Format' else [
                '/bin/bash', '--noprofile', '--norc', '-e', '-o', 'pipefail', str(script)]
            result = subprocess.run(argv, cwd=ROOT, env=env, capture_output=True, text=True, timeout=10)
            calls = commands.read_text().splitlines() if commands.exists() else []
            return result, calls

    def test_format_success(self):
        result, calls = self.run_step('Format')
        self.assertEqual((result.returncode, calls), (0, ['gofmt -l .']))

    def test_formatter_failure_with_empty_output_is_not_success(self):
        result, calls = self.run_step('Format', FMT_EXIT=31)
        self.assertEqual(calls, ['gofmt -l .'])
        self.assertEqual(result.returncode, 31, result.stderr)

    def test_dirty_format_fails(self):
        result, calls = self.run_step('Format', FMT_OUTPUT='dirty.go\n')
        self.assertEqual(calls, ['gofmt -l .'])
        self.assertNotEqual(result.returncode, 0)

    def check_go(self, expected, report, **faults):
        result, calls = self.run_step('Go tests', **faults)
        self.assertEqual(calls, ['go list ./...', 'go test -json -count=1 ./...',
                                 'python3 scripts/ci-go-report.py', report])
        self.assertEqual(result.returncode, expected, result.stdout + result.stderr)

    def test_go_success(self):
        self.check_go(0, 'report go_status=0 packages=present')

    def test_discovery_failure_preserves_exact_status(self):
        self.check_go(37, 'report go_status=0 packages=empty', LIST_EXIT=37)

    def test_go_test_failure_preserves_exact_status(self):
        self.check_go(41, 'report go_status=41 packages=present', TEST_EXIT=41)

    def test_report_failure_preserves_exact_status(self):
        self.check_go(43, 'report go_status=0 packages=present', REPORT_EXIT=43)


if __name__ == '__main__':
    unittest.main()
