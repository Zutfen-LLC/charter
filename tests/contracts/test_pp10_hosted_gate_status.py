"""Offline execution controls for the actual hosted CI Bash run blocks."""

import hashlib
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / '.github/workflows/ci.yml'


# This is a finite admission contract, not a YAML parser. It pins every byte
# outside the two literal bodies, including job/step identity, ubuntu-latest,
# absence of inherited defaults, and both step shell declarations. Any other
# workflow edit requires deliberate review and updating this digest.
SKELETON_SHA256 = 'c20fde7840df542452737d73821f7e80de45f1798cfd8c21843d768b0fd7bc63'


def workflow_run(name, text=None):
    if name not in ('Format', 'Go tests'):
        raise AssertionError('unsupported workflow step')
    text = WORKFLOW.read_text() if text is None else text
    # The predecessor's Format is a single plain scalar. Admit only this
    # exact historical spelling and map it to the equivalent literal body.
    text = text.replace('      - name: Format\n        run: test -z "$(gofmt -l .)"\n',
                        '      - name: Format\n        run: |\n          test -z "$(gofmt -l .)"\n')
    blocks = {}
    skeleton = text
    for target in ('Format', 'Go tests'):
        pattern = (r'(?m)(^      - name: ' + re.escape(target) +
                   r'\n(?:^        [^\n]*\n)*?^        run: \|\n)'
                   r'((?:^          [^\n]*\n|^\n)*)')
        matches = list(re.finditer(pattern, skeleton))
        if len(matches) != 1 or not matches[0].group(2):
            raise AssertionError(f'missing or ambiguous workflow step: {target}')
        match = matches[0]
        blocks[target] = (match.group(1), match.group(2))
        skeleton = skeleton[:match.start(2)] + '          __BODY__\n' + skeleton[match.end(2):]
    if hashlib.sha256(skeleton.encode()).hexdigest() != SKELETON_SHA256:
        raise AssertionError('unsupported workflow structure or shell configuration')
    header, body = blocks[name]
    # Derive mode from the admitted step configuration, never its name.
    shell_lines = re.findall(r'^        shell: (.*)$', header, re.M)
    if shell_lines == []:
        argv = ['/bin/bash', '-e']
    elif shell_lines == ['bash']:
        argv = ['/bin/bash', '--noprofile', '--norc', '-e', '-o', 'pipefail']
    else:
        raise AssertionError('unsupported step shell')
    return ''.join(line[10:] if line.strip() else line for line in body.splitlines(keepends=True)), argv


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
            body, argv = workflow_run(name)
            script = root / 'workflow-step.sh'
            script.write_text(body)
            env = {'PATH': f'{binary}:/usr/bin:/bin', 'COMMANDS': str(commands),
                   'TMPDIR': directory, **{k: str(v) for k, v in faults.items()}}
            result = subprocess.run(argv + [str(script)], cwd=ROOT, env=env, capture_output=True, text=True, timeout=10)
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

    def test_combined_failure_precedence(self):
        self.check_go(41, 'report go_status=41 packages=present', TEST_EXIT=41, REPORT_EXIT=43)

    def test_selector_and_shell_drift_refused_before_launch(self):
        text = WORKFLOW.read_text()
        mutations = {
            'wrong job': text.replace('  test:\n', '  other:\n', 1),
            'duplicate job': text.replace('  test:\n', '  test:\n    runs-on: ubuntu-latest\n  test:\n', 1),
            'duplicate format': text.replace('      - name: Vet\n', '      - name: Format\n        run: |\n          true\n      - name: Vet\n', 1),
            'duplicate other job': text + '  other:\n    runs-on: ubuntu-latest\n    steps:\n      - name: Go tests\n        run: |\n          true\n',
            'workflow defaults': text.replace('jobs:\n', 'defaults:\n  run:\n    shell: sh\njobs:\n', 1),
            'job defaults': text.replace('    runs-on: ubuntu-latest\n', '    runs-on: ubuntu-latest\n    defaults:\n      run:\n        shell: sh\n', 1),
            'runner shape': text.replace('runs-on: ubuntu-latest', 'runs-on: [ubuntu-latest]', 1),
            'step shell': text.replace('        shell: bash\n', '        shell: sh\n', 1),
            'format explicit shell': text.replace('      - name: Format\n', '      - name: Format\n        shell: bash\n', 1),
            'quoted name': text.replace('name: Format\n', 'name: "Format"\n', 1),
            'alternate scalar': text.replace('        run: |\n', '        run: |-\n', 1),
        }
        for label, mutated in mutations.items():
            with self.subTest(label=label), mock.patch.object(Path, 'read_text', return_value=mutated), mock.patch('subprocess.run') as launch:
                with self.assertRaises(AssertionError):
                    self.run_step('Format')
                launch.assert_not_called()

    def test_literal_metadata_tokens_are_body_not_steps(self):
        text = WORKFLOW.read_text().replace('      - name: Go tests\n        shell: bash\n        run: |\n',
            '      - name: Go tests\n        shell: bash\n        run: |\n          # shell: sh; name: Go tests\n', 1)
        body, argv = workflow_run('Go tests', text)
        self.assertIn('# shell: sh; name: Go tests\n', body)
        self.assertEqual(argv, ['/bin/bash', '--noprofile', '--norc', '-e', '-o', 'pipefail'])
        self.assertEqual(workflow_run('Format', text)[1], ['/bin/bash', '-e'])


if __name__ == '__main__':
    unittest.main()
