# SPDX-License-Identifier: Apache-2.0
"""Offline tests of actual driver selection and result-validation code."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[2] / 'scripts/pp10_drill.sh'
HEAD = 'a' * 40
ROWS = ['MEASURE', 'D-05-PER-RELEASE-GOVERNING-DRIFT', 'D-15-DRAIN-HOLD-CLOSED', 'D-15-POSITIVE-PREPARED-DRAIN', 'Q-28']


class PP10RowSelectionTests(unittest.TestCase):
    def test_driver_preserves_two_arguments_and_groups_all_subtest_alternatives(self):
        source = SCRIPT.read_text()
        fragment = source[source.index('# Only the drill test runs'):source.index('\nverify_source_snapshot\nOWN_GO=1')]
        result = subprocess.run(['bash', '-c', 'set -euo pipefail\n' + fragment + '\nprintf "%s\\n" "${RUNARGS[@]}"'], env={**os.environ, 'ROWS': ' '.join(ROWS)}, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.splitlines(), ['-run', '^TestPP10ContinuityDrill$/^(' + '|'.join(ROWS) + ')$'])
        self.assertTrue('"${RUNARGS[@]}"' in source, 'Docker must receive the exact array, not split a string')

    def test_nonliteral_row_ids_are_rejected_before_resource_acquisition(self):
        source = SCRIPT.read_text()
        fragment = source[source.index('ROWS=${*:-}'):source.index('HEAD=$(git')]
        for value in ['Q-28|Q-25', 'Q-.*', 'Q-28/intent', 'Q-28 Q-25', '-run']:
            with self.subTest(value=value):
                result = subprocess.run(['bash', '-c', 'set -euo pipefail\n' + fragment, '--', value], capture_output=True, text=True)
                self.assertEqual(result.returncode, 2, 'nonliteral selector was accepted: ' + value)
        result = subprocess.run(['bash', '-c', 'set -euo pipefail\n' + fragment, '--', *ROWS], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_result_validation_requires_exact_nonempty_successful_population(self):
        source = SCRIPT.read_text()
        self.assertTrue('verify_selected_rows() {' in source, 'driver lacks executed-row completeness guard')
        start = source.index('verify_selected_rows() {')
        function = source[start:source.index('\n}\n', start) + 3]
        valid = [{'id': row, 'producer_sha': HEAD, 'execution_status': 'assertions_passed'} for row in ROWS]
        cases = [
            ('complete', valid, ROWS, True),
            ('default_nonempty', valid, [], True),
            ('only_first_selected', valid[:1], ROWS, False),
            ('extra_unapproved', valid + [{'id': 'Q-25', 'producer_sha': HEAD, 'execution_status': 'assertions_passed'}], ROWS, False),
            ('duplicate', valid + valid[:1], ROWS, False),
            ('stale_producer', [{**v, 'producer_sha': 'b' * 40} for v in valid], ROWS, False),
            ('failed', [{**v, 'execution_status': 'failed'} for v in valid], ROWS, False),
            ('skipped', [{**v, 'execution_status': 'skipped'} for v in valid], ROWS, False),
            ('zero_selected', [], ROWS, False),
            ('zero_default', [], [], False),
        ]
        for name, payload, wanted, allowed in cases:
            with self.subTest(case=name), tempfile.TemporaryDirectory(dir=os.environ.get('TMPDIR')) as temporary:
                root = Path(temporary)
                (root / 'out').mkdir()
                (root / 'out/drill-results.json').write_text(json.dumps(payload))
                result = subprocess.run(['bash', '-c', 'set -euo pipefail\n' + function + '\nverify_selected_rows "$@"', '--', *wanted], env={**os.environ, 'W': temporary, 'HEAD': HEAD}, capture_output=True, text=True)
                self.assertEqual(result.returncode == 0, allowed, name + ': ' + result.stderr)
                if not allowed:
                    self.assertIn('row coverage refused:', result.stderr)
        # The guard must actually run after the child has exited, before the
        # success publication; merely declaring a validator is insufficient.
        tail = source[source.index('if ! wait "$TESTPID"; then'):]
        self.assertTrue('\nverify_selected_rows "$@"\n' in tail)
        self.assertLess(tail.index('verify_selected_rows "$@"'), tail.index('drill test completed'))


if __name__ == '__main__':
    unittest.main()
