# SPDX-License-Identifier: Apache-2.0
"""Execute the real drill exit trap with owned fixture commands."""
import subprocess
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[2] / "scripts/pp10_drill.sh"


class DrillCleanupStatusTests(unittest.TestCase):
    def test_exit_trap_joins_cleanup_and_runner_failure(self):
        source = SCRIPT.read_text()
        trap = source[source.index("cleanup() {"):source.index("\nlog() {")]
        fixture = r'''
set -euo pipefail
RUN_ID=owned NET=net PGA=pg-a PGB=pg-b AC=ac GO=runner
TESTPID=
preserve_attempt() { printf 'preserve\n'; [[ $mode != receipts ]]; }
docker() {
    case "$1 $2" in
        'inspect -f') if [[ ${!#} = ac ]]; then echo foreign; else echo owned; fi;;
        'rm -fv') printf 'rm:%s\n' "${!#}" >&2; [[ $mode != container || ${!#} != pg-a ]];;
        'network inspect') echo owned;;
        'network rm') printf 'net\n' >&2; [[ $mode != network ]];;
        *) return 99;;
    esac
}
mode=$1
'''
        for mode, preceding, expected in (
            ("clean", 0, 0), ("network", 0, 1), ("container", 0, 1),
            ("receipts", 0, 1), ("network", 42, 42),
        ):
            with self.subTest(mode=mode, preceding=preceding):
                result = subprocess.run(
                    ["bash", "-c", fixture + trap + '\nexit "$2"', "trap-test", mode, str(preceding)],
                    text=True, capture_output=True, check=False,
                )
                self.assertEqual(result.returncode, expected, result.stderr)
                for expected_cleanup in ("rm:runner", "rm:pg-a", "rm:pg-b", "net"):
                    self.assertIn(expected_cleanup, result.stderr)
                self.assertNotIn("rm:ac", result.stderr)
