# SPDX-License-Identifier: Apache-2.0
"""Regression requirements for attempt-owned drill data volumes."""
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[2] / 'scripts/pp10_drill.sh'

class VolumeLifecycleTests(unittest.TestCase):
    def test_postgres_data_volumes_are_named_verified_and_retained(self):
        source = SCRIPT.read_text()
        self.assertIn('docker volume create --label "pp10-run=$RUN_ID"', source)
        self.assertIn('docker volume inspect', source)
        self.assertIn('docker volume rm', source)
        self.assertIn('cleanup-readback.txt', source)
        self.assertIn('"$VOL_A:/var/lib/postgresql/data"', source)
        self.assertIn('"$VOL_B:/var/lib/postgresql/data"', source)

if __name__ == '__main__':
    unittest.main()
