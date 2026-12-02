import base64
import json
import os
import subprocess
import unittest

from model import canonical, sha256_bytes, verify_retention_full

FX = os.path.join(os.path.dirname(__file__), "..", "..", "fixtures", "pp06-offline")
GEN = os.path.join(os.path.dirname(__file__), "..", "..", "scripts", "pp06-offline-fixture-gen.py")
REPO = os.path.join(os.path.dirname(__file__), "..", "..")


def load_transport(name):
    with open(os.path.join(FX, name), "rb") as f:
        transport = json.loads(f.read())
    files = {path: base64.b64decode(raw) for path, raw in transport.items()}
    return files


def manifest_of(name):
    return json.loads(load_transport(name)["manifest.json"])


class Pp06OfflineFixtureSet(unittest.TestCase):
    """The committed synthetic fixture set is the versioned input contract for
    the disconnected verifier; these are cheap pure-Python pins, not a native
    lane. The anchors are trust inputs consumed by scripts/c09-offline.sh."""

    def test_deterministic_recipe_matches_committed_fixtures(self):
        proc = subprocess.run(
            ["python3", GEN, "--check"], cwd=REPO, capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_identity_file_pins_every_committed_fixture_digest(self):
        with open(os.path.join(FX, "identity.json")) as f:
            identity = json.load(f)
        self.assertEqual(identity["fixture_version"], "pp06-offline-fixtures-v1")
        for name, digest in identity["files"].items():
            with open(os.path.join(FX, name), "rb") as f:
                self.assertEqual(sha256_bytes(f.read()), digest, name)

    def test_committed_anchors_authenticate_committed_manifests(self):
        for name in ("positive", "replacement", "historical"):
            with open(os.path.join(FX, f"{name}-anchor.txt")) as f:
                self.assertEqual(f.read().strip(),
                                 sha256_bytes(load_transport(f"{name}-transport.json")["manifest.json"]),
                                 name)

    def test_positive_and_replacement_pass_retention_reference_verification(self):
        for name in ("positive", "replacement"):
            files = load_transport(f"{name}-transport.json")
            manifest = json.loads(files["manifest.json"])
            events = [json.loads(line) for line in files[
                next(p for p in files if p.startswith("events/"))].decode().splitlines()]
            objects = {entry["sha256"]: files[f"objects/{entry['sha256'].removeprefix('sha256:')}"]
                       for entry in manifest["objects"]}
            self.assertEqual(verify_retention_full(events, objects), [], name)

    def test_historical_fixture_declares_a_bound_partial_gap(self):
        manifest = manifest_of("historical-transport.json")
        turn = manifest["turns"][0]
        gap = manifest["gaps"][0]
        self.assertTrue(turn["partial"])
        self.assertEqual(gap["kind"], "partial_loss")
        self.assertEqual(gap["turn_id"], turn["turn_id"])
        self.assertEqual(gap["custodian_id"], turn["custodian_id"])
        self.assertEqual(gap["recorded_at"], turn["recorded_at"])
        self.assertEqual(turn["event_count"] + len(turn["missing_sequences"]),
                         turn["end_sequence"] + 1)
        self.assertTrue(gap["missing_versions"])

    def test_unsafe_control_manifest_declares_unsafe_event_path(self):
        with open(os.path.join(FX, "unsafe-manifest.json"), "rb") as f:
            raw = f.read()
        manifest = json.loads(raw)
        self.assertEqual(canonical(manifest), raw)
        self.assertEqual(manifest["turns"][0]["event_path"], "../unsafe.jsonl")
        with open(os.path.join(FX, "unsafe-anchor.txt")) as f:
            self.assertEqual(f.read().strip(), sha256_bytes(raw))


if __name__ == "__main__":
    unittest.main()
