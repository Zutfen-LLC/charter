# SPDX-License-Identifier: Apache-2.0
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from urllib.parse import unquote, urlsplit

MODULE = Path(__file__).resolve().parents[2] / "scripts" / "pp10_snapshot.py"
spec = importlib.util.spec_from_file_location("pp10_snapshot", MODULE)
assert spec is not None and spec.loader is not None
snapshot = importlib.util.module_from_spec(spec)
spec.loader.exec_module(snapshot)


class PP10SourceSnapshotTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR"))
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.repo = self.root / "repo"
        self.repo.mkdir()
        subprocess.run(["git", "init", "-q", str(self.repo)], check=True)
        subprocess.run(["git", "-C", str(self.repo), "config", "user.email", "fixture@invalid"], check=True)
        subprocess.run(["git", "-C", str(self.repo), "config", "user.name", "fixture"], check=True)
        (self.repo / "fixture.txt").write_text("pinned bytes\n")
        (self.repo / "run.sh").write_text("#!/bin/sh\nexit 0\n")
        (self.repo / "run.sh").chmod(0o755)
        subprocess.run(["git", "-C", str(self.repo), "add", "."], check=True)
        subprocess.run(["git", "-C", str(self.repo), "commit", "-qm", "fixture"], check=True)
        self.head = subprocess.check_output(["git", "-C", str(self.repo), "rev-parse", "HEAD"], text=True).strip()
        self.base = self.root / "work"

    def create(self, identity="positive", password="synthetic-pass"):
        return snapshot.prepare(self.repo, self.head, self.base, identity, password)

    def source(self, work):
        return Path(json.loads((work / "out/source-manifest.json").read_text())["source_directory"])

    def test_mutable_checkout_change_cannot_change_pinned_snapshot(self):
        work = self.create()
        (self.repo / "fixture.txt").write_text("concurrent changed bytes\n")
        self.assertEqual((self.source(work) / "fixture.txt").read_text(), "pinned bytes\n")
        manifest = snapshot.verify_source(self.source(work), work / "out/source-manifest.json")
        self.assertEqual(manifest["producer_sha"], self.head)
        self.assertEqual(set(manifest["files"]), {"fixture.txt", "run.sh"})

    def test_prepare_creates_build_home_not_build_cache(self):
        # Charter #89: HOME is per-attempt under build-home; the shared
        # gocache lives outside the attempt tree, so no build-cache dir.
        work = self.create("build-home")
        self.assertTrue((work / "build-home").is_dir())
        self.assertEqual((work / "build-home").stat().st_mode & 0o777, 0o700)
        self.assertFalse((work / "build-cache").exists())
        for name in ["markers", "public", "out", "snaps", "client-tls"]:
            self.assertTrue((work / name).is_dir(), name)

    def test_snapshot_tamper_missing_extra_and_mode_each_refuse(self):
        for corruption in ["bytes", "missing", "extra", "mode"]:
            with self.subTest(corruption=corruption):
                work = self.create(corruption)
                if corruption == "bytes":
                    (self.source(work) / "fixture.txt").write_text("changed\n")
                elif corruption == "missing":
                    (self.source(work) / "fixture.txt").unlink()
                elif corruption == "extra":
                    (self.source(work) / "extra").write_text("extra")
                else:
                    (self.source(work) / "run.sh").chmod(0o600)
                with self.assertRaises(ValueError):
                    snapshot.verify_source(self.source(work), work / "out/source-manifest.json")

    def test_actual_password_roundtrips_without_literal_redaction(self):
        secret = "fixture:@/?#% value"
        work = self.create(password=secret)
        values = dict(line.split("=", 1) for line in (work / "test.env").read_text().splitlines())
        for value in values.values():
            self.assertEqual(unquote(urlsplit(value).password), secret)
        self.assertNotIn("***", (work / "test.env").read_text())
        self.assertEqual((work / "test.env").stat().st_mode & 0o777, 0o600)
        self.assertEqual((self.base / "private-positive/postgres.env").stat().st_mode & 0o777, 0o600)
        self.assertFalse((work / "private-positive").exists())
        self.assertFalse((work / "acstore-positive").exists())
        self.assertFalse((work / "source").exists())
        self.assertNotEqual(self.source(work).parent, work)

    def test_attempt_reuse_and_symlink_redirect_refuse_preserving_sentinel(self):
        work = self.create()
        sentinel = work / "markers/stale.done"
        sentinel.write_text("preserve")
        with self.assertRaises(FileExistsError):
            self.create()
        self.assertEqual(sentinel.read_text(), "preserve")
        target = self.root / "foreign"
        target.mkdir()
        (self.base / "attempt-linked").symlink_to(target, target_is_directory=True)
        with self.assertRaises(FileExistsError):
            self.create("linked")
        self.assertEqual(list(target.iterdir()), [])

    def test_symlinked_base_and_source_symlink_refuse(self):
        destination = self.root / "destination"
        destination.mkdir()
        self.base.symlink_to(destination, target_is_directory=True)
        with self.assertRaises(ValueError):
            self.create()
        self.assertEqual(list(destination.iterdir()), [])
        self.base.unlink()
        work = self.create()
        (self.source(work) / "fixture.txt").unlink()
        (self.source(work) / "fixture.txt").symlink_to(self.repo / "fixture.txt")
        with self.assertRaises(ValueError):
            snapshot.verify_source(self.source(work), work / "out/source-manifest.json")

    def test_unrepresentable_env_and_malformed_source_refuse_before_attempt(self):
        for password in ["fixture\ninjected=value", "fixture\rvalue", "fixture\0value"]:
            with self.assertRaises(ValueError):
                self.create(password=password)
        with self.assertRaises(ValueError):
            snapshot.prepare(self.repo, self.head[:-1], self.base, "bad", "fixture")
        self.assertFalse(self.base.exists())


if __name__ == "__main__":
    unittest.main()
