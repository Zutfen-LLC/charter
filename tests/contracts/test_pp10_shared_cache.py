# SPDX-License-Identifier: Apache-2.0
"""Charter #89 shared build-cache / charter-ac store contracts.

Offline only: the publish segment is extracted verbatim from
scripts/pp10_drill.sh and run under a fake `docker` (and, for the EXDEV
and sha-mismatch arms, a fake `ln`). No real containers are started.
"""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time
import unittest

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "scripts/pp10_drill.sh"
SNAPSHOT_SCRIPT = REPO / "scripts/pp10_snapshot.py"
SOURCE = SCRIPT.read_text()
SNAPSHOT_SOURCE = SNAPSHOT_SCRIPT.read_text()
HEAD = "0123456789abcdef0123456789abcdef01234567"
BINARY_CONTENT = "fixture-charter-ac\n"
BINARY_SHA256 = hashlib.sha256(BINARY_CONTENT.encode()).hexdigest()


def segment(start_marker, end_marker):
    start = SOURCE.index(start_marker)
    end = SOURCE.index(end_marker, start)
    return SOURCE[start:end]


class PP10SharedCacheTests(unittest.TestCase):
    # ---- helpers -----------------------------------------------------

    def run_bash(self, script, env, args=()):
        return subprocess.run(
            ["bash", "-c", script, "shared-cache-test", *args],
            env=env, capture_output=True, text=True,
        )

    def ensure_function(self):
        return segment("ensure_shared_root() {", '\nensure_shared_root "$SHARED"')

    def run_ensure(self, target, controller_uid=None):
        env = dict(os.environ)
        uid_line = (
            f"CONTROLLER_UID={controller_uid}\n" if controller_uid is not None
            else "CONTROLLER_UID=$(id -u)\n"
        )
        script = (
            "set -euo pipefail\numask 077\n"
            + uid_line
            + "CONTROLLER_GID=$(id -g)\n"
            + self.ensure_function()
            + '\nensure_shared_root "$1"\n'
        )
        return self.run_bash(script, env, [target])

    def publish_segment(self):
        # BINARY_SHA256/BUILD_TMP/POINTER_FILE definitions through flock release.
        return segment('BINARY_SHA256=""', "\nTREE_OID=")

    def publish_fixture(self, root, w, docker_log, fake_ln=None):
        fakebin = root / "fakebin"
        fakebin.mkdir(parents=True, exist_ok=True)
        docker = fakebin / "docker"
        docker.write_text(
            "#!/usr/bin/env python3\n"
            "import os, pathlib, sys\n"
            "args = sys.argv[1:]\n"
            "log = os.environ.get('DOCKER_LOG')\n"
            "if log:\n"
            "    with open(log, 'a') as handle:\n"
            "        handle.write(' '.join(args) + '\\n')\n"
            "if 'version' in args:\n"
            "    print('go version go1.26.0 linux/amd64')\n"
            "    raise SystemExit(0)\n"
            "output = None\n"
            "host_bin = None\n"
            "for i, arg in enumerate(args):\n"
            "    if arg == '-o' and i + 1 < len(args):\n"
            "        output = args[i + 1]\n"
            "    if arg.endswith(':/bin-store'):\n"
            "        host_bin = arg[:-len(':/bin-store')]\n"
            "if output is None or host_bin is None:\n"
            "    raise SystemExit('fake docker: missing build output mount')\n"
            "dest = pathlib.Path(host_bin) / pathlib.Path(output).name\n"
            "dest.write_bytes(os.environ.get('FAKE_BINARY_CONTENT', 'fixture-charter-ac\\n').encode())\n"
        )
        docker.chmod(0o755)
        if fake_ln is not None:
            ln = fakebin / "ln"
            ln.write_text(fake_ln)
            ln.chmod(0o755)
        bin_dir = root / "shared" / "bin"
        bin_dir.mkdir(parents=True, exist_ok=True)
        (root / "shared" / "gocache").mkdir(parents=True, exist_ok=True)
        (root / "source").mkdir(parents=True, exist_ok=True)
        (w / "out").mkdir(parents=True, exist_ok=True)
        (w / "build-home").mkdir(parents=True, exist_ok=True)
        env = dict(os.environ)
        env.update(
            PATH=f"{fakebin}:{os.environ['PATH']}",
            BIN_DIR=str(bin_dir),
            GOCACHE_DIR=str(root / "shared" / "gocache"),
            SOURCE=str(root / "source"),
            W=str(w),
            HEAD=HEAD,
            CONTROLLER_UID=str(os.getuid()),
            CONTROLLER_GID=str(os.getgid()),
            DOCKER_LOG=str(docker_log),
            FAKE_BINARY_CONTENT=BINARY_CONTENT,
        )
        for name in ("PP10_SHARED_CACHE", "PP10_SHARED_GOCACHE_DIR", "PP10_SHARED_BIN_DIR"):
            env.pop(name, None)
        return env, bin_dir

    def publish_script(self):
        return (
            "set -euo pipefail\numask 077\n"
            "log() { printf '%s\\n' \"$*\"; }\n"
            + self.publish_segment()
            + '\nprintf "LINK_MODE=%s\\nBINARY_SHA256=%s\\nBINARY_STORE_PATH=%s\\nBINARY_BYTES=%s\\n"'
            ' "$LINK_MODE" "$BINARY_SHA256" "$BINARY_STORE_PATH" "$BINARY_BYTES"\n'
        )

    def run_publish(self, env):
        result = self.run_bash(self.publish_script(), env)
        return result

    def docker_calls(self, docker_log):
        if not Path(docker_log).exists():
            return []
        return Path(docker_log).read_text().splitlines()

    def cleanup_retained_script(self):
        # The du capture (before the readback block, so cleanup_exit
        # reflects a partial measurement) plus the appends after it,
        # extracted verbatim from cleanup() and run standalone.
        capture = segment(
            "  retained_attempt_bytes_partial=0\n",
            "\n  # Failed inventories are unknown")
        appends = segment(
            '  if [ -n "$retained_bytes" ]; then',
            "\n  if ! preserve_attempt")
        return (
            "set -euo pipefail\ncleanup_failed=0\n"
            + capture + "\n" + appends
            + '\nprintf "cleanup_failed=%s\\n" "$cleanup_failed"\n'
        )

    # ---- env overrides / shared-root custody --------------------------

    def test_env_override_defaults(self):
        lines = [
            line for line in SOURCE.splitlines()
            if line.startswith(('SHARED="', 'GOCACHE_DIR="', 'BIN_DIR="'))
        ]
        self.assertEqual(lines, [
            'SHARED="${PP10_SHARED_CACHE:-$BASE_W/shared}"',
            'GOCACHE_DIR="${PP10_SHARED_GOCACHE_DIR:-$SHARED/gocache}"',
            'BIN_DIR="${PP10_SHARED_BIN_DIR:-$SHARED/bin}"',
        ])
        snippet = "BASE_W=$1\n" + "\n".join(lines) + '\nprintf "%s\\n%s\\n%s\\n" "$SHARED" "$GOCACHE_DIR" "$BIN_DIR"\n'
        cases = [
            ({}, ["/base/work/shared", "/base/work/shared/gocache", "/base/work/shared/bin"]),
            ({"PP10_SHARED_CACHE": "/custom/shared"},
             ["/custom/shared", "/custom/shared/gocache", "/custom/shared/bin"]),
            ({"PP10_SHARED_CACHE": "/custom/shared",
              "PP10_SHARED_GOCACHE_DIR": "/elsewhere/gocache",
              "PP10_SHARED_BIN_DIR": "/elsewhere/bin"},
             ["/custom/shared", "/elsewhere/gocache", "/elsewhere/bin"]),
        ]
        for overrides, expected in cases:
            with self.subTest(overrides=overrides):
                env = dict(os.environ)
                for name in ("PP10_SHARED_CACHE", "PP10_SHARED_GOCACHE_DIR", "PP10_SHARED_BIN_DIR"):
                    env.pop(name, None)
                env.update(overrides)
                result = self.run_bash(snippet, env, ["/base/work"])
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.splitlines(), expected)

    def test_shared_roots_are_ensured_before_any_resource(self):
        i_shared = SOURCE.index('SHARED="${PP10_SHARED_CACHE:-$BASE_W/shared}"')
        i_func = SOURCE.index("ensure_shared_root() {")
        i_call = SOURCE.index('ensure_shared_root "$SHARED"')
        i_net = SOURCE.index("NET=charter74drill")
        self.assertLess(i_shared, i_func)
        self.assertLess(i_func, i_call)
        self.assertLess(i_call, i_net)
        self.assertIn('ensure_shared_root "$GOCACHE_DIR"', SOURCE)
        self.assertIn('ensure_shared_root "$BIN_DIR"', SOURCE)
        # Fail closed (exit 2), never a silent per-attempt fallback.
        self.assertIn('exit 2', self.ensure_function())
        self.assertIn("printf '[drill] refusing symlinked shared root:", SOURCE)
        self.assertIn("printf '[drill] refusing foreign-owned shared root:", SOURCE)

    def test_ensure_shared_root_creates_owner_only_and_normalizes(self):
        with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as temporary:
            root = Path(temporary)
            nested = root / "a" / "shared"
            result = self.run_ensure(str(nested))
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue(nested.is_dir())
            self.assertEqual(nested.stat().st_mode & 0o777, 0o700)
            # owned_base semantics: '.' and '..' normalize lexically rather
            # than refusing an otherwise safe override path.
            dotted = root / "." / "dotted" / ".." / "normalized"
            result = self.run_ensure(str(dotted))
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue((root / "normalized").is_dir())

    def test_ensure_shared_root_refuses_symlink_non_dir_and_empty(self):
        with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as temporary:
            root = Path(temporary)
            real = root / "real"
            real.mkdir()
            linked = root / "linked"
            linked.symlink_to(real, target_is_directory=True)
            result = self.run_ensure(str(linked))
            self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
            self.assertIn("refusing symlinked shared root", result.stderr)
            self.assertEqual(list(real.iterdir()), [])

            ancestor_real = root / "ancestor-real"
            ancestor_real.mkdir()
            (root / "linkdir").symlink_to(ancestor_real, target_is_directory=True)
            result = self.run_ensure(str(root / "linkdir" / "shared"))
            self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
            self.assertIn("refusing symlinked shared root", result.stderr)
            self.assertEqual(list(ancestor_real.iterdir()), [])

            afile = root / "afile"
            afile.write_text("x")
            result = self.run_ensure(str(afile / "shared"))
            self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
            self.assertIn("refusing non-directory shared root", result.stderr)

            result = self.run_ensure("")
            self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
            self.assertIn("refusing empty shared root", result.stderr)

    def test_ensure_shared_root_refuses_foreign_owned(self):
        if os.geteuid() == 65534:
            self.skipTest("test runner is uid 65534, the simulated foreign uid")
        with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as temporary:
            root = Path(temporary)
            foreign = root / "foreign"
            foreign.mkdir()
            # The function's contract compares stat uid against
            # CONTROLLER_UID; a mismatched controller uid exercises the
            # foreign-owned branch without needing chown privileges.
            result = self.run_ensure(str(foreign / "shared"), controller_uid=65534)
            self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
            self.assertIn("foreign-owned shared root", result.stderr)
            self.assertFalse((foreign / "shared").exists())

    # ---- flock publish / atomic rename / store hit --------------------

    def test_publish_miss_then_hit_under_flock(self):
        with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as temporary:
            root = Path(temporary)
            w = root / "attempt-1"
            docker_log = root / "docker.log"
            env, bin_dir = self.publish_fixture(root, w, docker_log)
            self.assertIn('exec 9>"$BIN_DIR/.charter-ac-$HEAD.lock"', SOURCE)
            self.assertIn("flock 9", SOURCE)
            self.assertIn("flock -u 9", SOURCE)
            result = self.run_publish(env)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("LINK_MODE=hardlink", result.stdout)
            self.assertIn(f"BINARY_SHA256={BINARY_SHA256}", result.stdout)
            store = bin_dir / f"charter-ac-{BINARY_SHA256}"
            self.assertTrue(store.is_file())
            self.assertFalse(store.is_symlink())
            self.assertEqual(store.read_bytes(), BINARY_CONTENT.encode())
            self.assertEqual(store.stat().st_mode & 0o777, 0o555)
            self.assertEqual(
                (bin_dir / f".charter-ac-{HEAD}.sha256").read_text().strip(), BINARY_SHA256)
            # Atomic rename: the build temp was renamed into place, not left.
            self.assertEqual(list(bin_dir.glob(".charter-ac-build-*.tmp")), [])
            linked = w / "out" / "charter-ac"
            self.assertEqual(linked.stat().st_ino, store.stat().st_ino)
            self.assertGreaterEqual(linked.stat().st_nlink, 2)
            calls = self.docker_calls(docker_log)
            self.assertEqual(len(calls), 1, calls)
            self.assertIn("go build", calls[0])
            self.assertIn("/bin-store/.charter-ac-build-", calls[0])
            self.assertIn("GOCACHE=/gocache", calls[0])
            self.assertIn("HOME=/build-home", calls[0])

            # Second run at the same HEAD: verified store hit, no rebuild.
            w2 = root / "attempt-2"
            docker_log2 = root / "docker-2.log"
            env2, _ = self.publish_fixture(root, w2, docker_log2)
            result2 = self.run_publish(env2)
            self.assertEqual(result2.returncode, 0, result2.stdout + result2.stderr)
            self.assertIn("charter-ac binary store hit", result2.stdout)
            self.assertEqual(self.docker_calls(docker_log2), [])
            self.assertEqual((w2 / "out" / "charter-ac").stat().st_ino, store.stat().st_ino)

    def test_flock_blocks_a_concurrent_publisher(self):
        with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as temporary:
            root = Path(temporary)
            env, bin_dir = self.publish_fixture(root, root / "attempt-1", root / "docker.log")
            # Seed a valid store hit so the waiter needs no docker build.
            store = bin_dir / f"charter-ac-{BINARY_SHA256}"
            store.write_bytes(BINARY_CONTENT.encode())
            store.chmod(0o555)
            (bin_dir / f".charter-ac-{HEAD}.sha256").write_text(BINARY_SHA256 + "\n")
            lock_handle = open(bin_dir / f".charter-ac-{HEAD}.lock", "a+")
            fcntl.flock(lock_handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            proc = subprocess.Popen(
                ["bash", "-c", self.publish_script(), "shared-cache-test"],
                env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            try:
                time.sleep(0.5)
                self.assertIsNone(proc.poll(), "publisher ran while the flock was held")
            finally:
                fcntl.flock(lock_handle, fcntl.LOCK_UN)
                lock_handle.close()
            stdout, stderr = proc.communicate(timeout=10)
            self.assertEqual(proc.returncode, 0, stdout + stderr)
            self.assertTrue((root / "attempt-1" / "out" / "charter-ac").is_file())

    def test_publish_rebuilds_on_corrupt_store_object(self):
        for mode, label in [(0o644, "readable-corrupt"), (0o000, "unreadable-corrupt")]:
            with self.subTest(kind=label), tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as temporary:
                root = Path(temporary)
                w = root / "attempt"
                docker_log = root / "docker.log"
                env, bin_dir = self.publish_fixture(root, w, docker_log)
                store = bin_dir / f"charter-ac-{BINARY_SHA256}"
                store.write_bytes(b"corrupt\n")
                store.chmod(mode)
                (bin_dir / f".charter-ac-{HEAD}.sha256").write_text(BINARY_SHA256 + "\n")
                result = self.run_publish(env)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                quarantined = bin_dir / f"charter-ac-{BINARY_SHA256}.corrupt"
                self.assertTrue(quarantined.exists(), "corrupt object was not quarantined by rename")
                self.assertEqual(store.read_bytes(), BINARY_CONTENT.encode())
                self.assertEqual(store.stat().st_mode & 0o777, 0o555)
                self.assertEqual((w / "out" / "charter-ac").read_bytes(), BINARY_CONTENT.encode())
                self.assertEqual(len(self.docker_calls(docker_log)), 1)

    def test_publish_quarantines_symlinked_store_object(self):
        with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as temporary:
            root = Path(temporary)
            w = root / "attempt"
            env, bin_dir = self.publish_fixture(root, w, root / "docker.log")
            external = root / "external-binary"
            external.write_bytes(BINARY_CONTENT.encode())
            external.chmod(0o644)
            store = bin_dir / f"charter-ac-{BINARY_SHA256}"
            store.symlink_to(external)
            result = self.run_publish(env)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertTrue(store.is_file())
            self.assertFalse(store.is_symlink())
            self.assertNotEqual(store.stat().st_ino, external.stat().st_ino)
            # The chmod/sum on the store path must not follow the symlink.
            self.assertEqual(external.stat().st_mode & 0o777, 0o644)
            quarantined = bin_dir / f"charter-ac-{BINARY_SHA256}.corrupt"
            self.assertTrue(quarantined.is_symlink())
            self.assertEqual(os.readlink(quarantined), str(external))

    def test_publish_sweeps_stale_tmp_files_under_flock(self):
        with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as temporary:
            root = Path(temporary)
            w = root / "attempt"
            docker_log = root / "docker.log"
            env, bin_dir = self.publish_fixture(root, w, docker_log)
            # Stale PID-named temps from killed/failed prior publishes.
            stale_build = bin_dir / ".charter-ac-build-999999.tmp"
            stale_build.write_bytes(b"stale-build\n")
            stale_pointer = bin_dir / f".charter-ac-{HEAD}.sha256.tmp-999999"
            stale_pointer.write_bytes(b"stale-pointer\n")
            # The sweep patterns are named explicitly in the publish path,
            # after the flock is taken.
            self.assertIn('rm -f "$BIN_DIR"/.charter-ac-build-*.tmp', SOURCE)
            self.assertIn('"$BIN_DIR"/.charter-ac-"$HEAD".sha256.tmp-*', SOURCE)
            i_flock = SOURCE.index("flock 9")
            i_sweep = SOURCE.index('rm -f "$BIN_DIR"/.charter-ac-build-*.tmp')
            self.assertLess(i_flock, i_sweep)
            self.assertLess(i_sweep, SOURCE.index('if [ -f "$POINTER_FILE" ]'))
            result = self.run_publish(env)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertFalse(stale_build.exists(), "stale build tmp was not swept")
            self.assertFalse(stale_pointer.exists(), "stale pointer tmp was not swept")
            self.assertEqual(list(bin_dir.glob(".charter-ac-build-*.tmp")), [])
            store = bin_dir / f"charter-ac-{BINARY_SHA256}"
            self.assertEqual(store.read_bytes(), BINARY_CONTENT.encode())
            self.assertEqual(
                (bin_dir / f".charter-ac-{HEAD}.sha256").read_text().strip(), BINARY_SHA256)
            self.assertEqual(len(self.docker_calls(docker_log)), 1)

    def test_publish_quarantines_pointer_directory_and_rebuilds(self):
        with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as temporary:
            root = Path(temporary)
            w = root / "attempt"
            docker_log = root / "docker.log"
            env, bin_dir = self.publish_fixture(root, w, docker_log)
            pointer = bin_dir / f".charter-ac-{HEAD}.sha256"
            pointer.mkdir()
            (pointer / "nested-marker").write_text("x\n")
            # Renamed aside to the existing .corrupt quarantine naming,
            # before the pointer publish rename — never mv-into the dir.
            self.assertIn('mv "$POINTER_FILE" "$POINTER_FILE.corrupt"', SOURCE)
            i_guard = SOURCE.index('mv "$POINTER_FILE" "$POINTER_FILE.corrupt"')
            i_publish = SOURCE.index(
                'mv "$BIN_DIR/.charter-ac-$HEAD.sha256.tmp-$$" "$POINTER_FILE"')
            self.assertLess(i_guard, i_publish)
            result = self.run_publish(env)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("pointer is not a regular file; quarantining", result.stderr)
            # Rebuild proceeded and recorded a fresh regular pointer.
            self.assertEqual(len(self.docker_calls(docker_log)), 1)
            self.assertTrue(pointer.is_file())
            self.assertFalse(pointer.is_symlink())
            self.assertEqual(pointer.read_text().strip(), BINARY_SHA256)
            # The directory was renamed aside intact, not used as a nest.
            quarantined = bin_dir / f".charter-ac-{HEAD}.sha256.corrupt"
            self.assertTrue(quarantined.is_dir())
            self.assertEqual((quarantined / "nested-marker").read_text(), "x\n")
            self.assertEqual(list(quarantined.glob(".charter-ac-*.tmp-*")), [])
            store = bin_dir / f"charter-ac-{BINARY_SHA256}"
            self.assertEqual(store.read_bytes(), BINARY_CONTENT.encode())
            self.assertEqual((w / "out" / "charter-ac").read_bytes(), BINARY_CONTENT.encode())

    # ---- EXDEV fallback + sha-verify-before-AC-start ------------------

    def test_exdev_fallback_records_copy_exdev(self):
        fake_ln = (
            "#!/bin/sh\n"
            "printf 'ln: failed to create hard link %s: Invalid cross-device link\\n' \"$2\" >&2\n"
            "exit 1\n"
        )
        with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as temporary:
            root = Path(temporary)
            w = root / "attempt"
            env, bin_dir = self.publish_fixture(root, w, root / "docker.log", fake_ln=fake_ln)
            result = self.run_publish(env)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("LINK_MODE=copy-exdev", result.stdout)
            store = bin_dir / f"charter-ac-{BINARY_SHA256}"
            linked = w / "out" / "charter-ac"
            self.assertEqual(linked.read_bytes(), BINARY_CONTENT.encode())
            self.assertEqual(linked.stat().st_mode & 0o777, 0o555)
            self.assertNotEqual(linked.stat().st_ino, store.stat().st_ino)
            self.assertIn("*EXDEV*", SOURCE)
            self.assertIn("*EPERM*", SOURCE)
            self.assertIn("LINK_MODE=copy-exdev", SOURCE)

    def test_sha_mismatch_on_linked_path_refuses_exit_2(self):
        fake_ln = "#!/bin/sh\nprintf 'wrong\\n' > \"$2\"\nexit 0\n"
        with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as temporary:
            root = Path(temporary)
            w = root / "attempt"
            env, bin_dir = self.publish_fixture(root, w, root / "docker.log", fake_ln=fake_ln)
            result = self.run_publish(env)
            self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
            self.assertIn("refusing unverified charter-ac linked path", result.stderr)
            self.assertNotIn("LINK_MODE=", result.stdout)
            self.assertFalse((w / "out" / "build-identity.json").exists())
            # The store object itself was published correctly under the lock.
            store = bin_dir / f"charter-ac-{BINARY_SHA256}"
            self.assertEqual(store.read_bytes(), BINARY_CONTENT.encode())

    def test_verification_precedes_runner_and_receipt_and_no_build_onto_link(self):
        i_verify = SOURCE.index("refusing unverified charter-ac linked path")
        self.assertLess(i_verify, SOURCE.index("# Only the drill test runs"))
        self.assertLess(i_verify, SOURCE.index("OWN_GO=1"))
        self.assertLess(i_verify, SOURCE.index('"$W/out/build-identity.json"'))
        self.assertIn('# Build the AC binary first', SOURCE)
        self.assertIn('# Only the drill test runs', SOURCE)
        self.assertNotIn("go build -o /out/charter-ac", SOURCE)
        self.assertNotIn('-o "$W/out/charter-ac"', SOURCE)
        self.assertIn('go build -o "/bin-store/.charter-ac-build-$$.tmp"', SOURCE)

    # ---- build-identity.json receipt ----------------------------------

    def test_build_identity_receipt_schema(self):
        with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as temporary:
            root = Path(temporary)
            w = root / "attempt"
            (w / "out").mkdir(parents=True)
            store = root / "shared" / "bin" / f"charter-ac-{BINARY_SHA256}"
            store.parent.mkdir(parents=True)
            store.write_bytes(BINARY_CONTENT.encode())
            start = SOURCE.index('python3 - "$W/out/build-identity.json"')
            end = SOURCE.index("\nPY\n", start) + len("\nPY\n")
            snippet = SOURCE[start:end]
            env = dict(os.environ)
            env.update(
                W=str(w), HEAD=HEAD, TREE_OID="c" * 40,
                GO_VERSION="go version go1.26.0 linux/amd64",
                BINARY_SHA256=BINARY_SHA256,
                BINARY_BYTES=str(len(BINARY_CONTENT.encode())),
                BINARY_STORE_PATH=str(store),
                LINK_MODE="copy-exdev",
                GOCACHE_DIR=str(root / "shared" / "gocache"),
                SHARED=str(root / "shared"),
            )
            result = self.run_bash(
                "set -euo pipefail\n" + snippet + '\nchmod 600 "$W/out/build-identity.json"\n', env)
            self.assertEqual(result.returncode, 0, result.stderr)
            receipt_path = w / "out" / "build-identity.json"
            self.assertEqual(receipt_path.stat().st_mode & 0o777, 0o600)
            receipt = json.loads(receipt_path.read_text())
            self.assertEqual(set(receipt), {
                "schema", "producer_sha", "tree_oid", "go_version", "binary_sha256",
                "binary_bytes", "binary_store_path", "link_mode", "gocache_root",
                "shared_root", "build_cache",
            })
            self.assertEqual(receipt["schema"], "pp10-build-identity-v1")
            self.assertEqual(receipt["producer_sha"], HEAD)
            self.assertEqual(receipt["tree_oid"], "c" * 40)
            self.assertEqual(receipt["go_version"], "go version go1.26.0 linux/amd64")
            self.assertEqual(receipt["binary_sha256"], BINARY_SHA256)
            self.assertIsInstance(receipt["binary_bytes"], int)
            self.assertEqual(receipt["binary_bytes"], len(BINARY_CONTENT.encode()))
            self.assertEqual(receipt["binary_store_path"], str(store))
            self.assertEqual(receipt["link_mode"], "copy-exdev")
            self.assertEqual(receipt["gocache_root"], str(root / "shared" / "gocache"))
            self.assertEqual(receipt["shared_root"], str(root / "shared"))
            self.assertEqual(receipt["build_cache"], "shared-reference-not-copied")

    # ---- preserve_attempt exclusion + retained bytes ------------------

    def test_preserve_attempt_excludes_charter_ac_binary(self):
        func = segment("preserve_attempt() {", "\ncleanup() {")
        self.assertIn('if [ "$file" = "charter-ac" ]; then continue; fi', func)
        self.assertLess(func.index('"charter-ac"'), func.index('cp -- "$W/out/$file"'))
        with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as temporary:
            root = Path(temporary)
            w = root / "attempt"
            (w / "out").mkdir(parents=True)
            (w / "out" / "charter-ac").write_bytes(BINARY_CONTENT.encode())
            (w / "out" / "charter-ac").chmod(0o555)
            (w / "out" / "build-identity.json").write_text("{}\n")
            (w / "out" / "receipt.txt").write_text("receipt\n")
            source_dir = root / "source"
            (source_dir / "scripts").mkdir(parents=True)
            (source_dir / "scripts" / "pp10_snapshot.py").write_text(
                "def owned_base(path):\n"
                "    from pathlib import Path\n"
                "    base = Path(path)\n"
                "    base.mkdir(parents=True, exist_ok=True)\n"
                "    return base\n"
            )
            env = dict(os.environ)
            env.update(
                W=str(w), E=str(root / "evidence"), SOURCE=str(source_dir),
                RUN_ID="fixture-run", HEAD="d" * 40,
            )
            result = self.run_bash("set -euo pipefail\numask 077\n" + func + "\npreserve_attempt\n", env)
            self.assertEqual(result.returncode, 0, result.stderr)
            evidence = root / "evidence" / "pp10-drill-fixture-run"
            self.assertTrue((evidence / "build-identity.json").is_file())
            self.assertTrue((evidence / "receipt.txt").is_file())
            self.assertEqual((evidence / "receipt.txt").read_text(), "receipt\n")
            self.assertFalse((evidence / "charter-ac").exists())
            self.assertEqual((evidence / "producer.sha").read_text(), "d" * 40 + "\n")

    def test_cleanup_records_retained_attempt_bytes_before_preserve(self):
        cleanup = segment("cleanup() {", "\ntrap cleanup EXIT")
        # Capture first (before the readback block writes cleanup_exit, so
        # a du failure is recorded there), then append after the block and
        # before preserve_attempt.
        i_capture = cleanup.index('retained_bytes=$(du -sb "$W"')
        i_block_end = cleanup.index('} > "$W/out/cleanup-readback.txt"')
        i_retained = cleanup.index("printf 'retained_attempt_bytes=%s\\n'")
        i_partial = cleanup.index("printf 'retained_attempt_bytes_partial=1\\n'")
        self.assertLess(i_capture, i_block_end)
        self.assertLess(i_block_end, i_retained)
        self.assertLess(i_retained, i_partial)
        self.assertLess(i_partial, cleanup.index("if ! preserve_attempt"))
        self.assertIn("retained_attempt_bytes_partial=0", cleanup)
        with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as temporary:
            root = Path(temporary)
            w = root / "attempt"
            (w / "out").mkdir(parents=True)
            (w / "out" / "data.bin").write_bytes(b"x" * 1234)
            (w / "out" / "cleanup-readback.txt").write_text("preexisting\n")
            expected = int(subprocess.check_output(
                ["du", "-sb", str(w)], text=True).split("\t")[0])
            env = dict(os.environ, W=str(w))
            result = self.run_bash(self.cleanup_retained_script(), env)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("cleanup_failed=0", result.stdout)
            lines = (w / "out" / "cleanup-readback.txt").read_text().splitlines()
            self.assertEqual(lines, ["preexisting", f"retained_attempt_bytes={expected}"])
            match = re.fullmatch(r"retained_attempt_bytes=(\d+)", lines[-1])
            self.assertIsNotNone(match, lines)
            self.assertEqual(int(match.group(1)), expected)
            self.assertNotIn("retained_attempt_bytes_partial=1", lines)

    def test_cleanup_du_failure_records_partial_and_cleanup_failed(self):
        # Fake du: partial-value arm prints a real (partial) total then
        # exits nonzero; empty arm prints nothing and exits nonzero.
        # Neither may mask the failure: partial=1, cleanup_failed=1, and
        # the real value (when produced) is emitted — never empty.
        cases = [
            (
                "partial-value",
                "#!/bin/sh\n"
                "printf '4096\\t%s\\n' \"$2\"\n"
                "printf 'du: cannot read directory: Permission denied\\n' >&2\n"
                "exit 1\n",
                ["preexisting", "retained_attempt_bytes=4096",
                 "retained_attempt_bytes_partial=1"],
            ),
            (
                "empty",
                "#!/bin/sh\n"
                "printf 'du: cannot read directory: Permission denied\\n' >&2\n"
                "exit 1\n",
                ["preexisting", "retained_attempt_bytes_partial=1"],
            ),
        ]
        for label, fake_du, expected_lines in cases:
            with self.subTest(kind=label), tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as temporary:
                root = Path(temporary)
                w = root / "attempt"
                (w / "out").mkdir(parents=True)
                (w / "out" / "data.bin").write_bytes(b"x" * 1234)
                (w / "out" / "cleanup-readback.txt").write_text("preexisting\n")
                fakebin = root / "fakebin"
                fakebin.mkdir()
                du = fakebin / "du"
                du.write_text(fake_du)
                du.chmod(0o755)
                env = dict(os.environ)
                env.update(W=str(w), PATH=f"{fakebin}:{os.environ['PATH']}")
                result = self.run_bash(self.cleanup_retained_script(), env)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                # cleanup_failed recorded (printed by the harness after
                # the extracted capture+appends), partial line appended.
                self.assertIn("cleanup_failed=1", result.stdout)
                lines = (w / "out" / "cleanup-readback.txt").read_text().splitlines()
                self.assertEqual(lines, expected_lines)
                self.assertIn("retained_attempt_bytes_partial=1", lines)
                retained = [
                    line for line in lines
                    if re.fullmatch(r"retained_attempt_bytes=(\d+)", line)
                ]
                if label == "partial-value":
                    # Real value emitted, not a fabricated 1 or empty.
                    self.assertEqual(retained, ["retained_attempt_bytes=4096"])
                else:
                    self.assertEqual(retained, [])

    def test_no_build_cache_references_remain(self):
        self.assertNotIn("build-cache", SOURCE)
        self.assertNotIn("build-cache", SNAPSHOT_SOURCE)
        self.assertIn('"build-home"', SNAPSHOT_SOURCE)
        self.assertNotIn('"$W/build-cache"', SOURCE)


if __name__ == "__main__":
    unittest.main()
