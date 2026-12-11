# SPDX-License-Identifier: Apache-2.0
"""Charter #89 shared build-cache / charter-ac store contracts.

Offline only: the publish segment is extracted verbatim from
scripts/pp10_drill.sh and run under a fake `docker` (and, for the
reflink arms, a fake `cp`). No real containers are started.

Covers the CHARTER-89-C1 custody corrections: no cross-invocation
wildcard deletion (uniquely owned staging + exact cleanup, builds
outside a correctly scoped store lock), a complete versioned
build-input identity keying cache reuse (never HEAD alone, with
stored-object hash verification and fail-closed ambiguity), and
attempt mutation isolation (independent-inode reflink/copy, never a
hard link to the canonical object).
"""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import tempfile
import time
import unittest

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "scripts/pp10_drill.sh"
SNAPSHOT_SCRIPT = REPO / "scripts/pp10_snapshot.py"
SOURCE = SCRIPT.read_text()
SNAPSHOT_SOURCE = SNAPSHOT_SCRIPT.read_text()
BINARY_CONTENT = "fixture-charter-ac\n"
BINARY_SHA256 = hashlib.sha256(BINARY_CONTENT.encode()).hexdigest()
DEFAULT_IMAGE_ID = "sha256:" + "a" * 64
DEFAULT_GO_VERSION = "go version go1.26.0 linux/amd64"
DEFAULT_BUILD_IMAGE = "golang:1.26-bookworm"

FAKE_DOCKER = r'''#!/usr/bin/env python3
import os
import pathlib
import sys
import time

args = sys.argv[1:]
log = os.environ.get('DOCKER_LOG')
if log:
    with open(log, 'a') as handle:
        handle.write(' '.join(args) + '\n')


def image_token():
    if 'go' in args:
        index = args.index('go')
        if index > 0:
            return args[index - 1]
    return None


def retag_ids():
    raw = os.environ.get('FAKE_TAG_IMAGE_IDS')
    return raw.split(',') if raw else []


def retag_counter():
    path = os.environ.get('FAKE_INSPECT_STATE')
    if not path:
        return 0
    try:
        return int(pathlib.Path(path).read_text().strip() or 0)
    except Exception:
        return 0


def retagged():
    """Whether this invocation resolves to the retagged (second) image."""
    ids = retag_ids()
    if not ids:
        return False
    token = image_token()
    if token in ids:
        return ids.index(token) > 0
    return (token is not None and not token.startswith('sha256:')
            and retag_counter() >= 1)


if args[:2] == ['image', 'inspect']:
    if os.environ.get('FAKE_IMAGE_INSPECT_FAIL'):
        raise SystemExit(1)
    target = args[-1]
    ids = retag_ids()
    if ids and not target.startswith('sha256:'):
        counter = retag_counter()
        state = os.environ.get('FAKE_INSPECT_STATE')
        if state:
            pathlib.Path(state).write_text(str(counter + 1))
        print(ids[min(counter, len(ids) - 1)])
    elif target.startswith('sha256:'):
        print(target)
    else:
        print(os.environ.get('FAKE_IMAGE_ID', 'sha256:' + 'a' * 64))
    raise SystemExit(0)
if 'version' in args:
    if retagged():
        print(os.environ.get('FAKE_GO_VERSION_B', 'go version go1.25.0 linux/amd64'))
    else:
        print(os.environ.get('FAKE_GO_VERSION', 'go version go1.26.0 linux/amd64'))
    raise SystemExit(0)
if 'env' in args:
    if os.environ.get('FAKE_GO_ENV_EMPTY'):
        raise SystemExit(0)
    index = args.index('env')
    requested = [a for a in args[index + 1:] if a in ('GOOS', 'GOARCH', 'CGO_ENABLED')]
    if retagged():
        values = {
            'GOOS': os.environ.get('FAKE_GOOS_B', 'windows'),
            'GOARCH': os.environ.get('FAKE_GOARCH_B', 'arm64'),
            'CGO_ENABLED': os.environ.get('FAKE_CGO_ENABLED_B', '1'),
        }
    else:
        values = {
            'GOOS': os.environ.get('FAKE_GOOS', 'linux'),
            'GOARCH': os.environ.get('FAKE_GOARCH', 'amd64'),
            'CGO_ENABLED': os.environ.get('FAKE_CGO_ENABLED', '0'),
        }
    for name in requested:
        print(values[name])
    raise SystemExit(0)
output = None
host_bin = None
for i, arg in enumerate(args):
    if arg == '-o' and i + 1 < len(args):
        output = args[i + 1]
    if arg.endswith(':/bin-store'):
        host_bin = arg[:-len(':/bin-store')]
if output is None or host_bin is None:
    raise SystemExit('fake docker: missing build output mount')
rel = output[len('/bin-store/'):] if output.startswith('/bin-store/') else pathlib.Path(output).name
dest = pathlib.Path(host_bin) / rel
dest.parent.mkdir(parents=True, exist_ok=True)
if retagged() and os.environ.get('FAKE_BINARY_CONTENT_B'):
    content = os.environ['FAKE_BINARY_CONTENT_B']
else:
    content = os.environ.get('FAKE_BINARY_CONTENT', 'fixture-charter-ac\n')
dest.write_bytes(content.encode())
marker = os.environ.get('FAKE_READY_MARKER')
if marker:
    pathlib.Path(marker).write_text('ready\n')
sleep = os.environ.get('FAKE_BUILD_SLEEP')
if sleep:
    time.sleep(float(sleep))
'''

FAKE_CP_REFLINK_OK = (
    "#!/bin/sh\n"
    "if [ \"$1\" = \"--reflink=always\" ]; then\n"
    "  exec /bin/cp -- \"$3\" \"$4\"\n"
    "fi\n"
    "exec /bin/cp \"$@\"\n"
)
FAKE_CP_REFLINK_UNSUPPORTED = (
    "#!/bin/sh\n"
    "if [ \"$1\" = \"--reflink=always\" ]; then\n"
    "  printf 'partial\\n' > \"$4\"\n"
    "  printf 'cp: failed to clone %s: Operation not supported\\n' \"$4\" >&2\n"
    "  exit 1\n"
    "fi\n"
    "exec /bin/cp \"$@\"\n"
)
FAKE_MV_SLEEP_ON_POINTER = (
    "#!/bin/sh\n"
    "for last; do :; done\n"
    "if [ \"$last\" = \"$POINTER_DEST\" ]; then\n"
    "  touch \"$MV_MARKER\"\n"
    "  sleep 30\n"
    "fi\n"
    "exec /bin/mv \"$@\"\n"
)
FAKE_CP_WRONG_CONTENT = (
    "#!/bin/sh\n"
    "for last; do :; done\n"
    "printf 'wrong\\n' > \"$last\"\n"
    "exit 0\n"
)


def segment(start_marker, end_marker):
    start = SOURCE.index(start_marker)
    end = SOURCE.index(end_marker, start)
    return SOURCE[start:end]


def canonical_identity(producer_sha, tree_oid, image_id=DEFAULT_IMAGE_ID,
                       go_version=DEFAULT_GO_VERSION, goos="linux",
                       goarch="amd64", cgo="0", goflags="",
                       build_image=DEFAULT_BUILD_IMAGE):
    return {
        "schema": "charter-ac-build-inputs-v2",
        "producer_sha": producer_sha,
        "tree_oid": tree_oid,
        "build_image": build_image,
        "build_image_id": image_id,
        "go_version": go_version,
        "target_goos": goos,
        "target_goarch": goarch,
        "cgo_enabled": int(cgo),
        "gotoolchain": "local",
        "goproxy": "off",
        "goflags": goflags,
        "build_flags": [],
    }


def build_id_for(identity):
    canonical = json.dumps(identity, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode()).hexdigest(), canonical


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

    def make_repo(self, root):
        """A two-commit fixture repo (deterministic dates)."""
        repo = root / "fixture-repo"
        env = dict(os.environ)
        env.update({
            "GIT_AUTHOR_DATE": "2026-01-01T00:00:00Z",
            "GIT_COMMITTER_DATE": "2026-01-01T00:00:00Z",
        })
        repo.mkdir(parents=True, exist_ok=True)

        def git(*args):
            return subprocess.run(
                ["git", "-C", str(repo), *args], env=env,
                capture_output=True, text=True, check=True).stdout.strip()

        git("init", "-q")
        git("config", "user.email", "fixture@example.invalid")
        git("config", "user.name", "Fixture")
        git("config", "commit.gpgsign", "false")
        heads = []
        for index, content in enumerate(("one\n", "two\n")):
            (repo / "file.txt").write_text(content)
            git("add", "file.txt")
            git("commit", "-q", "-m", f"commit-{index}")
            heads.append(git("rev-parse", "HEAD"))
        trees = [git("rev-parse", f"{head}^{{tree}}") for head in heads]
        return repo, heads, trees

    def publish_segment(self):
        # BINARY_SHA256="" definitions through the store-lock release,
        # just before the build-identity.json receipt is written.
        return segment('BINARY_SHA256=""', '\npython3 - "$W/out/build-identity.json"')

    def publish_fixture(self, root, w, docker_log, fake_cp=None, fake_mv=None, head=None,
                        repo_info=None, env_extra=None):
        fakebin = root / "fakebin"
        fakebin.mkdir(parents=True, exist_ok=True)
        docker = fakebin / "docker"
        docker.write_text(FAKE_DOCKER)
        docker.chmod(0o755)
        if fake_cp is not None:
            cp = fakebin / "cp"
            cp.write_text(fake_cp)
            cp.chmod(0o755)
        elif (fakebin / "cp").exists():
            (fakebin / "cp").unlink()
        if fake_mv is not None:
            mv = fakebin / "mv"
            mv.write_text(fake_mv)
            mv.chmod(0o755)
        elif (fakebin / "mv").exists():
            (fakebin / "mv").unlink()
        if repo_info is None:
            repo_info = self.make_repo(root)
        repo, heads, trees = repo_info
        if head is None:
            head = heads[0]
        tree = trees[heads.index(head)]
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
            HEAD=head,
            REPO=str(repo),
            CONTROLLER_UID=str(os.getuid()),
            CONTROLLER_GID=str(os.getgid()),
            DOCKER_LOG=str(docker_log),
            FAKE_BINARY_CONTENT=BINARY_CONTENT,
        )
        for name in (
            "PP10_SHARED_CACHE", "PP10_SHARED_GOCACHE_DIR", "PP10_SHARED_BIN_DIR",
            "PP10_BUILD_IMAGE", "PP10_BUILD_GOFLAGS", "PP10_TARGET_GOOS",
            "PP10_TARGET_GOARCH", "FAKE_IMAGE_ID", "FAKE_GO_VERSION",
            "FAKE_GOOS", "FAKE_GOARCH", "FAKE_CGO_ENABLED",
            "FAKE_IMAGE_INSPECT_FAIL", "FAKE_GO_ENV_EMPTY",
            "FAKE_BUILD_SLEEP", "FAKE_READY_MARKER",
            "FAKE_TAG_IMAGE_IDS", "FAKE_INSPECT_STATE", "FAKE_GO_VERSION_B",
            "FAKE_GOOS_B", "FAKE_GOARCH_B", "FAKE_CGO_ENABLED_B",
            "FAKE_BINARY_CONTENT_B", "POINTER_DEST", "MV_MARKER",
        ):
            env.pop(name, None)
        if env_extra:
            env.update(env_extra)
        return env, bin_dir, repo_info

    def publish_script(self):
        return (
            "set -euo pipefail\numask 077\n"
            "log() { printf '%s\\n' \"$*\"; }\n"
            + self.publish_segment()
            + '\nprintf "LINK_MODE=%s\\nBINARY_SHA256=%s\\nBINARY_STORE_PATH=%s\\nBINARY_BYTES=%s\\nBUILD_ID=%s\\n"'
            ' "$LINK_MODE" "$BINARY_SHA256" "$BINARY_STORE_PATH" "$BINARY_BYTES" "$BUILD_ID"\n'
        )

    def run_publish(self, env):
        return self.run_bash(self.publish_script(), env)

    def docker_calls(self, docker_log):
        if not Path(docker_log).exists():
            return []
        return Path(docker_log).read_text().splitlines()

    def build_calls(self, docker_log):
        return [call for call in self.docker_calls(docker_log) if "go build" in call]

    def pointer_path(self, bin_dir, head, tree, **kwargs):
        identity = canonical_identity(head, tree, **kwargs)
        build_id, _ = build_id_for(identity)
        return bin_dir / f".charter-ac-build-{build_id}.sha256", build_id

    def staging_dirs(self, bin_dir):
        return sorted(p for p in bin_dir.glob(".charter-ac-staging-*") if p.is_dir())

    def wait_for_file(self, path, timeout=15):
        deadline = time.time() + timeout
        while time.time() < deadline:
            if Path(path).exists():
                return True
            time.sleep(0.05)
        return False

    def cleanup_retained_script(self):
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
            result = self.run_ensure(str(foreign / "shared"), controller_uid=65534)
            self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
            self.assertIn("foreign-owned shared root", result.stderr)
            self.assertFalse((foreign / "shared").exists())

    # ---- defect 1/2/3 source shape ------------------------------------

    def test_no_wildcard_deletion_or_hardlink_sharing_in_source(self):
        # No cross-invocation wildcard deletion anywhere in the driver.
        self.assertNotIn(".charter-ac-build-*", SOURCE)
        self.assertNotIn('rm -f "$BIN_DIR"/.charter-ac-build-', SOURCE)
        self.assertNotIn('rm -f "$BIN_DIR"/.charter-ac-', SOURCE)
        # No per-HEAD lock or per-HEAD pointer keying remains.
        self.assertNotIn(".charter-ac-$HEAD.lock", SOURCE)
        self.assertNotIn(".charter-ac-$HEAD.sha256", SOURCE)
        # Correctly scoped synchronization: one store lock, held only for
        # publication (after the build), never across a build.
        self.assertIn('STORE_LOCK_FILE="$BIN_DIR/.charter-ac-store.lock"', SOURCE)
        self.assertIn('exec 9>"$STORE_LOCK_FILE"', SOURCE)
        i_build = SOURCE.index('go build -o "/bin-store/')
        i_lock = SOURCE.index('exec 9>"$STORE_LOCK_FILE"')
        self.assertLess(i_build, i_lock)
        i_flock = SOURCE.index("flock 9", i_lock)
        i_pointer_mv = SOURCE.index('mv -- "$POINTER_TMP" "$POINTER_FILE"')
        self.assertLess(i_flock, i_pointer_mv)
        # Uniquely owned staging + exact invocation-bound cleanup only.
        self.assertIn('mktemp -d "$BIN_DIR/.charter-ac-staging-XXXXXX"', SOURCE)
        self.assertIn('rm -rf -- "$BUILD_STAGING_DIR"', SOURCE)
        self.assertNotIn('rm -rf "$BIN_DIR"', SOURCE)
        # No hard-link sharing of the canonical object, ever.
        self.assertNotIn('ln "$BINARY_STORE_PATH"', SOURCE)
        self.assertNotIn("LINK_MODE=hardlink", SOURCE)
        self.assertNotIn("LINK_MODE=copy-exdev", SOURCE)
        self.assertIn('cp --reflink=always -- "$BINARY_STORE_PATH" "$W/out/charter-ac"', SOURCE)
        # Every probe after resolution and the build itself use the
        # pinned image ID, never the mutable tag.
        self.assertGreaterEqual(SOURCE.count('"$BUILD_IMAGE_PINNED"'), 4)

    # ---- publish: miss / hit / lock ------------------------------------

    def test_publish_miss_then_hit_under_lock(self):
        with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as temporary:
            root = Path(temporary)
            w = root / "attempt-1"
            docker_log = root / "docker.log"
            env, bin_dir, repo_info = self.publish_fixture(root, w, docker_log)
            repo, heads, trees = repo_info
            pointer, build_id = self.pointer_path(bin_dir, heads[0], trees[0])
            result = self.run_publish(env)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertTrue(
                "LINK_MODE=reflink" in result.stdout or "LINK_MODE=copy" in result.stdout,
                result.stdout)
            self.assertNotIn("hardlink", result.stdout)
            self.assertIn(f"BINARY_SHA256={BINARY_SHA256}", result.stdout)
            self.assertIn(f"BUILD_ID={build_id}", result.stdout)
            store = bin_dir / f"charter-ac-{BINARY_SHA256}"
            self.assertTrue(store.is_file())
            self.assertFalse(store.is_symlink())
            self.assertEqual(store.read_bytes(), BINARY_CONTENT.encode())
            self.assertEqual(store.stat().st_mode & 0o777, 0o555)
            self.assertEqual(pointer.read_text().strip(), BINARY_SHA256)
            # No staging residue from this (successful) invocation.
            self.assertEqual(self.staging_dirs(bin_dir), [])
            linked = w / "out" / "charter-ac"
            self.assertEqual(linked.read_bytes(), BINARY_CONTENT.encode())
            self.assertEqual(linked.stat().st_mode & 0o777, 0o555)
            # Mutation isolation: the attempt artifact owns an independent
            # inode; it is never hard-linked to the canonical object.
            self.assertNotEqual(linked.stat().st_ino, store.stat().st_ino)
            self.assertEqual(linked.stat().st_nlink, 1)
            calls = self.build_calls(docker_log)
            self.assertEqual(len(calls), 1, calls)
            self.assertIn("/bin-store/.charter-ac-staging-", calls[0])
            self.assertIn("charter-ac.build.tmp", calls[0])
            self.assertIn("GOOS=linux", calls[0])
            self.assertIn("GOARCH=amd64", calls[0])
            self.assertIn("CGO_ENABLED=0", calls[0])
            self.assertIn("GOTOOLCHAIN=local", calls[0])
            self.assertIn("GOCACHE=/gocache", calls[0])
            self.assertIn("HOME=/build-home", calls[0])
            # The build itself runs against the pinned image ID.
            self.assertIn(DEFAULT_IMAGE_ID, calls[0])

            # Second run at the same complete identity: verified store
            # hit, no rebuild (identity resolution still runs).
            w2 = root / "attempt-2"
            docker_log2 = root / "docker-2.log"
            env2, _, _ = self.publish_fixture(root, w2, docker_log2, repo_info=repo_info)
            result2 = self.run_publish(env2)
            self.assertEqual(result2.returncode, 0, result2.stdout + result2.stderr)
            self.assertIn("charter-ac binary store hit", result2.stdout)
            self.assertEqual(self.build_calls(docker_log2), [])
            linked2 = w2 / "out" / "charter-ac"
            self.assertEqual(linked2.read_bytes(), BINARY_CONTENT.encode())
            self.assertNotEqual(linked2.stat().st_ino, store.stat().st_ino)
            self.assertNotEqual(linked2.stat().st_ino, linked.stat().st_ino)

    def test_flock_blocks_a_concurrent_publisher(self):
        with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as temporary:
            root = Path(temporary)
            env, bin_dir, repo_info = self.publish_fixture(
                root, root / "attempt-1", root / "docker.log")
            result = self.run_publish(env)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            env2, _, _ = self.publish_fixture(
                root, root / "attempt-2", root / "docker-2.log", repo_info=repo_info)
            lock_handle = open(bin_dir / ".charter-ac-store.lock", "a+")
            fcntl.flock(lock_handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            proc = subprocess.Popen(
                ["bash", "-c", self.publish_script(), "shared-cache-test"],
                env=env2, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            try:
                # Wait until the publisher has actually reached identity
                # resolution (heading for the lock), then prove it blocks.
                self.assertTrue(
                    self.wait_for_file(root / "docker-2.log", timeout=10),
                    "publisher never started")
                time.sleep(0.5)
                self.assertIsNone(proc.poll(), "publisher ran while the store lock was held")
            finally:
                fcntl.flock(lock_handle, fcntl.LOCK_UN)
                lock_handle.close()
            stdout, stderr = proc.communicate(timeout=15)
            self.assertEqual(proc.returncode, 0, stdout + stderr)
            self.assertTrue((root / "attempt-2" / "out" / "charter-ac").is_file())

    # ---- corrupt store / pointer recovery (bounded, exact-resource) ----

    def test_publish_rebuilds_on_corrupt_store_object(self):
        for mode, label in [(0o644, "readable-corrupt"), (0o000, "unreadable-corrupt")]:
            with self.subTest(kind=label), tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as temporary:
                root = Path(temporary)
                env, bin_dir, repo_info = self.publish_fixture(
                    root, root / "attempt-1", root / "docker.log")
                result = self.run_publish(env)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                store = bin_dir / f"charter-ac-{BINARY_SHA256}"
                store.chmod(0o644)
                store.write_bytes(b"corrupt\n")
                store.chmod(mode)
                w2 = root / "attempt-2"
                docker_log2 = root / "docker-2.log"
                env2, _, _ = self.publish_fixture(root, w2, docker_log2, repo_info=repo_info)
                result2 = self.run_publish(env2)
                self.assertEqual(result2.returncode, 0, result2.stdout + result2.stderr)
                quarantined = bin_dir / f"charter-ac-{BINARY_SHA256}.corrupt"
                self.assertTrue(quarantined.exists(), "corrupt object was not quarantined by rename")
                quarantined.chmod(0o644)
                self.assertEqual(quarantined.read_bytes(), b"corrupt\n")
                self.assertEqual(store.read_bytes(), BINARY_CONTENT.encode())
                self.assertEqual(store.stat().st_mode & 0o777, 0o555)
                self.assertEqual((w2 / "out" / "charter-ac").read_bytes(), BINARY_CONTENT.encode())
                self.assertEqual(len(self.build_calls(docker_log2)), 1)

    def test_publish_quarantines_symlinked_store_object(self):
        with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as temporary:
            root = Path(temporary)
            env, bin_dir, repo_info = self.publish_fixture(
                root, root / "attempt-1", root / "docker.log")
            result = self.run_publish(env)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            external = root / "external-binary"
            external.write_bytes(BINARY_CONTENT.encode())
            external.chmod(0o644)
            store = bin_dir / f"charter-ac-{BINARY_SHA256}"
            store.unlink()
            store.symlink_to(external)
            w2 = root / "attempt-2"
            env2, _, _ = self.publish_fixture(root, w2, root / "docker-2.log", repo_info=repo_info)
            result2 = self.run_publish(env2)
            self.assertEqual(result2.returncode, 0, result2.stdout + result2.stderr)
            self.assertTrue(store.is_file())
            self.assertFalse(store.is_symlink())
            self.assertNotEqual(store.stat().st_ino, external.stat().st_ino)
            self.assertEqual(external.stat().st_mode & 0o777, 0o644)
            quarantined = bin_dir / f"charter-ac-{BINARY_SHA256}.corrupt"
            self.assertTrue(quarantined.is_symlink())
            self.assertEqual(os.readlink(quarantined), str(external))

    def test_publish_preserves_foreign_residue_without_sweeping(self):
        with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as temporary:
            root = Path(temporary)
            env, bin_dir, repo_info = self.publish_fixture(
                root, root / "attempt", root / "docker.log")
            head = repo_info[1][0]
            # Residue attributable to other (possibly live) builders.
            foreign_dir = bin_dir / ".charter-ac-staging-deadbeef"
            foreign_dir.mkdir()
            foreign_tmp = foreign_dir / "charter-ac.build.tmp"
            foreign_tmp.write_bytes(b"foreign-live\n")
            stale_build = bin_dir / ".charter-ac-build-999999.tmp"
            stale_build.write_bytes(b"stale-build\n")
            stale_pointer = bin_dir / f".charter-ac-{head}.sha256.tmp-999999"
            stale_pointer.write_bytes(b"stale-pointer\n")
            result = self.run_publish(env)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            # Nothing belonging to another invocation was swept or touched.
            self.assertEqual(foreign_tmp.read_bytes(), b"foreign-live\n")
            self.assertEqual(stale_build.read_bytes(), b"stale-build\n")
            self.assertEqual(stale_pointer.read_bytes(), b"stale-pointer\n")
            # Only this invocation's own staging was cleaned up.
            self.assertEqual(self.staging_dirs(bin_dir), [foreign_dir])
            store = bin_dir / f"charter-ac-{BINARY_SHA256}"
            self.assertEqual(store.read_bytes(), BINARY_CONTENT.encode())
            repo, heads, trees = repo_info
            pointer, _ = self.pointer_path(bin_dir, heads[0], trees[0])
            self.assertEqual(pointer.read_text().strip(), BINARY_SHA256)
            self.assertEqual(len(self.build_calls(root / "docker.log")), 1)

    def test_publish_quarantines_pointer_directory_and_rebuilds(self):
        with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as temporary:
            root = Path(temporary)
            w = root / "attempt"
            docker_log = root / "docker.log"
            env, bin_dir, repo_info = self.publish_fixture(root, w, docker_log)
            repo, heads, trees = repo_info
            pointer, _ = self.pointer_path(bin_dir, heads[0], trees[0])
            pointer.mkdir()
            (pointer / "nested-marker").write_text("x\n")
            self.assertIn('mv -- "$POINTER_FILE" "$QUARANTINE_PATH"', SOURCE)
            i_guard = SOURCE.index('mv -- "$POINTER_FILE" "$QUARANTINE_PATH"')
            i_publish = SOURCE.index('mv -- "$POINTER_TMP" "$POINTER_FILE"')
            self.assertLess(i_guard, i_publish)
            result = self.run_publish(env)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("pointer is not a regular file; quarantining", result.stderr)
            self.assertEqual(len(self.build_calls(docker_log)), 1)
            self.assertTrue(pointer.is_file())
            self.assertFalse(pointer.is_symlink())
            self.assertEqual(pointer.read_text().strip(), BINARY_SHA256)
            quarantined = bin_dir / f"{pointer.name}.corrupt"
            self.assertTrue(quarantined.is_dir())
            self.assertEqual((quarantined / "nested-marker").read_text(), "x\n")
            store = bin_dir / f"charter-ac-{BINARY_SHA256}"
            self.assertEqual(store.read_bytes(), BINARY_CONTENT.encode())
            self.assertEqual((w / "out" / "charter-ac").read_bytes(), BINARY_CONTENT.encode())

    def test_publish_recovers_from_garbage_and_symlinked_pointer(self):
        cases = ["garbage", "symlink"]
        for kind in cases:
            with self.subTest(kind=kind), tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as temporary:
                root = Path(temporary)
                w = root / "attempt"
                docker_log = root / "docker.log"
                env, bin_dir, repo_info = self.publish_fixture(root, w, docker_log)
                repo, heads, trees = repo_info
                pointer, _ = self.pointer_path(bin_dir, heads[0], trees[0])
                external = None
                if kind == "garbage":
                    pointer.write_text("not-a-sha\n")
                else:
                    external = root / "pointer-target"
                    external.write_bytes(b"external\n")
                    external.chmod(0o644)
                    pointer.symlink_to(external)
                result = self.run_publish(env)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(len(self.build_calls(docker_log)), 1)
                self.assertTrue(pointer.is_file())
                self.assertFalse(pointer.is_symlink())
                self.assertEqual(pointer.read_text().strip(), BINARY_SHA256)
                self.assertEqual((w / "out" / "charter-ac").read_bytes(), BINARY_CONTENT.encode())
                if external is not None:
                    # The symlink was quarantined aside, never followed.
                    self.assertEqual(external.read_bytes(), b"external\n")
                    self.assertEqual(external.stat().st_mode & 0o777, 0o644)
                    quarantined = bin_dir / f"{pointer.name}.corrupt"
                    self.assertTrue(quarantined.is_symlink())
                    self.assertEqual(os.readlink(quarantined), str(external))

    # ---- reflink / copy fallback / verification ------------------------

    def test_reflink_success_records_reflink_mode(self):
        with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as temporary:
            root = Path(temporary)
            w = root / "attempt"
            env, bin_dir, _ = self.publish_fixture(
                root, w, root / "docker.log", fake_cp=FAKE_CP_REFLINK_OK)
            result = self.run_publish(env)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("LINK_MODE=reflink", result.stdout)
            store = bin_dir / f"charter-ac-{BINARY_SHA256}"
            linked = w / "out" / "charter-ac"
            self.assertEqual(linked.read_bytes(), BINARY_CONTENT.encode())
            self.assertEqual(linked.stat().st_mode & 0o777, 0o555)
            self.assertNotEqual(linked.stat().st_ino, store.stat().st_ino)
            self.assertEqual(linked.stat().st_nlink, 1)

    def test_reflink_failure_falls_back_to_independent_copy(self):
        with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as temporary:
            root = Path(temporary)
            w = root / "attempt"
            env, bin_dir, _ = self.publish_fixture(
                root, w, root / "docker.log", fake_cp=FAKE_CP_REFLINK_UNSUPPORTED)
            result = self.run_publish(env)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("LINK_MODE=copy", result.stdout)
            store = bin_dir / f"charter-ac-{BINARY_SHA256}"
            linked = w / "out" / "charter-ac"
            self.assertEqual(linked.read_bytes(), BINARY_CONTENT.encode())
            self.assertEqual(linked.stat().st_mode & 0o777, 0o555)
            self.assertNotEqual(linked.stat().st_ino, store.stat().st_ino)

    def test_sha_mismatch_on_attempt_artifact_refuses_exit_2(self):
        with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as temporary:
            root = Path(temporary)
            w = root / "attempt"
            env, bin_dir, _ = self.publish_fixture(
                root, w, root / "docker.log", fake_cp=FAKE_CP_WRONG_CONTENT)
            result = self.run_publish(env)
            self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
            self.assertIn("refusing unverified charter-ac attempt artifact", result.stderr)
            self.assertNotIn("LINK_MODE=", result.stdout)
            self.assertFalse((w / "out" / "build-identity.json").exists())
            store = bin_dir / f"charter-ac-{BINARY_SHA256}"
            self.assertEqual(store.read_bytes(), BINARY_CONTENT.encode())

    def test_verification_precedes_runner_and_receipt_and_no_build_onto_attempt(self):
        i_verify = SOURCE.index("refusing unverified charter-ac attempt artifact")
        self.assertLess(i_verify, SOURCE.index("# Only the drill test runs"))
        self.assertLess(i_verify, SOURCE.index("OWN_GO=1"))
        self.assertLess(i_verify, SOURCE.index('"$W/out/build-identity.json"'))
        self.assertIn('# Build the AC binary first', SOURCE)
        self.assertIn('# Only the drill test runs', SOURCE)
        self.assertNotIn("go build -o /out/charter-ac", SOURCE)
        self.assertNotIn('-o "$W/out/charter-ac"', SOURCE)
        self.assertIn('go build -o "/bin-store/$(basename -- "$BUILD_STAGING_DIR")/charter-ac.build.tmp"', SOURCE)
        self.assertNotIn('ln "$BINARY_STORE_PATH"', SOURCE)

    # ---- defect 2: complete build identity ------------------------------

    def test_changed_build_inputs_invalidate_cache_at_same_head(self):
        with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as temporary:
            root = Path(temporary)
            env, bin_dir, repo_info = self.publish_fixture(
                root, root / "attempt-1", root / "docker-1.log")
            repo, heads, trees = repo_info
            result = self.run_publish(env)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            pointer_a, _ = self.pointer_path(bin_dir, heads[0], trees[0])
            self.assertTrue(pointer_a.is_file())
            store = bin_dir / f"charter-ac-{BINARY_SHA256}"

            variants = [
                ("image", {"FAKE_IMAGE_ID": "sha256:" + "b" * 64},
                 dict(image_id="sha256:" + "b" * 64), "sha256:" + "b" * 64, None),
                ("toolchain", {"FAKE_GO_VERSION": "go version go1.25.11 linux/amd64"},
                 dict(go_version="go version go1.25.11 linux/amd64"), None, None),
                ("goflags", {"PP10_BUILD_GOFLAGS": "-trimpath"},
                 dict(goflags="-trimpath"), "GOFLAGS=-trimpath", None),
                ("goos", {"PP10_TARGET_GOOS": "windows"},
                 dict(goos="windows"), "GOOS=windows", None),
                ("goarch", {"PP10_TARGET_GOARCH": "arm64"},
                 dict(goarch="arm64"), "GOARCH=arm64", None),
            ]
            for index, (label, extra, identity_kwargs, build_token, probe_token) in enumerate(variants, start=2):
                with self.subTest(changed=label):
                    w = root / f"attempt-{index}"
                    log = root / f"docker-{index}.log"
                    env_n, _, _ = self.publish_fixture(
                        root, w, log, repo_info=repo_info, env_extra=extra)
                    result_n = self.run_publish(env_n)
                    self.assertEqual(result_n.returncode, 0, result_n.stdout + result_n.stderr)
                    # Same HEAD, changed input: the old cache must NOT hit.
                    builds = self.build_calls(log)
                    self.assertEqual(len(builds), 1, label)
                    # And the build actually received the changed input.
                    if build_token is not None:
                        self.assertIn(build_token, builds[0], label)
                    # (Toolchain identity enters via the pinned image's
                    # `go version` output; its pointer assertion below is
                    # the evidence, as argv carries no version string.)
                    pointer_n, _ = self.pointer_path(
                        bin_dir, heads[0], trees[0], **identity_kwargs)
                    self.assertTrue(pointer_n.is_file(), label)
                    self.assertNotEqual(pointer_n, pointer_a)
                    # Historical entries are preserved, never evicted.
                    self.assertTrue(pointer_a.is_file())
                    self.assertEqual(store.read_bytes(), BINARY_CONTENT.encode())
                    self.assertEqual((w / "out" / "charter-ac").read_bytes(), BINARY_CONTENT.encode())

            # Back to the original identity: verified hit, no rebuild.
            w_last = root / "attempt-last"
            log_last = root / "docker-last.log"
            env_last, _, _ = self.publish_fixture(
                root, w_last, log_last, repo_info=repo_info)
            result_last = self.run_publish(env_last)
            self.assertEqual(result_last.returncode, 0, result_last.stdout + result_last.stderr)
            self.assertEqual(self.build_calls(log_last), [])

    def test_legacy_per_head_pointer_is_ignored(self):
        with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as temporary:
            root = Path(temporary)
            w = root / "attempt"
            docker_log = root / "docker.log"
            env, bin_dir, repo_info = self.publish_fixture(root, w, docker_log)
            repo, heads, trees = repo_info
            store = bin_dir / f"charter-ac-{BINARY_SHA256}"
            store.write_bytes(BINARY_CONTENT.encode())
            store.chmod(0o555)
            legacy = bin_dir / f".charter-ac-{heads[0]}.sha256"
            legacy.write_text(BINARY_SHA256 + "\n")
            result = self.run_publish(env)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            # A HEAD-only pointer must never produce a hit.
            self.assertEqual(len(self.build_calls(docker_log)), 1)
            # The legacy file is historical residue: left untouched.
            self.assertEqual(legacy.read_text(), BINARY_SHA256 + "\n")
            pointer, _ = self.pointer_path(bin_dir, heads[0], trees[0])
            self.assertTrue(pointer.is_file())
            self.assertEqual((w / "out" / "charter-ac").read_bytes(), BINARY_CONTENT.encode())

    def test_ambiguous_build_identity_fails_closed(self):
        cases = [
            ("image-inspect-fails", {"FAKE_IMAGE_INSPECT_FAIL": "1"},
             "refusing unresolved build image identity"),
            ("image-id-empty", {"FAKE_IMAGE_ID": ""},
             "refusing unresolved build image identity"),
            ("go-env-empty", {"FAKE_GO_ENV_EMPTY": "1"},
             "refusing ambiguous build target platform"),
            ("image-ref-spaced", {"PP10_BUILD_IMAGE": "bad image"},
             "refusing ambiguous build image identity"),
            ("image-ref-dash", {"PP10_BUILD_IMAGE": "-evil"},
             "refusing ambiguous build image identity"),
            ("image-id-garbage", {"FAKE_IMAGE_ID": "sha256:nothex"},
             "refusing unresolved build image identity"),
            ("go-version-garbage", {"FAKE_GO_VERSION": "garbage"},
             "refusing unresolved Go toolchain version"),
            ("cgo-garbage", {"FAKE_CGO_ENABLED": "bogus"},
             "refusing ambiguous CGO setting"),
        ]
        for label, extra, message in cases:
            with self.subTest(kind=label), tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as temporary:
                root = Path(temporary)
                w = root / "attempt"
                docker_log = root / "docker.log"
                env, bin_dir, _ = self.publish_fixture(
                    root, w, docker_log, env_extra=extra)
                result = self.run_publish(env)
                self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                self.assertIn(message, result.stderr)
                self.assertEqual(self.build_calls(docker_log), [])
                self.assertFalse((w / "out" / "charter-ac").exists())
                self.assertEqual(
                    [p for p in bin_dir.iterdir() if p.name.startswith(".charter-ac-build-")], [])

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
            head = "0123456789abcdef0123456789abcdef01234567"
            tree = "c" * 40
            identity = canonical_identity(head, tree)
            build_id, canonical = build_id_for(identity)
            env = dict(os.environ)
            env.update(
                W=str(w), HEAD=head, TREE_OID=tree,
                BINARY_SHA256=BINARY_SHA256,
                BINARY_BYTES=str(len(BINARY_CONTENT.encode())),
                BINARY_STORE_PATH=str(store),
                LINK_MODE="copy",
                GOCACHE_DIR=str(root / "shared" / "gocache"),
                SHARED=str(root / "shared"),
                BUILD_ID=build_id,
                BUILD_IDENTITY_JSON=canonical,
            )
            result = self.run_bash(
                "set -euo pipefail\n" + snippet + '\nchmod 600 "$W/out/build-identity.json"\n', env)
            self.assertEqual(result.returncode, 0, result.stderr)
            receipt_path = w / "out" / "build-identity.json"
            self.assertEqual(receipt_path.stat().st_mode & 0o777, 0o600)
            receipt = json.loads(receipt_path.read_text())
            self.assertEqual(set(receipt), {
                "schema", "producer_sha", "tree_oid", "build_id", "build_inputs",
                "go_version", "build_image", "build_image_id", "target_goos",
                "target_goarch", "cgo_enabled", "binary_sha256", "binary_bytes",
                "binary_store_path", "attempt_materialization", "link_mode",
                "gocache_root", "shared_root", "build_cache",
            })
            self.assertEqual(receipt["schema"], "pp10-build-identity-v2")
            self.assertEqual(receipt["producer_sha"], head)
            self.assertEqual(receipt["tree_oid"], tree)
            self.assertEqual(receipt["build_id"], build_id)
            self.assertEqual(receipt["build_inputs"], identity)
            recomputed, _ = build_id_for(receipt["build_inputs"])
            self.assertEqual(recomputed, receipt["build_id"])
            self.assertEqual(receipt["go_version"], DEFAULT_GO_VERSION)
            self.assertEqual(receipt["build_image"], DEFAULT_BUILD_IMAGE)
            self.assertEqual(receipt["build_image_id"], DEFAULT_IMAGE_ID)
            self.assertEqual(receipt["target_goos"], "linux")
            self.assertEqual(receipt["target_goarch"], "amd64")
            self.assertEqual(receipt["cgo_enabled"], 0)
            self.assertEqual(receipt["binary_sha256"], BINARY_SHA256)
            self.assertIsInstance(receipt["binary_bytes"], int)
            self.assertEqual(receipt["binary_bytes"], len(BINARY_CONTENT.encode()))
            self.assertEqual(receipt["binary_store_path"], str(store))
            self.assertEqual(receipt["attempt_materialization"], "copy")
            self.assertEqual(receipt["link_mode"], "copy")
            self.assertEqual(receipt["gocache_root"], str(root / "shared" / "gocache"))
            self.assertEqual(receipt["shared_root"], str(root / "shared"))
            self.assertEqual(receipt["build_cache"], "shared-reference-not-copied")

    # ---- defect 3: mutation isolation -----------------------------------

    def test_attempt_mutation_cannot_corrupt_canonical_or_other_attempt(self):
        for label, fake_cp in [("filesystem-default", None),
                               ("simulated-reflink", FAKE_CP_REFLINK_OK)]:
            with self.subTest(kind=label), tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as temporary:
                root = Path(temporary)
                w1 = root / "attempt-1"
                env1, bin_dir, repo_info = self.publish_fixture(
                    root, w1, root / "docker-1.log", fake_cp=fake_cp)
                result1 = self.run_publish(env1)
                self.assertEqual(result1.returncode, 0, result1.stdout + result1.stderr)
                store = bin_dir / f"charter-ac-{BINARY_SHA256}"
                attempt1 = w1 / "out" / "charter-ac"
                # The attempt owner chmods +07xx and appends: with a hard
                # link this corrupts the canonical inode for everyone.
                attempt1.chmod(0o755)
                with open(attempt1, "ab") as handle:
                    handle.write(b"evil\n")
                attempt1.chmod(0o777)
                self.assertEqual(
                    hashlib.sha256(store.read_bytes()).hexdigest(), BINARY_SHA256)
                self.assertEqual(store.read_bytes(), BINARY_CONTENT.encode())
                self.assertEqual(store.stat().st_mode & 0o777, 0o555)
                # A second attempt still receives the pristine artifact.
                w2 = root / "attempt-2"
                env2, _, _ = self.publish_fixture(
                    root, w2, root / "docker-2.log", fake_cp=fake_cp, repo_info=repo_info)
                result2 = self.run_publish(env2)
                self.assertEqual(result2.returncode, 0, result2.stdout + result2.stderr)
                attempt2 = w2 / "out" / "charter-ac"
                self.assertEqual(attempt2.read_bytes(), BINARY_CONTENT.encode())
                self.assertEqual(
                    hashlib.sha256(store.read_bytes()).hexdigest(), BINARY_SHA256)

    # ---- defect 1: concurrency -------------------------------------------

    def test_cross_head_concurrent_builders_do_not_interfere(self):
        with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as temporary:
            root = Path(temporary)
            repo_info = self.make_repo(root)
            repo, heads, trees = repo_info
            specs = []
            for index, (head, content) in enumerate([
                    (heads[0], "binary-one\n"), (heads[1], "binary-two\n")]):
                w = root / f"attempt-{index}"
                log = root / f"docker-{index}.log"
                marker = root / f"ready-{index}"
                env, bin_dir, _ = self.publish_fixture(
                    root, w, log, head=head, repo_info=repo_info, env_extra={
                        "FAKE_BINARY_CONTENT": content,
                        "FAKE_BUILD_SLEEP": "4",
                        "FAKE_READY_MARKER": str(marker),
                    })
                specs.append((w, log, marker, env, content, head, trees[index]))
            procs = [
                subprocess.Popen(
                    ["bash", "-c", self.publish_script(), "shared-cache-test"],
                    env=spec[3], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                for spec in specs
            ]
            # Both builders are inside their builds (staging files live)
            # before either may publish: a cross-HEAD sweep would kill one.
            for spec in specs:
                self.assertTrue(self.wait_for_file(spec[2]), "builder never became ready")
            for proc in procs:
                self.assertIsNone(
                    proc.poll(), "a builder finished before the other entered its build")
            outcomes = [proc.communicate(timeout=30) for proc in procs]
            for (w, log, marker, env, content, head, tree), proc, (stdout, stderr) in zip(specs, procs, outcomes):
                self.assertEqual(proc.returncode, 0, stdout + stderr)
                digest = hashlib.sha256(content.encode()).hexdigest()
                attempt = w / "out" / "charter-ac"
                self.assertEqual(attempt.read_bytes(), content.encode())
                store = bin_dir / f"charter-ac-{digest}"
                self.assertEqual(store.read_bytes(), content.encode())
                pointer, _ = self.pointer_path(bin_dir, head, tree)
                self.assertEqual(pointer.read_text().strip(), digest)
            self.assertEqual(self.staging_dirs(bin_dir), [])
            inodes = {
                (specs[0][0] / "out" / "charter-ac").stat().st_ino,
                (specs[1][0] / "out" / "charter-ac").stat().st_ino,
            }
            self.assertEqual(len(inodes), 2)

    def test_same_identity_concurrent_publication_is_correct(self):
        with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as temporary:
            root = Path(temporary)
            repo_info = self.make_repo(root)
            repo, heads, trees = repo_info
            specs = []
            for index in (1, 2):
                w = root / f"attempt-{index}"
                log = root / f"docker-{index}.log"
                marker = root / f"ready-{index}"
                env, bin_dir, _ = self.publish_fixture(
                    root, w, log, head=heads[0], repo_info=repo_info, env_extra={
                        "FAKE_BUILD_SLEEP": "4",
                        "FAKE_READY_MARKER": str(marker),
                    })
                specs.append((w, log, marker, env))
            procs = [
                subprocess.Popen(
                    ["bash", "-c", self.publish_script(), "shared-cache-test"],
                    env=spec[3], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                for spec in specs
            ]
            for spec in specs:
                self.assertTrue(self.wait_for_file(spec[2]), "builder never became ready")
            outcomes = [proc.communicate(timeout=30) for proc in procs]
            for (w, log, marker, env), proc, (stdout, stderr) in zip(specs, procs, outcomes):
                self.assertEqual(proc.returncode, 0, stdout + stderr)
                self.assertEqual((w / "out" / "charter-ac").read_bytes(), BINARY_CONTENT.encode())
            # Both entered the build before either could publish.
            total_builds = sum(len(self.build_calls(spec[1])) for spec in specs)
            self.assertEqual(total_builds, 2)
            store = bin_dir / f"charter-ac-{BINARY_SHA256}"
            self.assertEqual(store.read_bytes(), BINARY_CONTENT.encode())
            pointer, _ = self.pointer_path(bin_dir, heads[0], trees[0])
            self.assertEqual(pointer.read_text().strip(), BINARY_SHA256)
            self.assertEqual(self.staging_dirs(bin_dir), [])
            inode_set = {
                store.stat().st_ino,
                (specs[0][0] / "out" / "charter-ac").stat().st_ino,
                (specs[1][0] / "out" / "charter-ac").stat().st_ino,
            }
            self.assertEqual(len(inode_set), 3)

    def test_interrupted_build_preserves_valid_object_and_residue(self):
        with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as temporary:
            root = Path(temporary)
            env, bin_dir, repo_info = self.publish_fixture(
                root, root / "attempt-1", root / "docker-1.log")
            repo, heads, trees = repo_info
            result = self.run_publish(env)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            store_a = bin_dir / f"charter-ac-{BINARY_SHA256}"
            pointer_a, _ = self.pointer_path(bin_dir, heads[0], trees[0])
            valid_bytes = store_a.read_bytes()
            valid_pointer = pointer_a.read_bytes()

            # A different identity (image B) is killed mid-build.
            interrupted_content = "interrupted-binary\n"
            interrupted_sha = hashlib.sha256(interrupted_content.encode()).hexdigest()
            marker = root / "ready-interrupted"
            env_b, _, _ = self.publish_fixture(
                root, root / "attempt-2", root / "docker-2.log",
                repo_info=repo_info, env_extra={
                    "FAKE_BINARY_CONTENT": interrupted_content,
                    "FAKE_IMAGE_ID": "sha256:" + "b" * 64,
                    "FAKE_BUILD_SLEEP": "30",
                    "FAKE_READY_MARKER": str(marker),
                })
            proc = subprocess.Popen(
                ["bash", "-c", self.publish_script(), "shared-cache-test"],
                env=env_b, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                start_new_session=True)
            try:
                self.assertTrue(self.wait_for_file(marker), "builder never became ready")
            finally:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.communicate(timeout=15)
            # The pre-existing valid object and pointer are untouched; no
            # half-published entry exists for the interrupted identity.
            self.assertEqual(store_a.read_bytes(), valid_bytes)
            self.assertEqual(pointer_a.read_bytes(), valid_pointer)
            pointer_b, _ = self.pointer_path(
                bin_dir, heads[0], trees[0], image_id="sha256:" + "b" * 64)
            self.assertFalse(pointer_b.exists())
            self.assertFalse((bin_dir / f"charter-ac-{interrupted_sha}").exists())
            # The killed builder's residue survives, attributable.
            residue = self.staging_dirs(bin_dir)
            self.assertEqual(len(residue), 1)
            self.assertEqual(
                (residue[0] / "charter-ac.build.tmp").read_bytes(),
                interrupted_content.encode())

            # Re-running identity B succeeds without sweeping the residue
            # or disturbing identity A's historical entry.
            w3 = root / "attempt-3"
            log3 = root / "docker-3.log"
            env3, _, _ = self.publish_fixture(
                root, w3, log3, repo_info=repo_info, env_extra={
                    "FAKE_BINARY_CONTENT": interrupted_content,
                    "FAKE_IMAGE_ID": "sha256:" + "b" * 64,
                })
            result3 = self.run_publish(env3)
            self.assertEqual(result3.returncode, 0, result3.stdout + result3.stderr)
            self.assertEqual(len(self.build_calls(log3)), 1)
            self.assertEqual(pointer_b.read_text().strip(), interrupted_sha)
            self.assertEqual(
                (bin_dir / f"charter-ac-{interrupted_sha}").read_bytes(),
                interrupted_content.encode())
            self.assertEqual((w3 / "out" / "charter-ac").read_bytes(), interrupted_content.encode())
            self.assertEqual(store_a.read_bytes(), valid_bytes)
            self.assertEqual(pointer_a.read_bytes(), valid_pointer)
            self.assertEqual(self.staging_dirs(bin_dir), residue)

    # ---- review findings: pinning, quarantine, lock, windows ----------

    def test_mutable_tag_retag_cannot_mix_identity(self):
        with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as temporary:
            root = Path(temporary)
            repo_info = self.make_repo(root)
            repo, heads, trees = repo_info
            id_a = "sha256:" + "a" * 64
            id_b = "sha256:" + "b" * 64
            w = root / "attempt"
            log = root / "docker.log"
            env, bin_dir, _ = self.publish_fixture(
                root, w, log, repo_info=repo_info, env_extra={
                    "FAKE_TAG_IMAGE_IDS": f"{id_a},{id_b}",
                    "FAKE_INSPECT_STATE": str(root / "inspect-state"),
                    "FAKE_BINARY_CONTENT_B": "retagged-binary\n",
                    "FAKE_GO_VERSION_B": "go version go1.25.0 linux/amd64",
                    "FAKE_GOOS_B": "windows",
                    "FAKE_GOARCH_B": "arm64",
                    "FAKE_CGO_ENABLED_B": "1",
                })
            result = self.run_publish(env)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            builds = self.build_calls(log)
            self.assertEqual(len(builds), 1)
            # The build ran against the pinned first-resolved image ID,
            # never the (since retagged) mutable reference.
            self.assertIn(id_a, builds[0])
            self.assertNotIn(id_b, builds[0])
            self.assertNotIn(DEFAULT_BUILD_IMAGE, builds[0])
            ref_inspects = [
                call for call in self.docker_calls(log)
                if call.startswith("image inspect") and DEFAULT_BUILD_IMAGE in call
            ]
            self.assertEqual(len(ref_inspects), 1)
            pointer, build_id = self.pointer_path(bin_dir, heads[0], trees[0])
            self.assertIn(f"BUILD_ID={build_id}", result.stdout)
            self.assertEqual(pointer.read_text().strip(), BINARY_SHA256)
            store = bin_dir / f"charter-ac-{BINARY_SHA256}"
            self.assertEqual(store.read_bytes(), BINARY_CONTENT.encode())
            self.assertEqual((w / "out" / "charter-ac").read_bytes(), BINARY_CONTENT.encode())

    def test_quarantine_never_overwrites_existing_corrupt_sample(self):
        with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as temporary:
            root = Path(temporary)
            env, bin_dir, repo_info = self.publish_fixture(
                root, root / "attempt-1", root / "docker-1.log")
            repo, heads, trees = repo_info
            pointer, _ = self.pointer_path(bin_dir, heads[0], trees[0])
            pointer.mkdir()
            (pointer / "nested-marker").write_text("x\n")
            previous = bin_dir / f"{pointer.name}.corrupt"
            previous.write_text("previous\n")
            result = self.run_publish(env)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertEqual(previous.read_text(), "previous\n")
            quarantined = [p for p in bin_dir.glob(f"{pointer.name}.corrupt-*") if p.is_dir()]
            self.assertEqual(len(quarantined), 1)
            self.assertEqual((quarantined[0] / "nested-marker").read_text(), "x\n")
            self.assertTrue(pointer.is_file())
            self.assertEqual(pointer.read_text().strip(), BINARY_SHA256)

        with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as temporary:
            root = Path(temporary)
            env, bin_dir, repo_info = self.publish_fixture(
                root, root / "attempt-1", root / "docker-1.log")
            result = self.run_publish(env)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            store = bin_dir / f"charter-ac-{BINARY_SHA256}"
            store.chmod(0o644)
            store.write_bytes(b"corrupt\n")
            previous = bin_dir / f"{store.name}.corrupt"
            previous.write_text("previous-obj\n")
            w2 = root / "attempt-2"
            env2, _, _ = self.publish_fixture(
                root, w2, root / "docker-2.log", repo_info=repo_info)
            result2 = self.run_publish(env2)
            self.assertEqual(result2.returncode, 0, result2.stdout + result2.stderr)
            self.assertEqual(previous.read_text(), "previous-obj\n")
            quarantined = list(bin_dir.glob(f"{store.name}.corrupt-*"))
            self.assertEqual(len(quarantined), 1)
            self.assertEqual(quarantined[0].read_bytes(), b"corrupt\n")
            self.assertEqual(store.read_bytes(), BINARY_CONTENT.encode())

    def test_symlinked_store_lock_fails_closed(self):
        with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as temporary:
            root = Path(temporary)
            w = root / "attempt"
            env, bin_dir, _ = self.publish_fixture(root, w, root / "docker.log")
            external = root / "lock-target"
            external.write_bytes(b"external\n")
            external.chmod(0o644)
            (bin_dir / ".charter-ac-store.lock").symlink_to(external)
            result = self.run_publish(env)
            self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
            self.assertIn("refusing non-regular charter-ac store lock", result.stderr)
            self.assertEqual(external.read_bytes(), b"external\n")
            self.assertEqual(external.stat().st_mode & 0o777, 0o644)
            self.assertFalse((w / "out" / "charter-ac").exists())

    def test_interrupted_between_object_and_pointer_rename(self):
        with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as temporary:
            root = Path(temporary)
            repo_info = self.make_repo(root)
            repo, heads, trees = repo_info
            bin_dir = root / "shared" / "bin"
            pointer, _ = self.pointer_path(bin_dir, heads[0], trees[0])
            marker = root / "mv-ready"
            env, bin_dir, _ = self.publish_fixture(
                root, root / "attempt-1", root / "docker-1.log",
                fake_mv=FAKE_MV_SLEEP_ON_POINTER, repo_info=repo_info,
                env_extra={"POINTER_DEST": str(pointer), "MV_MARKER": str(marker)})
            proc = subprocess.Popen(
                ["bash", "-c", self.publish_script(), "shared-cache-test"],
                env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                start_new_session=True)
            try:
                self.assertTrue(self.wait_for_file(marker), "pointer rename never reached")
            finally:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.communicate(timeout=15)
            # Object rename completed; pointer rename did not: canonical
            # object valid, no pointer naming anything, no attempt file.
            store = bin_dir / f"charter-ac-{BINARY_SHA256}"
            self.assertEqual(store.read_bytes(), BINARY_CONTENT.encode())
            self.assertFalse(pointer.exists())
            self.assertFalse((root / "attempt-1" / "out" / "charter-ac").exists())
            residue = self.staging_dirs(bin_dir)
            self.assertEqual(len(residue), 1)
            self.assertEqual(
                (residue[0] / "pointer.tmp").read_text().strip(), BINARY_SHA256)
            # Rerun recovers cleanly: existing valid object is reused for
            # publication (own build temp discarded), pointer installed.
            w2 = root / "attempt-2"
            log2 = root / "docker-2.log"
            env2, _, _ = self.publish_fixture(
                root, w2, log2, repo_info=repo_info)
            result2 = self.run_publish(env2)
            self.assertEqual(result2.returncode, 0, result2.stdout + result2.stderr)
            self.assertEqual(pointer.read_text().strip(), BINARY_SHA256)
            self.assertEqual(store.read_bytes(), BINARY_CONTENT.encode())
            self.assertEqual((w2 / "out" / "charter-ac").read_bytes(), BINARY_CONTENT.encode())

    def test_cleanup_trap_staging_removal_never_aborts_cleanup(self):
        block = segment('  # Remove only this invocation', '\n  for resource in "$GO"')
        script = (
            "set -euo pipefail\ncleanup_failed=0\n"
            + block
            + "\nprintf 'cleanup_failed=%s\\nreached=1\\n' \"$cleanup_failed\"\n"
        )
        for label, fake_rm in [("success", None), ("rm-fails", "#!/bin/sh\nexit 1\n")]:
            with self.subTest(kind=label), tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as temporary:
                root = Path(temporary)
                bin_dir = root / "bin"
                own = bin_dir / ".charter-ac-staging-own123"
                own.mkdir(parents=True)
                (own / "file").write_text("own\n")
                foreign = bin_dir / ".charter-ac-staging-foreign"
                foreign.mkdir()
                (foreign / "file").write_text("foreign\n")
                env = dict(os.environ)
                env.update(BIN_DIR=str(bin_dir), BUILD_STAGING_DIR=str(own))
                if fake_rm is not None:
                    fakebin = root / "fakebin"
                    fakebin.mkdir()
                    rm = fakebin / "rm"
                    rm.write_text(fake_rm)
                    rm.chmod(0o755)
                    env["PATH"] = f"{fakebin}:{os.environ['PATH']}"
                result = self.run_bash(script, env)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn("reached=1", result.stdout)
                self.assertEqual((foreign / "file").read_text(), "foreign\n")
                if fake_rm is None:
                    self.assertIn("cleanup_failed=0", result.stdout)
                    self.assertFalse(own.exists())
                else:
                    self.assertIn("cleanup_failed=1", result.stdout)
                    self.assertTrue(own.exists())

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
                self.assertIn("cleanup_failed=1", result.stdout)
                lines = (w / "out" / "cleanup-readback.txt").read_text().splitlines()
                self.assertEqual(lines, expected_lines)
                self.assertIn("retained_attempt_bytes_partial=1", lines)
                retained = [
                    line for line in lines
                    if re.fullmatch(r"retained_attempt_bytes=(\d+)", line)
                ]
                if label == "partial-value":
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
