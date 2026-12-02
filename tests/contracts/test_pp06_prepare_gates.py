"""PP06 preparation-gate correction pins (slice 4, correction rounds 2-3).

Round 2 held the gate to (a) verifying the Go toolchain bytes rather than
the version string, (b) running ``go mod verify`` offline, (c) extracting
only the pinned SeaweedFS member before verifying it, and (d) naming Docker
Engine 29.0 as the release defaulting fresh installs to the containerd
image store.

Round 3 found the remaining Go environment gap: neither the gate nor the
documented driver invocations bound ``GOROOT``, so an inherited ``GOROOT``
made Go select another toolchain's compiler directory (``pkg/tool``) and
standard library (``src``) while the gate byte-verified the installed tree
(observed with the pinned go1.24.7 and two disposable toolchain
directories); inherited ``GOPRIVATE``/``GONOPROXY`` routed module lookups
DIRECT to origin - past ``GOPROXY=off`` and the checksum database - when
module metadata was missing; and the runbook's zero-match ``grep -c`` check
aborted under ``set -e`` before the tampered-toolchain backup was restored.
These pure-Python, network-free pins hold the shipped script and runbook
to the corrected contract. The behavioral RED/GREEN evidence at the
reviewed head and at the corrected head (the silent GOROOT redirect, the
unverified tree's compiler invoked by the unchanged gate's build, the
observed direct git lookup under inherited private-module routing, the
aborted runbook restore) is retained by the operator with the round
evidence.
"""
import hashlib
import io
import re
import shlex
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "pp06-prepare.sh"
RUNBOOK = ROOT / "docs" / "pp06-fresh-host-qualification.md"

# The historical C09 drivers must stay byte-identical in PP06 rounds: the
# Go byte verification and the GOROOT binding are the PREPARATION gate's
# job, and changing the drivers would change the historical receipt
# contracts. Update these pins only in a round that is explicitly
# authorized to change the drivers.
HISTORICAL_DRIVERS = {
    "scripts/c09-pilot.sh": "cb416c7b3f91c5d42440b97d87c5a9487fcb0558adc66a7b543e2d5811a0f399",
    "scripts/c09-offline.sh": "67011f97f062209d169dafeae2f74b9e6fca58b14c70bb8fe3ee0f4f96584728",
    "scripts/c09-offline-cases.py": "1e2777c250288f419481ecae1321caba7f21932bf3800b94c20438ba6881943b",
}

WEED_SHA256 = "b0e48a0d0bd26d206cc4e96b3edcfebded8086b47d77f619b9a676f4f51abd36"

# A hostile caller environment carrying every override the Go environment
# must NOT inherit: an alternate GOROOT (which is what selects the compiler
# directory pkg/tool and the standard library src), a toolchain-switch
# request, a workspace, flags, and private-module routing that would send
# module lookups direct to origin.
HOSTILE_GO_ENV = {
    "GOROOT": "/inherited-goroot",
    "GOTOOLCHAIN": "go1.99.0",
    "GOWORK": "/tmp/inherited.work",
    "GOFLAGS": "-mod=mod",
    "GOPRIVATE": "*",
    "GONOPROXY": "*",
    "GONOSUMDB": "*",
    "GOINSECURE": "*",
    "GOPROXY": "direct",
    "GOSUMDB": "off",
}

GO_ENV_VARS = ("GOROOT", "GOTOOLCHAIN", "GOWORK", "GOFLAGS", "GOPRIVATE",
               "GONOPROXY", "GONOSUMDB", "GOINSECURE", "GOPROXY", "GOSUMDB")


def script_text():
    return SCRIPT.read_text()


class Pp06PrepareGates(unittest.TestCase):
    def test_historical_c09_drivers_are_byte_identical(self):
        for rel, digest in HISTORICAL_DRIVERS.items():
            with self.subTest(driver=rel):
                blob = (ROOT / rel).read_bytes()
                self.assertEqual(hashlib.sha256(blob).hexdigest(), digest,
                                 f"{rel} changed; PP06 rounds must not modify the "
                                 "historical C09 drivers or receipt contracts")

    def test_go_gate_verifies_distribution_bytes_before_any_invocation(self):
        text = script_text()
        # The pinned distribution archive is the root of trust (its digest is
        # the go.dev published value), and the whole installed tree — the
        # bin/go executable, the pkg/tool compiler toolchain and the src
        # standard-library inputs — is compared against a fresh extraction of
        # that archive with diff.
        self.assertIn('GO_TARBALL_URL=https://go.dev/dl/go1.24.7.linux-amd64.tar.gz', text)
        self.assertIn('go_dist=$tools/downloads/${GO_TARBALL_URL##*/}', text)
        self.assertIn('[[ $(sha256sum "$go_dist" | cut -d\' \' -f1) == "$GO_TARBALL_SHA256" ]]', text)
        self.assertIn('diff -r --no-dereference "$tmpdist/go" "$tools/go"', text)
        self.assertIn('say "go_tree_byte_verified=ok distribution=$GO_TARBALL_SHA256 files=$go_tree_files"', text)
        # Fail closed when the pinned archive (or the installed tree) is gone.
        self.assertIn('die "pinned Go distribution archive missing at $go_dist', text)
        self.assertIn('die "pinned go toolchain missing at $tools/go"', text)
        # Ordering: the byte comparison must run BEFORE the first go
        # invocation — an altered same-version executable is refused without
        # being executed (the version-string check stays, as defense in
        # depth and a receipt identity, but only after the byte gate).
        diff_index = text.index('diff -r --no-dereference "$tmpdist/go"')
        version_index = text.index('[[ $($go_bin version) == "$GO_VERSION_STRING" ]]')
        self.assertLess(diff_index, version_index,
                        "REVIEW DEFECT: the Go gate invoked go (version string) "
                        "before verifying the toolchain bytes")
        self.assertIn('[[ $($go_bin version) == "$GO_VERSION_STRING" ]]', text)

    def test_go_invocations_are_bound_to_the_byte_verified_goroot(self):
        text = script_text()
        # The binding: GOROOT points at the byte-verified tree, and no
        # workspace, tool or module-routing override is inherited.
        self.assertIn('export GOROOT="$tools/go"', text)
        self.assertIn('export GOTOOLCHAIN=local GOWORK=off GOFLAGS=', text)
        self.assertIn('export GOPRIVATE= GONOPROXY= GONOSUMDB= GOINSECURE=', text)
        # Ordering: the GOROOT binding must be exported after the byte gate
        # and BEFORE the first go invocation (the version-string check), so
        # an inherited alternate GOROOT can never redirect the compiler
        # directory or the standard library of any invocation below.
        diff_index = text.index('diff -r --no-dereference "$tmpdist/go"')
        goroot_index = text.index('export GOROOT="$tools/go"')
        version_index = text.index('[[ $($go_bin version) == "$GO_VERSION_STRING" ]]')
        self.assertLess(diff_index, goroot_index,
                        "REVIEW DEFECT: GOROOT is bound before the tree is "
                        "byte-verified")
        self.assertLess(goroot_index, version_index,
                        "REVIEW DEFECT: a go invocation runs before GOROOT is "
                        "bound to the byte-verified tree")
        # The gate writes the same binding for the documented driver
        # invocations (the historical C09 drivers stay unchanged and inherit
        # the caller's environment).
        self.assertIn('cat >"$tools/go-env.sh" <<GOENV', text)
        self.assertIn('\nGOENV\n', text)
        self.assertIn('say "go_env=bound_to_byte_verified_tree goroot=$GOROOT '
                      'gowork=off goflags_cleared=yes private_module_routing=cleared"', text)
        self.assertIn('say "go_env_file=$tools/go-env.sh '
                      '(source this for the documented driver invocations)"', text)
        # Behavioral: replay the shipped export block with a stub go that
        # records its effective environment. A hostile inherited Go
        # environment must not reach the invocation: the stub must see
        # GOROOT bound to the verified tree and every routing override
        # replaced with the controlled value.
        m = re.search(
            r'export GOROOT="\$tools/go"\n'
            r'export GOTOOLCHAIN=local GOWORK=off GOFLAGS=\n'
            r'export GOPRIVATE= GONOPROXY= GONOSUMDB= GOINSECURE=\n', text)
        self.assertIsNotNone(m,
                             "the shipped Go environment export block was not found")
        exports = m.group(0)
        mode = re.search(r'^  (export GOPROXY=off GOSUMDB=off)$', text, re.M)
        if mode is None:
            self.fail("the verify-only offline export line was not found")
        acq = re.search(
            r'^  (export GOPROXY=https://proxy\.golang\.org GOSUMDB=sum\.golang\.org)$',
            text, re.M)
        if acq is None:
            self.fail("the acquisition pinned-routing export line was not found")
        for verify_only, want_proxy, want_sumdb in (
                (True, "off", "off"),
                (False, "https://proxy.golang.org", "sum.golang.org")):
            with self.subTest(verify_only=verify_only):
                recorded = self._run_with_stub_go(
                    exports + (mode.group(1) if verify_only else acq.group(1)) + "\n")
                self.assertEqual(recorded["GOROOT"], self._stub_tools + "/go",
                                 "REVIEW DEFECT: an inherited GOROOT reaches the "
                                 "go invocation — the compiler directory and "
                                 "standard library would be redirected to the "
                                 "unverified tree")
                self.assertEqual(recorded["GOTOOLCHAIN"], "local")
                self.assertEqual(recorded["GOWORK"], "off")
                self.assertEqual(recorded["GOFLAGS"], "")
                self.assertEqual(recorded["GOPRIVATE"], "")
                self.assertEqual(recorded["GONOPROXY"], "")
                self.assertEqual(recorded["GONOSUMDB"], "")
                self.assertEqual(recorded["GOINSECURE"], "")
                self.assertEqual(recorded["GOPROXY"], want_proxy)
                self.assertEqual(recorded["GOSUMDB"], want_sumdb)

    def _run_with_stub_go(self, bash_prefix):
        """Run bash_prefix + a go invocation with a stub go binary that
        records its effective environment, under the hostile inherited
        environment, and return the recorded variables as a dict."""
        with tempfile.TemporaryDirectory() as work:
            tools = Path(work) / "tools"
            (tools / "go" / "bin").mkdir(parents=True)
            stub = tools / "go" / "bin" / "go"
            record = Path(work) / "recorded-env"
            fmt = "\\n".join(f"{v}=%s" for v in GO_ENV_VARS)
            args = " ".join(f'"${v}"' for v in GO_ENV_VARS)
            stub.write_text(
                f"#!/bin/sh\nprintf '{fmt}\\n' {args} > \"$PP06_RECORD\"\n"
                "exit 0\n")
            stub.chmod(0o755)
            env = {"PATH": "/usr/bin:/bin", "HOME": str(Path(work)),
                   "PP06_RECORD": str(record), **HOSTILE_GO_ENV}
            bash = (
                f"tools={shlex.quote(str(tools))}\n"
                f"go_bin={shlex.quote(str(stub))}\n"
                + bash_prefix
                + '"$go_bin" version\n')
            proc = subprocess.run(["bash", "-c", bash], env=env,
                                  capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self._stub_tools = str(tools)
            recorded = {}
            for line in record.read_text().splitlines():
                key, _, value = line.partition("=")
                recorded[key] = value
            return recorded

    def test_verify_only_is_network_free_for_go_operations(self):
        text = script_text()
        # Verify-only exports the offline environment before any Go
        # operation, and acquisition pins the documented routing instead of
        # inheriting it; direct module routing is disabled in BOTH modes.
        self.assertRegex(
            text,
            r'if \[\[ \$\{PP06_VERIFY_ONLY:-\} == 1 \]\]; then(?:\n[^\n]*){0,10}\n'
            r'  export GOPROXY=off GOSUMDB=off\n'
            r'  say "go_module_routing=offline[^\n]*"\n'
            r'else(?:\n[^\n]*){0,6}\n'
            r'  export GOPROXY=https://proxy\.golang\.org GOSUMDB=sum\.golang\.org\n'
            r'  say "go_module_routing=pinned_proxy[^\n]*"\nfi',
            "REVIEW DEFECT: verify-only/acquisition do not pin the offline "
            "and documented module routing")
        # go mod verify runs under the offline environment in EVERY mode (it
        # loads the module graph and would otherwise fetch missing .mod
        # files through GOPROXY); missing local metadata must fail closed
        # with no download attempt and no direct-to-origin lookup.
        self.assertIn(
            'GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local GOWORK=off '
            'GOPRIVATE= GONOPROXY= GONOSUMDB= GOINSECURE= "$go_bin" mod verify >/dev/null',
            text, "REVIEW DEFECT: go mod verify runs without the offline "
                  "environment with direct module routing disabled")
        self.assertIn('die "go mod verify failed offline', text)
        # The only networked Go operation is acquisition's go mod download,
        # guarded by the acquisition-only branch; the offline builds keep
        # their inline offline environment.
        self.assertIn('  "$go_bin" mod download || die "go mod download failed"', text)
        download_index = text.index('"$go_bin" mod download || die')
        verify_index = text.index('GOINSECURE= "$go_bin" mod verify')
        self.assertLess(download_index, verify_index)
        self.assertEqual(text.count('"$go_bin" mod download'), 1)
        for build_line in (
                'GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local GOWORK=off '
                'GOPRIVATE= GONOPROXY= GONOSUMDB= GOINSECURE= CGO_ENABLED=0 '
                '"$go_bin" build -o /dev/null ./cmd/charter',
                'GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local GOWORK=off '
                'GOPRIVATE= GONOPROXY= GONOSUMDB= GOINSECURE= CGO_ENABLED=0 '
                '"$go_bin" build -o /dev/null ./cmd/charter-export-unpack ./cmd/charter-verify'):
            self.assertIn(build_line, text)

    def test_offline_go_operations_disable_direct_module_routing(self):
        text = script_text()
        # Every offline invocation line clears the private-module routing
        # inline (defense in depth over the exported environment): an
        # inherited GOPRIVATE/GONOPROXY must not be able to send any module
        # direct to origin past GOPROXY=off when module metadata is missing.
        lines = text.splitlines()
        starts = [line for line in lines
                  if line.startswith('GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local '
                                     'GOWORK=off GOPRIVATE= GONOPROXY= GONOSUMDB= '
                                     'GOINSECURE= ')]
        self.assertGreaterEqual(
            len(starts), 3,
            "REVIEW DEFECT: fewer than three offline Go invocations carry "
            "the direct-routing-disabled environment")
        for line in starts:
            self.assertRegex(
                line, r'GOINSECURE= (CGO_ENABLED=0 )?"\$go_bin" (mod verify|build) ',
                f"REVIEW DEFECT: offline invocation does not disable direct "
                f"module routing: {line}")
        # Behavioral: replay the shipped mod-verify invocation (both lines,
        # including its || die continuation) with a stub go under the
        # hostile inherited environment. The invocation itself must hand go
        # the fail-closed routing: GOPROXY=off with the private-module
        # settings cleared — the combination that makes missing metadata
        # fail closed with no direct-to-origin lookup.
        idx = next(i for i, line in enumerate(lines)
                   if line.startswith('GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local '
                                      'GOWORK=off GOPRIVATE= GONOPROXY= GONOSUMDB= '
                                      'GOINSECURE= "$go_bin" mod verify'))
        invocation = lines[idx] + "\n" + lines[idx + 1] + "\n"
        with tempfile.TemporaryDirectory() as work:
            tools = Path(work) / "tools"
            (tools / "go" / "bin").mkdir(parents=True)
            stub = tools / "go" / "bin" / "go"
            record = Path(work) / "recorded-env"
            fmt = "\\n".join(f"{v}=%s" for v in GO_ENV_VARS)
            args = " ".join(f'"${v}"' for v in GO_ENV_VARS)
            stub.write_text(
                f"#!/bin/sh\nprintf '{fmt}\\n' {args} > \"$PP06_RECORD\"\n"
                "exit 0\n")
            stub.chmod(0o755)
            env = {"PATH": "/usr/bin:/bin", "HOME": str(Path(work)),
                   "PP06_RECORD": str(record), **HOSTILE_GO_ENV}
            bash = (
                f"tools={shlex.quote(str(tools))}\n"
                f"go_bin={shlex.quote(str(stub))}\n"
                'die(){ echo "die: $*" >&2; exit 1; }\n'
                + invocation)
            proc = subprocess.run(["bash", "-c", bash], env=env,
                                  capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            recorded = {}
            for line in record.read_text().splitlines():
                key, _, value = line.partition("=")
                recorded[key] = value
            self.assertEqual(recorded["GOPROXY"], "off",
                             "REVIEW DEFECT: the offline invocation does not "
                             "disable the module proxy")
            self.assertEqual(recorded["GOSUMDB"], "off")
            self.assertEqual(recorded["GOTOOLCHAIN"], "local")
            self.assertEqual(recorded["GOWORK"], "off")
            self.assertEqual(recorded["GOPRIVATE"], "",
                             "REVIEW DEFECT: inherited GOPRIVATE reaches the "
                             "offline go invocation and would trigger a "
                             "direct module lookup when metadata is missing")
            self.assertEqual(recorded["GONOPROXY"], "")
            self.assertEqual(recorded["GONOSUMDB"], "")
            self.assertEqual(recorded["GOINSECURE"], "")

    def test_seaweedfs_extraction_is_member_exact_and_gated_before_install(self):
        text = script_text()
        # Every extraction of the SeaweedFS archive names the exact expected
        # member: no unbounded whole-archive extraction.
        extractions = [line for line in text.splitlines()
                       if 'tar -xzf "$tools/downloads/seaweedfs' in line]
        self.assertTrue(extractions, "no SeaweedFS extraction found")
        for line in extractions:
            self.assertRegex(line, r'tar -xzf "\$tools/downloads/seaweedfs[^"]*" -C "\$tmp" weed(?:; then)?$',
                             f"REVIEW DEFECT: unbounded SeaweedFS extraction: {line}")
        # The member digest is verified BEFORE installation (cp), and the
        # member must be a regular file.
        digest_gate = text.index('[[ $(sha256sum "$tmp/weed" | cut -d\' \' -f1) == "$WEED_SHA256" ]]')
        install = text.index('cp "$tmp/weed" "$weed"')
        self.assertLess(digest_gate, install,
                        "REVIEW DEFECT: weed is installed before its digest is verified")
        self.assertIn('[[ -f $tmp/weed && ! -L $tmp/weed ]]', text)
        self.assertIn('die "seaweedfs member digest mismatch before installation', text)
        # Behavioral replay of the shipped extraction command against a
        # hostile archive: only the expected member is read or created, and
        # the extracted member's digest differs from the pin, so the gate
        # above refuses before anything is installed.
        pattern = re.search(
            r'tar -xzf "\$tools/downloads/seaweedfs-4\.55-linux_amd64\.tar\.gz" -C "\$tmp" weed',
            text)
        if pattern is None:
            self.fail("the shipped SeaweedFS extraction command was not found")
        shipped_command = pattern.group(0)
        with tempfile.TemporaryDirectory() as work:
            tools = Path(work) / "tools"
            (tools / "downloads").mkdir(parents=True)
            tmp = Path(work) / "tmp"
            tmp.mkdir()
            archive = tools / "downloads" / "seaweedfs-4.55-linux_amd64.tar.gz"
            buf = io.BytesIO()
            with tarfile.open(fileobj=buf, mode="w:gz") as tf:
                payload = b"tampered-weed-bytes"
                info = tarfile.TarInfo("weed")
                info.size = len(payload)
                info.mode = 0o755
                tf.addfile(info, io.BytesIO(payload))
                evil = tarfile.TarInfo("evil")
                evil.size = 5
                evil.mode = 0o644
                tf.addfile(evil, io.BytesIO(b"PWNED"))
            archive.write_bytes(buf.getvalue())
            proc = subprocess.run(
                ["bash", "-c",
                 f"tools={shlex.quote(str(tools))}; tmp={shlex.quote(str(tmp))}; {shipped_command}"],
                capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(sorted(p.name for p in tmp.iterdir()), ["weed"],
                             "REVIEW DEFECT: archive members other than the exact "
                             "expected member were extracted")
            extracted = hashlib.sha256((tmp / "weed").read_bytes()).hexdigest()
            self.assertNotEqual(extracted, WEED_SHA256,
                                 "hostile member unexpectedly matches the pin")

    def test_docker_containerd_default_claim_names_engine_29(self):
        script = script_text()
        runbook = RUNBOOK.read_text()
        for name, text in (("script", script), ("runbook", runbook)):
            self.assertIn("29.0", text,
                          f"REVIEW DEFECT: {name} does not name Docker Engine 29.0")
            self.assertIsNone(
                re.search(r"Docker\s*[≥>=]+\s*28\s+defaults", text),
                f"REVIEW DEFECT: {name} still claims Docker 28 defaults fresh "
                "installs to the containerd image store")
        # The actual store check is preserved (refuse closed on the
        # containerd store, exact remediation).
        self.assertIn("io.containerd.snapshotter.v1", script)
        self.assertIn("containerd-snapshotter", runbook)

    def test_runbook_documents_execution_path_dependency_on_byte_verification(self):
        runbook = RUNBOOK.read_text()
        self.assertIn("depends on the preparation gate's byte verification", runbook)
        # The documented Go negative control: the altered same-version
        # executable is refused at the preparation gate before invocation,
        # proven by the refused run recording no go_version receipt line.
        self.assertIn("go-negative-control-exit=$?", runbook)
        self.assertIn("grep -c '^go_version='", runbook)
        self.assertIn("byte-verified against the pinned distribution archive", runbook)
        self.assertIn("network-free", runbook)

    def test_runbook_binds_driver_invocations_to_the_verified_toolchain(self):
        runbook = RUNBOOK.read_text()
        # Step 1b: the documented path sources the gate-written controlled
        # Go environment before every driver invocation (the drivers stay
        # unchanged and inherit the caller's environment).
        self.assertIn('set -a; . "$HOME/pp06-tools/go-env.sh"; set +a', runbook)
        self.assertIn("$PP06_TOOLS/go-env.sh", runbook)
        source_index = runbook.index('set -a; . "$HOME/pp06-tools/go-env.sh"')
        pilot_index = runbook.index("scripts/c09-pilot.sh --probe-only \\")
        offline_index = runbook.index('scripts/c09-offline.sh "$F/')
        self.assertLess(source_index, pilot_index,
                        "REVIEW DEFECT: the documented probe invocation runs "
                        "before the Go environment is bound")
        self.assertLess(source_index, offline_index,
                        "REVIEW DEFECT: the documented disconnected-verifier "
                        "invocation runs before the Go environment is bound")

    def test_runbook_zero_match_grep_count_is_set_e_safe(self):
        runbook = RUNBOOK.read_text()
        # The documented zero-match check must not abort under set -e
        # before the backup is restored: grep -c exits 1 on a zero match.
        self.assertNotIn(
            "\ngrep -c '^go_version='", runbook,
            "REVIEW DEFECT: the runbook still runs a bare zero-match grep -c")
        block_re = re.compile(
            r"go_version_lines=\$\(grep -c '\^go_version=' "
            r"\"\$HOME/pp06-receipts-negative/pp06-prepare\.txt\" \|\| true\)\n"
            r"echo \"go-version-receipt-lines=\$go_version_lines\"[^\n]*\n"
            r"\[\[ \$go_version_lines -eq 0 \]\] \|\| \{[^\n]*\}\n"
            r"mv \"\$HOME/pp06-tools/go/bin/go\.negative-control-backup\" "
            r"\"\$HOME/pp06-tools/go/bin/go\"")
        m = block_re.search(runbook)
        if m is None:
            self.fail("the corrected set -e-safe zero-match grep block was not "
                      "found")
        block = m.group(0)
        # Behavioral: replay the shipped block under bash -ec exactly as
        # documented (set -e active). Zero matches (the expected refused-run
        # receipt) must exit 0 AND restore the backup; a nonzero count must
        # fail the assertion before the restore.
        for sub, receipt, want_rc in (
                ("zero-match", "PP06 PREPARE REFUSED: bytes\n", 0),
                ("nonzero", "go_version=go version go1.24.7 linux/amd64\n", 1)):
            with self.subTest(sub=sub), tempfile.TemporaryDirectory() as work:
                home = Path(work) / "home"
                receipts = home / "pp06-receipts-negative"
                receipts.mkdir(parents=True)
                (receipts / "pp06-prepare.txt").write_text(receipt)
                gobin = home / "pp06-tools" / "go" / "bin"
                gobin.mkdir(parents=True)
                (gobin / "go.negative-control-backup").write_bytes(b"restored")
                proc = subprocess.run(
                    ["bash", "-ec", "set -e\n" + block + "\n"],
                    env={"PATH": "/usr/bin:/bin", "HOME": str(home)},
                    capture_output=True, text=True)
                self.assertEqual(proc.returncode, want_rc,
                                 f"stdout={proc.stdout!r} stderr={proc.stderr!r}")
                if want_rc == 0:
                    self.assertIn("go-version-receipt-lines=0", proc.stdout)
                    self.assertTrue((gobin / "go").exists(),
                                    "REVIEW DEFECT: the zero-match expected "
                                    "result aborted before the backup was "
                                    "restored")
                    self.assertFalse((gobin / "go.negative-control-backup").exists())
                else:
                    self.assertIn("UNEXPECTED", proc.stderr)
                    self.assertTrue((gobin / "go.negative-control-backup").exists())
                    self.assertFalse((gobin / "go").exists())


if __name__ == "__main__":
    unittest.main()
