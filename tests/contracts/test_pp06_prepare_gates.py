"""PP06 preparation-gate correction pins (slice 4, correction round 2).

The review found the preparation gate (a) trusted the Go version string, so
an altered same-version executable passed, (b) ran ``go mod verify`` without
the offline environment, so verify-only consulted the network when module
metadata was missing (``go mod verify`` loads the module graph and fetches
``.mod`` files through GOPROXY), (c) extracted the whole SeaweedFS archive
and installed the binary before verifying it, and (d) mis-stated the Docker
release that defaults fresh installs to the containerd image store (29.0,
not 28). These pure-Python, network-free pins hold the shipped script and
runbook to the corrected contract. The behavioral RED/GREEN evidence at the
reviewed head and at the corrected head (tampered same-version ``go``
executable accepted then refused before invocation, observed module-graph
requests, hostile SeaweedFS archive) is retained by the operator with the
round evidence.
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
# Go byte verification is the PREPARATION gate's job, and changing the
# drivers would change the historical receipt contracts. Update these pins
# only in a round that is explicitly authorized to change the drivers.
HISTORICAL_DRIVERS = {
    "scripts/c09-pilot.sh": "cb416c7b3f91c5d42440b97d87c5a9487fcb0558adc66a7b543e2d5811a0f399",
    "scripts/c09-offline.sh": "67011f97f062209d169dafeae2f74b9e6fca58b14c70bb8fe3ee0f4f96584728",
    "scripts/c09-offline-cases.py": "1e2777c250288f419481ecae1321caba7f21932bf3800b94c20438ba6881943b",
}

WEED_SHA256 = "b0e48a0d0bd26d206cc4e96b3edcfebded8086b47d77f619b9a676f4f51abd36"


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
        self.assertIn('go_dist=$tools/downloads/go1.24.7.linux-amd64.tar.gz', text)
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

    def test_verify_only_is_network_free_for_go_operations(self):
        text = script_text()
        # Verify-only exports the offline environment before any Go operation.
        self.assertRegex(
            text,
            r'if \[\[ \$\{PP06_VERIFY_ONLY:-\} == 1 \]\]; then(?:\n[^\n]*){0,8}\n'
            r'  export GOPROXY=off GOSUMDB=off\nfi',
            "REVIEW DEFECT: verify-only does not export GOPROXY=off GOSUMDB=off")
        # go mod verify runs under the offline environment in EVERY mode (it
        # loads the module graph and would otherwise fetch missing .mod
        # files through GOPROXY); missing local metadata must fail closed
        # with no download attempt.
        self.assertIn(
            'GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local "$go_bin" mod verify >/dev/null',
            text, "REVIEW DEFECT: go mod verify runs without GOPROXY=off")
        self.assertIn('die "go mod verify failed offline', text)
        # The only networked Go operation is acquisition's go mod download,
        # guarded by the acquisition-only branch; the offline builds keep
        # their inline offline environment.
        self.assertIn('  "$go_bin" mod download || die "go mod download failed"', text)
        download_index = text.index('"$go_bin" mod download || die')
        verify_index = text.index('GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local "$go_bin" mod verify')
        self.assertLess(download_index, verify_index)
        self.assertEqual(text.count('"$go_bin" mod download'), 1)
        for build_line in ('GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local CGO_ENABLED=0 "$go_bin" build -o /dev/null ./cmd/charter',
                           'GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local CGO_ENABLED=0 "$go_bin" build -o /dev/null ./cmd/charter-export-unpack ./cmd/charter-verify'):
            self.assertIn(build_line, text)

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


if __name__ == "__main__":
    unittest.main()
