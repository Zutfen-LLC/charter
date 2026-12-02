#!/usr/bin/env bash
# PP06 slice 4: fresh-host input acquisition and verification.
#
# This is the NETWORKED preparation phase only. It downloads, pins and verifies
# every input the supported probe and disconnected verifier need, and writes a
# receipt recording each identity. It never runs the pilot or the verifier:
# keep acquisition (this script) separate from execution (scripts/c09-pilot.sh
# --probe-only and scripts/c09-offline.sh, both offline by construction).
#
# Every pin is fail-closed: a digest or image-ID mismatch aborts before the
# corresponding input is used. There is no fallback, no re-download with a
# different source, and no silent pull: the pilot and offline verifier run with
# --pull=never and GOPROXY=off and refuse anything this gate did not verify.
# The installed Go toolchain is verified byte-for-byte against the pinned
# distribution archive before any Go command runs, and every Go invocation
# is then bound to that verified tree: GOROOT points at it, and no
# workspace, tool or module-routing override (GOWORK, GOFLAGS, GOPROXY,
# GOSUMDB, GOPRIVATE, GONOPROXY, GONOSUMDB, GOINSECURE, GOTOOLCHAIN) is
# inherited from the caller's environment or saved Go configuration.
#
# Usage (from a clean checkout of the exact candidate commit):
#   PP06_TOOLS=/abs/tools PP06_RECEIPTS=/abs/receipts \
#     scripts/pp06-prepare.sh            # acquire + verify
#   ... PP06_VERIFY_ONLY=1 ...           # re-verify present inputs; network-free
set -Eeuo pipefail
umask 077

GO_TARBALL_URL=https://go.dev/dl/go1.24.7.linux-amd64.tar.gz
GO_TARBALL_SHA256=da18191ddb7db8a9339816f3e2b54bdded8047cdc2a5d67059478f8d1595c43f
GO_VERSION_STRING='go version go1.24.7 linux/amd64'
toolchain_profile=${PP06_TOOLCHAIN_PROFILE-historical-c09}
case "$toolchain_profile" in
  historical-c09) ;;
  current-main)
    GO_TARBALL_URL=https://go.dev/dl/go1.27.4.linux-amd64.tar.gz
    GO_TARBALL_SHA256=7226736c2339719cda28fbf3a54d71aa63bcefe376e98cef00034268dab24840
    GO_VERSION_STRING='go version go1.27.4 linux/amd64'
    ;;
  *) echo 'PP06 PREPARE REFUSED: unknown toolchain profile' >&2; exit 64 ;;
esac
WEED_URL=https://github.com/seaweedfs/seaweedfs/releases/download/4.55/linux_amd64.tar.gz
WEED_SHA256=b0e48a0d0bd26d206cc4e96b3edcfebded8086b47d77f619b9a676f4f51abd36
WEED_RELEASE_ID='seaweedfs/seaweedfs tag 4.55 (commit a98c9e27185cf1003eca095761a39973c60734db)'
# The pinned image IDs are the historical C09 runner identities; they are
# re-acquired by digest pull, never rebuilt. Docker cannot pull an image ID, so
# the recipe pins the registry digests recorded by the historical runs and the
# resulting local image ID is verified against the historical pin byte-for-byte.
PG_IMAGE_REF=postgres@sha256:f2f98726820d0342055351c6e9d36e705f5bfffb3dd53ff556325114b08afb6d
PG_IMAGE_ID=sha256:a3c40a6a77a9a545ed6d766860c45f82ab8bc254148266e56c4139f91beec635
RUNNER_IMAGE_REF=golang@sha256:4ebd099cae89439fff17af404a9c724079d439b4d92178819318735312ee9eb3
RUNNER_IMAGE_ID=sha256:700238531223c52ae1d664d7568dd343614e8cc9752a11520123519c636f85a8

repo=$(git rev-parse --show-toplevel)
tools=${PP06_TOOLS:?set PP06_TOOLS to a new absolute tools directory}
receipts=${PP06_RECEIPTS:?set PP06_RECEIPTS to a new absolute receipts directory}
mkdir -p "$tools" "$receipts"
log="$receipts/pp06-prepare.txt"
: >"$log"
say(){ printf '%s\n' "$*" | tee -a "$log"; }
die(){ printf 'PP06 PREPARE REFUSED: %s\n' "$*" | tee -a "$log" >&2; exit 1; }

head=$(git -C "$repo" rev-parse HEAD)
dirty=$(git -C "$repo" status --porcelain=v1 --untracked-files=all)
[[ -z $dirty ]] || die "run from a clean checkout (dirty tree)"
say "started=$(date -u +%FT%TZ) host=$(hostname) repo_head=$head"

for cmd in docker git curl sha256sum python3 openssl tar flock; do
  command -v "$cmd" >/dev/null 2>&1 || die "missing host prerequisite: $cmd"
done
say "host_prerequisites=ok docker=$(docker --version | head -1) python3=$(python3 --version 2>&1)"

image_present(){ docker image inspect "$1" >/dev/null 2>&1; }
record_image_prestate(){
  local name=$1 id=$2
  if image_present "$id"; then say "$name image_present_before=yes"; else say "$name image_present_before=no"; fi
}
verify_image(){
  local name=$1 ref=$2 want=$3
  local got
  got=$(docker image inspect "$ref" --format '{{.Id}}' 2>/dev/null) || die "$name image $ref not present locally after pull"
  [[ $got == "$want" ]] || die "$name image ID mismatch: pulled $got, pinned $want"
  say "$name image_id_verified=$got ref=$ref"
}

# --- Go toolchain (byte-verified against the pinned distribution) ---------
go_bin=$tools/go/bin/go
go_dist=$tools/downloads/${GO_TARBALL_URL##*/}
say "toolchain_profile=$toolchain_profile"
if [[ ${PP06_VERIFY_ONLY:-} != 1 ]]; then
  mkdir -p "$tools/downloads"
  say "go_tarball_url=$GO_TARBALL_URL"
  curl -fsSL --retry 3 -o "$go_dist" "$GO_TARBALL_URL" || die "go tarball download failed"
  [[ $(sha256sum "$go_dist" | cut -d' ' -f1) == "$GO_TARBALL_SHA256" ]] \
    || die "go tarball digest mismatch (expected the go.dev published checksum)"
  say "go_tarball_sha256=$GO_TARBALL_SHA256 verified=go.dev-published"
  rm -rf "$tools/go"
  tar -xzf "$go_dist" -C "$tools" || die "go tarball extraction failed"
fi
# Byte gate: the installed toolchain must equal the pinned distribution
# archive byte-for-byte BEFORE any Go command is invoked, so an altered
# same-version executable is refused here and never executed (a version
# string proves nothing about the bytes). The root of trust is the pinned
# archive itself - its digest is the go.dev published value; nothing is
# generated from the installed tree being checked. The comparison covers
# the whole distribution tree: the go executable, the compiler toolchain
# under pkg/tool, and the standard-library sources under src that the
# build compiles. Keep the pinned archive in $PP06_TOOLS/downloads;
# verify-only fails closed if it is gone (re-run acquisition instead).
[[ -f $go_dist ]] || die "pinned Go distribution archive missing at $go_dist (re-run acquisition: unset PP06_VERIFY_ONLY)"
[[ $(sha256sum "$go_dist" | cut -d' ' -f1) == "$GO_TARBALL_SHA256" ]] \
  || die "pinned Go distribution archive digest mismatch (expected the go.dev published checksum)"
[[ -d $tools/go ]] || die "pinned go toolchain missing at $tools/go"
tmpdist=$(mktemp -d)
tar -xzf "$go_dist" -C "$tmpdist" || { rm -rf "$tmpdist"; die "pinned Go distribution archive extraction failed"; }
go_tree_files=$(cd "$tmpdist/go" && find . -type f | wc -l)
if ! diff -r --no-dereference "$tmpdist/go" "$tools/go" >"$receipts/go-tree-diff.txt" 2>&1; then
  rm -rf "$tmpdist"
  sed -n '1,40p' "$receipts/go-tree-diff.txt" | tee -a "$log" >&2 || true
  die "installed Go toolchain does not match the pinned distribution bytes (files=$go_tree_files; diff in $receipts/go-tree-diff.txt)"
fi
rm -rf "$tmpdist"
say "go_tree_byte_verified=ok distribution=$GO_TARBALL_SHA256 files=$go_tree_files"
[[ -x $go_bin ]] || die "pinned go toolchain missing at $go_bin"
# Bind every Go invocation in this script to the byte-verified tree: an
# inherited GOROOT would otherwise redirect the compiler directory
# (pkg/tool) and the standard-library sources (src) to a different,
# unverified toolchain while this gate verifies this one (observed with the
# pinned go1.24.7 and two disposable toolchain directories: the unchanged
# gate verified one tree while Go selected the other tree's compiler). The
# remaining exports replace every workspace, tool and module-routing
# override with controlled values: inherited GOPRIVATE/GONOPROXY/GONOSUMDB/
# GOINSECURE would route module lookups DIRECT to origin - bypassing both
# GOPROXY=off and the checksum database (observed: git ls-remote against
# github.com under GOPROXY=off when module metadata is missing); inherited
# GOWORK/GOFLAGS would let a caller's workspace or flags redirect the
# build; inherited GOTOOLCHAIN would download another toolchain.
# Empty overrides fall back to saved Go settings unless GOENV is off.
export GOENV=off
export GOROOT="$tools/go"
export GOTOOLCHAIN=local GOWORK=off GOFLAGS=
export GOPRIVATE= GONOPROXY= GONOSUMDB= GOINSECURE=
if [[ ${PP06_VERIFY_ONLY:-} == 1 ]]; then
  # Verify-only is network-free for every Go operation: any missing local
  # input (module metadata included) fails immediately and locally, with no
  # download attempt and no fallback. go mod verify loads the module graph
  # and would otherwise fetch missing .mod files through GOPROXY. Direct
  # module routing is disabled as well: with the routing overrides cleared,
  # inherited private-module settings cannot send any module direct to
  # origin past the offline environment.
  export GOPROXY=off GOSUMDB=off
  say "go_module_routing=offline proxies=off checksum_db=off direct_module_routing=disabled toolchain_downloads=disabled"
else
  # Acquisition keeps the documented module routing, pinned rather than
  # inherited: every fetch goes through the documented module proxy and is
  # verified against the checksum database, with no direct-to-origin
  # fallback for any module.
  export GOPROXY=https://proxy.golang.org GOSUMDB=sum.golang.org
  say "go_module_routing=pinned_proxy GOPROXY=https://proxy.golang.org GOSUMDB=sum.golang.org direct_module_routing=disabled"
fi
# The same binding for the documented driver invocations: the historical
# C09 drivers stay unchanged and inherit the caller's environment, so the
# gate writes the controlled environment next to the verified tree for the
# runbook's driver steps to source.
cat >"$tools/go-env.sh" <<GOENV
# Generated by scripts/pp06-prepare.sh: bind Go invocations to the
# byte-verified toolchain. Source this before the documented driver
# invocations (set -a; . go-env.sh; set +a): the historical C09 drivers
# (scripts/c09-pilot.sh, scripts/c09-offline.sh) are unchanged and inherit
# the caller's environment, so this is how their Go invocations are bound
# to the verified tree. The drivers set their own GOPROXY=off GOSUMDB=off
# GOTOOLCHAIN=local.
export GOENV=off
export GOROOT="$tools/go"
export GOTOOLCHAIN=local
export GOWORK=off
export GOFLAGS=
export GOPRIVATE= GONOPROXY= GONOSUMDB= GOINSECURE=
GOENV
say "go_env=bound_to_byte_verified_tree goroot=$GOROOT gowork=off goflags_cleared=yes private_module_routing=cleared"
say "go_env_file=$tools/go-env.sh (source this for the documented driver invocations)"
[[ $($go_bin version) == "$GO_VERSION_STRING" ]] || die "go version mismatch: $($go_bin version)"
say "go_version=$($go_bin version)"

# --- SeaweedFS storage binary --------------------------------------------
weed=$tools/weed
if [[ ${PP06_VERIFY_ONLY:-} != 1 ]]; then
  say "weed_url=$WEED_URL"
  say "weed_release=$WEED_RELEASE_ID"
  curl -fsSL --retry 3 -o "$tools/downloads/seaweedfs-4.55-linux_amd64.tar.gz" "$WEED_URL" || die "seaweedfs tarball download failed"
  say "weed_tarball_sha256=$(sha256sum "$tools/downloads/seaweedfs-4.55-linux_amd64.tar.gz" | cut -d' ' -f1) informational_only"
  # Upstream publishes no archive digest, so the enforced identity is the
  # pinned MEMBER digest. Extraction is member-exact: only the expected
  # member "weed" is extracted into a controlled temporary directory, and
  # its digest is verified BEFORE installation - no other archive entry is
  # read or created, and nothing reaches the tools directory until the
  # member bytes match the pin.
  tmp=$(mktemp -d)
  if ! tar -xzf "$tools/downloads/seaweedfs-4.55-linux_amd64.tar.gz" -C "$tmp" weed; then
    rm -rf "$tmp"; die "seaweedfs tarball did not contain the exact expected member: weed"
  fi
  [[ -f $tmp/weed && ! -L $tmp/weed ]] || { rm -rf "$tmp"; die "seaweedfs member weed is not a regular file"; }
  [[ $(sha256sum "$tmp/weed" | cut -d' ' -f1) == "$WEED_SHA256" ]] \
    || { rm -rf "$tmp"; die "seaweedfs member digest mismatch before installation (expected the pinned weed SHA-256 $WEED_SHA256)"; }
  cp "$tmp/weed" "$weed"
  rm -rf "$tmp"
  say "weed_member=weed-only digest_verified_before_install=yes"
fi
[[ -x $weed ]] || die "pinned weed binary missing at $weed"
[[ $(sha256sum "$weed" | cut -d' ' -f1) == "$WEED_SHA256" ]] || die "weed digest mismatch"
say "weed_sha256=$WEED_SHA256"

# --- Docker images (historical C09 identities, digest-pinned) -------------
# The historical C09 pins are classic-store image IDs (config digests). Docker
# Engine 29.0 and later defaults fresh installs to the containerd image store
# (fresh 28.x installs still use the classic store), where those IDs are
# unaddressable, so the classic store is a documented host prerequisite;
# refuse closed instead of silently re-identifying the images.
if docker info --format '{{json .DriverStatus}}' 2>/dev/null | grep -q 'io.containerd.snapshotter.v1'; then
  die "Docker is using the containerd image store, which cannot address the historical C09 image IDs. Configure the classic image store (/etc/docker/daemon.json: {\"features\":{\"containerd-snapshotter\":false}}), restart Docker, and re-run (see docs/pp06-fresh-host-qualification.md)"
fi
say "docker_image_store=classic driver=$(docker info --format '{{.Driver}}')"
record_image_prestate postgres "$PG_IMAGE_ID"
record_image_prestate runner "$RUNNER_IMAGE_ID"
if [[ ${PP06_VERIFY_ONLY:-} != 1 ]]; then
  docker image pull "$PG_IMAGE_REF" >/dev/null || die "postgres digest pull failed: $PG_IMAGE_REF"
  docker image pull "$RUNNER_IMAGE_REF" >/dev/null || die "runner digest pull failed: $RUNNER_IMAGE_REF"
fi
verify_image postgres "$PG_IMAGE_REF" "$PG_IMAGE_ID"
verify_image runner "$RUNNER_IMAGE_REF" "$RUNNER_IMAGE_ID"

# --- Go module cache (networked acquisition only; verification is offline) -
cd "$repo"
if [[ ${PP06_VERIFY_ONLY:-} != 1 ]]; then
  "$go_bin" mod download || die "go mod download failed"
fi
# Every verification Go operation runs under the offline environment with
# direct module routing disabled: go mod verify loads the module graph, so
# missing local metadata must fail here - module lookup disabled, private
# routing cleared - instead of fetching through GOPROXY or going direct to
# origin through inherited private-module settings. (GOROOT, GOTOOLCHAIN,
# GOWORK and the module-routing overrides are exported at the byte gate;
# the inline values repeat them as defense in depth so each invocation
# line stays self-describing.)
GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local GOWORK=off GOPRIVATE= GONOPROXY= GONOSUMDB= GOINSECURE= "$go_bin" mod verify >/dev/null \
  || die "go mod verify failed offline (module cache incomplete: missing inputs fail closed without downloads)"
say "module_cache=$("$go_bin" env GOMODCACHE) go_mod_verify=ok GOPROXY=off"
GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local GOWORK=off GOPRIVATE= GONOPROXY= GONOSUMDB= GOINSECURE= CGO_ENABLED=0 "$go_bin" build -o /dev/null ./cmd/charter \
  || die "offline build of ./cmd/charter failed (module cache incomplete)"
GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local GOWORK=off GOPRIVATE= GONOPROXY= GONOSUMDB= GOINSECURE= CGO_ENABLED=0 "$go_bin" build -o /dev/null ./cmd/charter-export-unpack ./cmd/charter-verify \
  || die "offline build of verifier commands failed (module cache incomplete)"
say "offline_build=ok GOPROXY=off"

# --- Synthetic offline fixture set ----------------------------------------
python3 "$repo/scripts/pp06-offline-fixture-gen.py" --check \
  || die "committed offline fixtures drifted from the deterministic recipe"
python3 - "$repo/fixtures/pp06-offline" <<'PY' || die "fixture digest mismatch against identity.json"
import hashlib, json, sys
from pathlib import Path
root = Path(sys.argv[1])
identity = json.loads((root / "identity.json").read_text())
for name, digest in sorted(identity["files"].items()):
    blob = (root / name).read_bytes()
    got = "sha256:" + hashlib.sha256(blob).hexdigest()
    if got != digest:
        raise SystemExit(f"fixture {name}: {got} != pinned {digest}")
print("fixture_files_verified=%d fixture_version=%s" % (len(identity["files"]), identity["fixture_version"]))
PY
say "offline_fixtures=verified fixture_version=$(python3 -c "import json;print(json.load(open('$repo/fixtures/pp06-offline/identity.json'))['fixture_version'])")"

say "finished=$(date -u +%FT%TZ) result=PREPARED"
say "tools: PP06_TOOLS=$tools (go at $go_bin, weed at $weed)"
say "execution remains offline: c09-pilot.sh uses --pull=never and GOPROXY=off; c09-offline.sh runs its verifier with --network none"
