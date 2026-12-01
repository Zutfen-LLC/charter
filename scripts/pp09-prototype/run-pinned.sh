#!/usr/bin/env bash
# PP09 prototype — PINNED-TOOLCHAIN tagged validation lane (round-2 §8).
#
# The ordinary hosted CI does not compile or execute code behind the
# `pp09proto` build tag, so it cannot validate the prototype. This lane
# validates the tagged package using the EXACT repository-pinned Go
# toolchain (go.mod `go 1.24.7`, hash-verified against the official
# go.dev distribution checksum), against the pinned PostgreSQL image and
# the pinned native SeaweedFS binary, on disposable loopback components —
# bounded: tagged vet + compile + the tagged test suite.
#
# usage: run-pinned.sh <weed-binary> <go-toolchain-tarball> <absolute-new-private-output-dir>
# Run only on a disposable synthetic host. No customer records, no
# production credentials, no external model calls.
set -Eeuo pipefail
umask 077
[[ $# == 3 && $3 = /* && ! -e $3 ]]
weed=$(realpath "$1"); gotar=$(realpath "$2"); out=$(realpath -m "$3")
root=$(cd "$(dirname "$0")/../.." && pwd)
[[ -f "$root/go.mod" ]] || { echo "repository root not found at $root" >&2; exit 1; }
[[ $out != "$root"/* && $out != "$root" ]]

want_weed=b0e48a0d0bd26d206cc4e96b3edcfebded8086b47d77f619b9a676f4f51abd36
want_go=da18191ddb7db8a9339816f3e2b54bdded8047cdc2a5d67059478f8d1595c43f # official go.dev go1.24.7.linux-amd64
[[ $(sha256sum "$weed" | cut -d' ' -f1) == "$want_weed" ]] || { echo 'weed hash mismatch' >&2; exit 1; }
[[ $(sha256sum "$gotar" | cut -d' ' -f1) == "$want_go" ]] || { echo 'go toolchain hash mismatch (expected official go1.24.7.linux-amd64)' >&2; exit 1; }

# Pinned PostgreSQL 16.16 Alpine image (repository pin, image ID prefix).
pgimage=$(docker images --format '{{.ID}} {{.Repository}}:{{.Tag}}' | awk '$2=="postgres:16-alpine"{print $1}' | head -1)
[[ $pgimage == a3c40a6a77a9* ]] || { echo "pinned postgres:16-alpine image not found (got '$pgimage')" >&2; exit 1; }

mkdir -m700 "$out"
# Extract the pinned toolchain (host-side; the host has no system Go).
mkdir -p "$out/goroot"
tar -C "$out/goroot" -xzf "$gotar"
go="$out/goroot/go/bin/go"
[[ -x "$go" ]] || { echo 'pinned toolchain extraction failed' >&2; exit 1; }

pg=pp09pinned-pg$$
authd=pp09pinned-authd$$
authuid=4242
pgport=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')
pgpass=$(python3 -c 'import secrets; print(secrets.token_hex(24))')
cleanup() {
  rc=$?
  trap - EXIT
  set +e
  if [[ -n ${pid:-} ]]; then
    kill "$pid" 2>/dev/null
    for ((i=0;i<30;i++)); do kill -0 "$pid" 2>/dev/null || break; sleep .2; done
    kill -KILL "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  fi
  rm -rf -- "$out/native/scratch"
  docker logs "$authd" > "$out/native/authorityd.log" 2>&1
  docker rm -f "$authd" >/dev/null 2>&1
  docker rm -f "$pg" >/dev/null 2>&1
  docker run --rm --user 0 --entrypoint rm -v "${authroot:-/nonexistent}:/a" "$pgimage" -rf /a >/dev/null 2>&1
  docker run --rm --user 0 --entrypoint chown -v "${authroot:-/nonexistent}:/a" "$pgimage" "$(id -u):$(id -g)" /a >/dev/null 2>&1
  rmdir -- "${authroot:-/nonexistent}" >/dev/null 2>&1
  listener=0; (exec 3<>/dev/tcp/127.0.0.1/7481) 2>/dev/null && listener=1
  printf 'pg_container=%s authd_container=%s listener7481=%s scratch_absent=%s authroot_absent=%s\n' \
    "$(docker ps -a --format '{{.ID}} {{.Names}}' | grep -c "$pg" || true)" \
    "$(docker ps -a --format '{{.ID}} {{.Names}}' | grep -c "$authd" || true)" "$listener" \
    "$(test ! -e "$out/native/scratch" && printf yes || printf no)" \
    "$(test ! -e "${authroot:-/nonexistent}" && printf yes || printf no)" > "$out/cleanup.txt"
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Pinned PostgreSQL on a disposable published loopback port.
docker run -d --name "$pg" -e POSTGRES_USER=pp09proto -e POSTGRES_PASSWORD="$pgpass" -e POSTGRES_DB=postgres \
  -p 127.0.0.1:"$pgport":5432 "$pgimage" -c fsync=on >/dev/null
for i in $(seq 1 60); do
  if docker exec "$pg" pg_isready -U pp09proto -d postgres >/dev/null 2>&1; then break; fi
  sleep 1
done
docker exec "$pg" pg_isready -U pp09proto -d postgres >/dev/null

# Pinned native instance on host loopback (the host executes the pinned
# binary directly; the rollback lab's second instance is started by the
# test binary itself).
mkdir -p "$out/native/scratch" "$out/proto" "$out/gocache" "$out/gotmp"
read -r ADM_ACCESS ADM_SECRET RT_ACCESS RT_SECRET RC_ACCESS RC_SECRET < <(python3 - "$out/native/iam.json" <<'PY'
import json, secrets, sys
from pathlib import Path
bucket = 'arn:aws:s3:::charter-pp09proto-v2'
identities, values = [], []
for role in ('admin', 'runtime', 'records'):
    access, secret = role[:3] + secrets.token_hex(10), secrets.token_hex(32)
    values += [access, secret]
    identities.append(dict(name=role, credentials=[dict(accessKey=access, secretKey=secret)],
                           actions=['Admin'] if role == 'admin' else [], policyNames=[] if role == 'admin' else ['ProtoRuntime' if role == 'runtime' else 'ProtoRecords']))
runtime = {'Version': '2012-10-17', 'Statement': [
    {'Effect': 'Allow', 'Action': ['s3:GetBucketVersioning', 's3:GetBucketObjectLockConfiguration', 's3:ListBucketVersions'], 'Resource': [bucket]},
    {'Effect': 'Allow', 'Action': ['s3:PutObject', 's3:GetObjectVersion', 's3:GetObjectRetention'], 'Resource': [bucket + '/*']}]}
records = {'Version': '2012-10-17', 'Statement': runtime['Statement'] + [
    {'Effect': 'Allow', 'Action': ['s3:DeleteObject', 's3:DeleteObjectVersion', 's3:PutObjectRetention', 's3:GetObjectLegalHold', 's3:PutObjectLegalHold'], 'Resource': [bucket + '/*']}]}
Path(sys.argv[1]).write_text(json.dumps(dict(identities=identities, policies=[
    dict(name='ProtoRuntime', content=json.dumps(runtime)), dict(name='ProtoRecords', content=json.dumps(records))])))
print(*values)
PY
)
export PP09_PROTO_RT_ACCESS="$RT_ACCESS" PP09_PROTO_RT_SECRET="$RT_SECRET"
export PP09_PROTO_RC_ACCESS="$RC_ACCESS" PP09_PROTO_RC_SECRET="$RC_SECRET"
export PP09_PROTO_ADM_ACCESS="$ADM_ACCESS" PP09_PROTO_ADM_SECRET="$ADM_SECRET"
export PP09_PROTO_WEED_ENDPOINT=http://127.0.0.1:7481 PP09_PROTO_BUCKET=charter-pp09proto-v2
export PP09_PROTO_WEED_BIN="$weed"
export PP09_PROTO=disposable-loopback
export PP09_PROTO_OUT="$out/proto"
export PP09_PROTO_PG_URL="postgres://pp09proto:$pgpass@127.0.0.1:$pgport/postgres?sslmode=disable"
export PP09_PROTO_REPO_HEAD="$(git -C "$root" rev-parse HEAD)"
# Pinned-toolchain build environment (used by provisioning and the lane).
export GOCACHE="$out/gocache" GOMODCACHE=/home/zutfen/go/pkg/mod GOTMPDIR="$out/gotmp" GOPATH="$out/gopath" HOME="$out"

# Ports must be unoccupied on the host.
if (exec 3<>/dev/tcp/127.0.0.1/7481) 2>/dev/null; then echo "port 7481 occupied" >&2; exit 1; fi
if (exec 3<>/dev/tcp/127.0.0.1/7491) 2>/dev/null; then echo "port 7491 occupied" >&2; exit 1; fi

"$weed" mini -dir="$out/native/scratch/data" -ip=127.0.0.1 -ip.bind=127.0.0.1 \
  -master.telemetry=false -webdav=false -vector=false -admin.port.legacy=0 \
  -s3.port=7481 -s3.port.iceberg=0 -s3.port.lance=0 -s3.iam.config="$out/native/iam.json" \
  -s3.iam.readOnly=true -s3.iam.selfServiceRequiresGrant=true > "$out/native/server.log" 2>&1 &
pid=$!
ready=0
for ((i=0;i<240;i++)); do
  kill -0 "$pid" || break
  if grep -q "ready to use" "$out/native/server.log" 2>/dev/null; then ready=1; break; fi
  sleep .25
done
if (( ready == 0 )) && grep -q "ready to use" "$out/native/server.log" 2>/dev/null; then ready=1; fi
(( ready == 1 )) || { echo 'native instance not ready' >&2; exit 1; }

# Provision the fresh v2 namespace bucket (admin credential; versioning +
# Object Lock + 1-day default COMPLIANCE retention) with the pinned go.
(cd "$root" && "$go" run scripts/pp09-prototype/provision.go) > "$out/native/provision.log" 2>&1
grep -q "bucket ready" "$out/native/provision.log" || { echo 'bucket provisioning failed' >&2; cat "$out/native/provision.log" >&2; exit 1; }

# Round-3 §6 — the separated continuity authority, pinned-toolchain-built:
# the daemon is compiled as a static binary with the EXACT pinned
# toolchain, the authority root is owned by a DEDICATED synthetic identity
# in a traversable temporary location (one-time root-in-helper-container
# setup; the private output tree stays 0700), and the daemon runs in its
# own container as that identity. The RUNTIME boundary between the
# host-side test process's identity and the authority's identity is
# enforced by the OS.
(cd "$root" && CGO_ENABLED=0 "$go" build -tags pp09proto -o "$out/authorityd" ./internal/pp09proto/authorityd/) || { echo 'authorityd compile failed' >&2; exit 1; }
chmod 0755 "$out/authorityd"
authroot=$(mktemp -d /tmp/pp09pinned-auth.$$-XXXXXX)
chmod 0711 "$authroot"
docker run --rm --user 0 --entrypoint chown -v "$authroot:/a" "$pgimage" "$authuid:$authuid" /a
docker run -d --name "$authd" --user "$authuid" \
  -v "$authroot:$authroot" \
  -v "$out/authorityd:$out/authorityd:ro" \
  --entrypoint "$out/authorityd" "$pgimage" -root "$authroot" >/dev/null
authd_ready=0
for i in $(seq 1 40); do
  if [ -S "$authroot/control.sock" ]; then authd_ready=1; break; fi
  sleep 0.5
done
(( authd_ready == 1 )) || { echo 'separated authority daemon not serving' >&2; exit 1; }
export PP09_PROTO_AUTHD_ROOT="$authroot"

# Bounded pinned-toolchain tagged validation: vet + compile + test.
vet_rc=0; compile_rc=0; suite_rc=0
{
  echo "=== PINNED TOOLCHAIN ==="
  "$go" version
  "$go" env GOVERSION
  echo "repo_head=$PP09_PROTO_REPO_HEAD"
  echo "go_tarball_sha256=$want_go (official go.dev go1.24.7.linux-amd64)"
  echo "weed_sha256=$want_weed"
  echo "pg_image=$pgimage"
  echo "separated_authority_uid=$authuid"
  echo "=== TAGGED VET ==="
  (cd "$root" && "$go" vet -tags pp09proto ./internal/pp09proto/ ./internal/pp09proto/authorityd/) && echo VET_OK || vet_rc=$?
  echo "=== TAGGED COMPILE ==="
  (cd "$root" && "$go" test -tags pp09proto -c -o "$out/prototype-pinned.test" ./internal/pp09proto) && echo COMPILE_OK || compile_rc=$?
  echo "=== TAGGED TEST SUITE (pinned toolchain) ==="
  if (( compile_rc == 0 )); then
    (cd "$root" && PP09_PROTO=disposable-loopback "$out/prototype-pinned.test" -test.v -test.timeout=1500s ${PP09_PROTO_TEST_FILTER:+-test.run "$PP09_PROTO_TEST_FILTER"}) || suite_rc=$?
  else
    echo "skipped: compile failed"
  fi
  echo "=== VET_EXIT=$vet_rc COMPILE_EXIT=$compile_rc SUITE_EXIT=$suite_rc ==="
} > "$out/pinned-lane.log" 2>&1
rc=$(( vet_rc != 0 ? vet_rc : (compile_rc != 0 ? compile_rc : suite_rc) ))
rm -f -- "$out/prototype-pinned.test"
{ printf 'go_pin=go1.24.7 (sha256 %s, official go.dev checksum)\nweed_sha256=%s\npg_image=%s\ngo_mod_pin=%s\nrepo_head=%s\n' \
    "$want_go" "$want_weed" "$pgimage" "$(grep '^go ' "$root/go.mod" | awk '{print $2}')" "$PP09_PROTO_REPO_HEAD"; } > "$out/pins.txt"
exit $rc
