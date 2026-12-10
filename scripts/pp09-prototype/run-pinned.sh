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
run_id=${PP09_PROTO_RUN_ID-$(date +%s%N)-$$-$RANDOM}
[[ $run_id =~ ^[a-zA-Z0-9][a-zA-Z0-9_.-]*$ ]] || { echo 'invalid PP09_PROTO_RUN_ID: use letters, digits, underscores, dots or hyphens, starting with a letter or digit' >&2; exit 1; }
owner_token=$(python3 -c 'import secrets; print(secrets.token_hex(32))')

mkdir -m700 "$out"
net=pp09pinned-net-$run_id
pg=pp09pinned-pg-$run_id
authd=pp09pinned-authd-$run_id
pg_volume=pp09pinned-pgdata-$run_id
# Ownership binding: run_id is caller-visible (caller-overridable) attribution
# only, not teardown ownership proof on its own. Planned resource names are
# derived from run_id (network pp09pinned-net-$run_id, pg container
# pp09pinned-pg-$run_id, authd container pp09pinned-authd-$run_id, PG volume
# pp09pinned-pgdata-$run_id), so two invocations forced to share
# PP09_PROTO_RUN_ID plan identical names and collide at precheck/creation.
# Every resource created by this invocation carries these labels plus this
# invocation's fresh, non-overridable owner_token, and teardown removes only
# an object whose exact ID was captured from this invocation's create call
# (or, when a signal interrupted that call before its ID was recorded, an
# object discovered by name whose labels prove it is this invocation's --
# matching run_id, launcher and owner_token). A same-run_id object from
# another invocation (different owner_token) is never adopted or removed.
# The owner_token is recorded in "$out/pg-volume.txt" before creation
# (after mkdir -m700 "$out" and after the trap is installed: trap first,
# then receipt). A pre-existing object of the same name is never adopted or
# removed; precheck below records any such object before creation starts.
# No sweep/prune or label-filter bulk removal is added.
launcher_label=charter-pp09proto-run-pinned.sh
net_id=; pg_id=; authd_id=; pg_volume_id=; pgimage=
net_attempted=no; pg_attempted=no; authd_attempted=no; pg_volume_attempted=no
net_preexisting=no; pg_preexisting=no; authd_preexisting=no; pg_volume_preexisting=no
cleanup_errors=none
authuid=4242
pgport=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')
pgpass=$(python3 -c 'import secrets; print(secrets.token_hex(24))')
# --- Ownership-bound inspect/teardown helpers ---------------------------------
# inspect_object <container|network|volume> <ref>: sets INSP_STATE
# (ok|absent|unknown), INSP_ID, INSP_RUN, INSP_LAUNCHER, INSP_OWNER. Only a
# daemon "no such object" style error counts as absent; any other failure
# (including an unreachable daemon) is unknown, never absent.
inspect_object() {
  local out rc fmt
  case $1 in
    container) fmt='{{.Id}} {{index .Config.Labels "run_id"}} {{index .Config.Labels "launcher"}} {{index .Config.Labels "owner_token"}}' ;;
    network) fmt='{{.Id}} {{index .Labels "run_id"}} {{index .Labels "launcher"}} {{index .Labels "owner_token"}}' ;;
    volume) fmt='{{.Name}} {{index .Labels "run_id"}} {{index .Labels "launcher"}} {{index .Labels "owner_token"}}' ;;
  esac
  rc=0; out=$(docker inspect --format "$fmt" "$2" 2>&1) || rc=$?
  INSP_STATE=unknown; INSP_ID=; INSP_RUN=; INSP_LAUNCHER=; INSP_OWNER=
  if (( rc == 0 )); then
    INSP_STATE=ok
    read -r INSP_ID INSP_RUN INSP_LAUNCHER INSP_OWNER <<<"$out" || true
  elif printf '%s' "$out" | grep -qiE 'no such|not found'; then
    INSP_STATE=absent
  fi
}
owned_labels() { [[ ${INSP_RUN:-} == "$run_id" && ${INSP_LAUNCHER:-} == "$launcher_label" && ${INSP_OWNER:-} == "$owner_token" ]]; }
add_cleanup_error() {
  if [[ $cleanup_errors == none ]]; then cleanup_errors=$1; else cleanup_errors="$cleanup_errors,$1"; fi
}
# verify_created <kind> <exact-id>: the object exists, has the captured ID and
# this invocation's ownership labels.
verify_created() {
  inspect_object "$1" "$2"
  [[ $INSP_STATE == ok && $INSP_ID == "$2" ]] && owned_labels
}
# teardown_resource: removes one container/network iff it is this invocation's.
# Inputs (globals): T_KEY T_KIND T_NAME T_CAPTURED T_ATTEMPTED T_PREEXISTING
# T_LOGFILE (optional). Outputs: T_STATUS T_COUNT T_RECEIPT_ID.
# T_COUNT is this invocation's own object count (0|1), or "unknown" when the
# daemon could not verify; a pre-existing or foreign object of the same name
# is reported via T_STATUS and never counted or touched.
teardown_resource() {
  T_STATUS=not_created; T_COUNT=0; T_RECEIPT_ID=none
  local resolved= state=
  if [[ $T_PREEXISTING == yes ]]; then
    T_STATUS=preexisting; return 0
  fi
  if [[ $T_ATTEMPTED != yes ]]; then
    inspect_object "$T_KIND" "$T_NAME"
    case $INSP_STATE in
      absent) T_STATUS=not_created ;;
      unknown) T_STATUS=unknown; T_COUNT=unknown; add_cleanup_error "${T_KEY}_inspect_unknown" ;;
      ok) T_STATUS=preexisting ;;
    esac
    return 0
  fi
  if [[ $T_CAPTURED =~ ^[0-9a-f]{64}$ ]]; then
    inspect_object "$T_KIND" "$T_CAPTURED"
    case $INSP_STATE in
      absent) state=already_absent ;;
      unknown) T_STATUS=unknown; T_COUNT=unknown; add_cleanup_error "${T_KEY}_inspect_unknown"; return 0 ;;
      ok)
        if [[ $INSP_ID == "$T_CAPTURED" ]] && owned_labels; then
          resolved=$T_CAPTURED
        else
          T_STATUS=unknown; T_COUNT=unknown; add_cleanup_error "${T_KEY}_label_mismatch"; return 0
        fi ;;
    esac
  else
    # Creation was issued but its ID was never recorded (e.g. a handled signal
    # interrupted the create call). Discover by name, but remove only the
    # exact ID of an object carrying this invocation's labels.
    inspect_object "$T_KIND" "$T_NAME"
    case $INSP_STATE in
      absent) state=already_absent ;;
      unknown) T_STATUS=unknown; T_COUNT=unknown; add_cleanup_error "${T_KEY}_inspect_unknown"; return 0 ;;
      ok)
        if owned_labels; then
          resolved=$INSP_ID
        else
          T_STATUS=not_owned; return 0
        fi ;;
    esac
  fi
  if [[ $state == already_absent ]]; then
    T_STATUS=absent
    if [[ $T_CAPTURED =~ ^[0-9a-f]{64}$ ]]; then T_RECEIPT_ID=$T_CAPTURED; fi
    return 0
  fi
  T_RECEIPT_ID=$resolved
  if [[ -n ${T_LOGFILE:-} ]]; then
    mkdir -p "$(dirname "$T_LOGFILE")" 2>/dev/null
    docker logs "$resolved" > "$T_LOGFILE" 2>&1 || add_cleanup_error "${T_KEY}_logs_failed"
  fi
  if [[ $T_KIND == container ]]; then
    docker rm -f "$resolved" >/dev/null 2>&1 || add_cleanup_error "${T_KEY}_rm_failed"
  else
    docker network rm "$resolved" >/dev/null 2>&1 || add_cleanup_error "${T_KEY}_rm_failed"
  fi
  inspect_object "$T_KIND" "$resolved"
  case $INSP_STATE in
    absent) T_STATUS=absent; T_COUNT=0 ;;
    unknown) T_STATUS=unknown; T_COUNT=unknown; add_cleanup_error "${T_KEY}_verify_unknown" ;;
    ok)
      if [[ $INSP_ID == "$resolved" ]] && owned_labels; then
        T_STATUS=present; T_COUNT=1; add_cleanup_error "${T_KEY}_still_present"
      else
        T_STATUS=not_owned; T_COUNT=0
      fi ;;
  esac
}
# teardown_volume: same ownership discipline for the PG volume, whose exact
# ID is its name as returned by inspect.
teardown_volume() {
  T_STATUS=not_created; T_COUNT=0; T_RECEIPT_ID=none
  if [[ $pg_volume_preexisting == yes ]]; then
    T_STATUS=preexisting; return 0
  fi
  if [[ $pg_volume_attempted != yes ]]; then
    inspect_object volume "$pg_volume"
    case $INSP_STATE in
      absent) T_STATUS=not_created ;;
      unknown) T_STATUS=unknown; T_COUNT=unknown; add_cleanup_error pg_volume_inspect_unknown ;;
      ok) T_STATUS=preexisting ;;
    esac
    return 0
  fi
  inspect_object volume "$pg_volume"
  case $INSP_STATE in
    absent) T_STATUS=absent; return 0 ;;
    unknown) T_STATUS=unknown; T_COUNT=unknown; add_cleanup_error pg_volume_inspect_unknown; return 0 ;;
    ok)
      if [[ $INSP_ID != "$pg_volume" ]] || ! owned_labels; then
        T_STATUS=not_owned; return 0
      fi ;;
  esac
  T_RECEIPT_ID=$INSP_ID
  docker volume rm "$INSP_ID" >/dev/null 2>&1 || add_cleanup_error pg_volume_rm_failed
  inspect_object volume "$pg_volume"
  case $INSP_STATE in
    absent) T_STATUS=absent; T_COUNT=0 ;;
    unknown) T_STATUS=unknown; T_COUNT=unknown; add_cleanup_error pg_volume_verify_unknown ;;
    ok) T_STATUS=present; T_COUNT=1; add_cleanup_error pg_volume_still_present ;;
  esac
}
cleanup() {
  rc=$?
  trap - EXIT INT TERM
  set +e
  if [[ -n ${pid:-} ]]; then
    kill "$pid" 2>/dev/null
    for ((i=0;i<30;i++)); do kill -0 "$pid" 2>/dev/null || break; sleep .2; done
    kill -KILL "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  fi
  rm -rf -- "$out/native/scratch"
  # Ownership-bound teardown in run.sh's order: authorityd first (its log is
  # captured by exact ID before removal), then PostgreSQL, then its volume,
  # then the network. Counts/IDs below are ownership-bound (0|1|unknown); a
  # pre-existing or foreign same-name object is never counted or removed.
  T_KEY=authd_container T_KIND=container T_NAME=$authd T_CAPTURED=$authd_id \
    T_ATTEMPTED=$authd_attempted T_PREEXISTING=$authd_preexisting \
    T_LOGFILE="$out/native/authorityd.log" teardown_resource
  authd_status=$T_STATUS; authd_count=$T_COUNT; authd_receipt_id=$T_RECEIPT_ID
  T_KEY=pg_container T_KIND=container T_NAME=$pg T_CAPTURED=$pg_id \
    T_ATTEMPTED=$pg_attempted T_PREEXISTING=$pg_preexisting \
    T_LOGFILE= teardown_resource
  pg_status=$T_STATUS; pg_count=$T_COUNT; pg_receipt_id=$T_RECEIPT_ID
  teardown_volume
  pg_volume_status=$T_STATUS; pg_volume_count=$T_COUNT; pg_volume_receipt_id=$T_RECEIPT_ID
  T_KEY=network T_KIND=network T_NAME=$net T_CAPTURED=$net_id \
    T_ATTEMPTED=$net_attempted T_PREEXISTING=$net_preexisting \
    T_LOGFILE= teardown_resource
  network_status=$T_STATUS; network_count=$T_COUNT; network_receipt_id=$T_RECEIPT_ID
  docker run --rm --user 0 --entrypoint rm -v "${authroot:-/nonexistent}:/a" "$pgimage" -rf /a >/dev/null 2>&1
  docker run --rm --user 0 --entrypoint chown -v "${authroot:-/nonexistent}:/a" "$pgimage" "$(id -u):$(id -g)" /a >/dev/null 2>&1
  rmdir -- "${authroot:-/nonexistent}" >/dev/null 2>&1
  listener=0; (exec 3<>/dev/tcp/127.0.0.1/7481) 2>/dev/null && listener=1
  scratch_absent=$(test ! -e "$out/native/scratch" && printf yes || printf no)
  authroot_absent=$(test ! -e "${authroot:-/nonexistent}" && printf yes || printf no)
  [[ $authroot_absent == yes ]] || add_cleanup_error authroot_not_removed
  case $pg_volume_status in
    absent|not_created) pg_volume_absent=yes ;;
    unknown) pg_volume_absent=unknown ;;
    *) pg_volume_absent=no ;;
  esac
  cleanup_state=clean
  if [[ $cleanup_errors != none ]]; then
    cleanup_state=failed
    if [[ $pg_status == unknown || $network_status == unknown || $authd_status == unknown || $pg_volume_status == unknown ]]; then
      cleanup_state=unknown
    fi
  fi
  printf 'pg_container=%s authd_container=%s listener7481=%s scratch_absent=%s authroot_absent=%s network=%s pg_volume=%s pg_volume_absent=%s run_id=%s pg_container_id=%s network_id=%s authd_container_id=%s pg_volume_id=%s pg_container_status=%s network_status=%s authd_container_status=%s pg_volume_status=%s cleanup=%s cleanup_errors=%s owner_token=%s\n' \
    "$pg_count" "$authd_count" "$listener" \
    "$scratch_absent" \
    "$authroot_absent" "$network_count" "$pg_volume" "$pg_volume_absent" "$run_id" \
    "$pg_receipt_id" "$network_receipt_id" "$authd_receipt_id" "$pg_volume_receipt_id" \
    "$pg_status" "$network_status" "$authd_status" "$pg_volume_status" \
    "$cleanup_state" "$cleanup_errors" "$owner_token" > "$out/cleanup.txt"
  if [[ $cleanup_state != clean ]]; then
    echo "cleanup: status=$cleanup_state errors=$cleanup_errors (original exit status $rc preserved)" >&2
  fi
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Attribution receipt, written before any creation (and before precheck): if
# this invocation is hard-killed, the leftover network/containers/volume are
# attributable from this file by run_id and exact planned names (and, once
# created, by their ownership labels). run_id is caller-visible attribution
# only; teardown ownership requires this invocation's fresh owner_token
# (+run_id/launcher), recorded here before creation. This is the hard-kill
# attribution path. Cleanup never deletes this file.
printf 'run_id=%s\nvolume=%s\nnetwork=%s\npg_container=%s\nauthd_container=%s\nlauncher=%s\nowner_token=%s\n' \
  "$run_id" "$pg_volume" "$net" "$pg" "$authd" "$launcher_label" "$owner_token" > "$out/pg-volume.txt"

# Pinned PostgreSQL 16.16 Alpine image (repository pin, image ID prefix).
pgimage=$(docker images --format '{{.ID}} {{.Repository}}:{{.Tag}}' | awk '$2=="postgres:16-alpine"{print $1}' | head -1)
[[ $pgimage == a3c40a6a77a9* ]] || { echo "pinned postgres:16-alpine image not found (got '$pgimage')" >&2; exit 1; }

# Precheck: refuse to start (creating nothing) if any planned name is already
# taken, whoever owns it. This fails closed on an uninspectable daemon and
# records pre-existing objects so teardown provably leaves them alone. A
# same-name object carrying this run's labels cannot exist yet: owner_token
# is freshly generated on every invocation even when run_id is forced equal,
# and a forced collision lands here.
precheck_failed=no
inspect_object network "$net"
case $INSP_STATE in
  ok) net_preexisting=yes; echo "refusing pre-existing network '$net' (run_id=$run_id): not owned by this invocation" >&2; precheck_failed=yes ;;
  unknown) echo "refusing network '$net': could not verify absence of a pre-existing network" >&2; precheck_failed=yes ;;
esac
inspect_object container "$pg"
case $INSP_STATE in
  ok) pg_preexisting=yes; echo "refusing pre-existing PostgreSQL container '$pg' (run_id=$run_id): not owned by this invocation" >&2; precheck_failed=yes ;;
  unknown) echo "refusing PostgreSQL container '$pg': could not verify absence of a pre-existing container" >&2; precheck_failed=yes ;;
esac
inspect_object container "$authd"
case $INSP_STATE in
  ok) authd_preexisting=yes; echo "refusing pre-existing authority container '$authd' (run_id=$run_id): not owned by this invocation" >&2; precheck_failed=yes ;;
  unknown) echo "refusing authority container '$authd': could not verify absence of a pre-existing container" >&2; precheck_failed=yes ;;
esac
inspect_object volume "$pg_volume"
case $INSP_STATE in
  ok) pg_volume_preexisting=yes; echo "refusing to use pre-existing PostgreSQL volume '$pg_volume' (run_id=$run_id)" >&2; precheck_failed=yes ;;
  unknown) echo "refusing PostgreSQL volume '$pg_volume': could not verify absence of a pre-existing volume" >&2; precheck_failed=yes ;;
esac
[[ $precheck_failed == no ]] || exit 1

# Extract the pinned toolchain (host-side; the host has no system Go).
mkdir -p "$out/goroot"
tar -C "$out/goroot" -xzf "$gotar"
go="$out/goroot/go/bin/go"
[[ -x "$go" ]] || { echo 'pinned toolchain extraction failed' >&2; exit 1; }

net_attempted=yes
net_id=$(docker network create --label "run_id=$run_id" --label "launcher=$launcher_label" --label "owner_token=$owner_token" "$net")
[[ $net_id =~ ^[0-9a-f]{64}$ ]] || { echo "network create did not return an exact network ID" >&2; exit 1; }
verify_created network "$net_id" || { echo "refusing network '$net': could not verify ownership labels for run_id=$run_id" >&2; exit 1; }

pg_volume_attempted=yes
docker volume create --label "run_id=$run_id" --label "launcher=$launcher_label" --label "owner_token=$owner_token" "$pg_volume" >/dev/null
inspect_object volume "$pg_volume"
if [[ $INSP_STATE != ok || $INSP_ID != "$pg_volume" ]] || ! owned_labels; then
  echo "refusing PostgreSQL volume '$pg_volume': could not verify run_id=$run_id" >&2
  exit 1
fi
pg_volume_id=$INSP_ID

# Pinned PostgreSQL on a disposable published loopback port, attached to
# this invocation's labelled network in addition to that published port
# (nothing else about connectivity changes: the host-side test process
# still connects via PP09_PROTO_PG_URL on 127.0.0.1). The explicitly named
# volume mounted at the data path prevents the pinned postgres image's
# VOLUME from creating a fresh anonymous volume.
pg_attempted=yes
pg_id=$(docker run -d --name "$pg" --network "$net" \
  --label "run_id=$run_id" --label "launcher=$launcher_label" --label "owner_token=$owner_token" \
  --mount "type=volume,source=$pg_volume,target=/var/lib/postgresql/data" \
  -e POSTGRES_USER=pp09proto -e POSTGRES_PASSWORD="$pgpass" -e POSTGRES_DB=postgres \
  -p 127.0.0.1:"$pgport":5432 "$pgimage" -c fsync=on)
[[ $pg_id =~ ^[0-9a-f]{64}$ ]] || { echo "PostgreSQL container create did not return an exact container ID" >&2; exit 1; }
verify_created container "$pg_id" || { echo "refusing PostgreSQL container '$pg': could not verify ownership labels for run_id=$run_id" >&2; exit 1; }
for i in $(seq 1 60); do
  if docker exec "$pg_id" pg_isready -U pp09proto -d postgres >/dev/null 2>&1; then break; fi
  sleep 1
done
docker exec "$pg_id" pg_isready -U pp09proto -d postgres >/dev/null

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
# The tmpfs at the PostgreSQL data path mirrors run.sh: the carrier never
# uses that path, and the mount prevents its postgres image VOLUME from
# creating an anonymous volume leaked by this invocation.
authd_attempted=yes
authd_id=$(docker run -d --name "$authd" --user "$authuid" \
  --label "run_id=$run_id" --label "launcher=$launcher_label" --label "owner_token=$owner_token" \
  --tmpfs /var/lib/postgresql/data:size=16m \
  -v "$authroot:$authroot" \
  -v "$out/authorityd:$out/authorityd:ro" \
  --entrypoint "$out/authorityd" "$pgimage" -root "$authroot")
[[ $authd_id =~ ^[0-9a-f]{64}$ ]] || { echo "authority container create did not return an exact container ID" >&2; exit 1; }
verify_created container "$authd_id" || { echo "refusing authority container '$authd': could not verify ownership labels for run_id=$run_id" >&2; exit 1; }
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
