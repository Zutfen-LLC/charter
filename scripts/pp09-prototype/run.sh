#!/usr/bin/env bash
# PP09 bounded decision-scoped architecture prototype: host-side disposable
# runner. Starts a disposable pinned PostgreSQL container, compiles the
# tagged prototype test binary and the separated-authority daemon
# (round-3 §6) in the Go toolchain container, provisions the separated
# authority root under a DEDICATED synthetic identity, runs the authority
# daemon container, and executes the container-side test runner
# (scripts/pp09-prototype/run-inner.sh) in the Go toolchain container with
# the repository, the pinned native binary and a private output directory
# mounted.
#
# usage: run.sh <weed-binary> <absolute-new-private-output-dir>
# Run only on a disposable synthetic host. No customer records, no
# production credentials, no external model calls.
set -Eeuo pipefail
umask 077
[[ $# == 2 && $2 = /* && ! -e $2 ]]
weed=$(realpath "$1"); out=$(realpath -m "$2")
root=$(cd "$(dirname "$0")/../.." && pwd)
[[ -f "$root/go.mod" ]] || { echo "repository root not found at $root" >&2; exit 1; }
[[ $out != "$root"/* && $out != "$root" ]]
want=b0e48a0d0bd26d206cc4e96b3edcfebded8086b47d77f619b9a676f4f51abd36
[[ $(sha256sum "$weed" | cut -d' ' -f1) == "$want" ]] || { echo 'weed hash mismatch' >&2; exit 1; }
run_id=${PP09_PROTO_RUN_ID-$(date +%s%N)-$$-$RANDOM}
[[ $run_id =~ ^[a-zA-Z0-9][a-zA-Z0-9_.-]*$ ]] || { echo 'invalid PP09_PROTO_RUN_ID: use letters, digits, underscores, dots or hyphens, starting with a letter or digit' >&2; exit 1; }
owner_token=$(python3 -c 'import secrets; print(secrets.token_hex(32))')

# Pinned PostgreSQL 16.16 Alpine image (repository pin, image ID prefix).
pgimage=$(docker images --format '{{.ID}} {{.Repository}}:{{.Tag}}' | awk '$2=="postgres:16-alpine"{print $1}' | head -1)
[[ $pgimage == a3c40a6a77a9* ]] || { echo "pinned postgres:16-alpine image not found (got '$pgimage')" >&2; exit 1; }

# Pinned Go toolchain image (local toolchain is newer than the go.mod pin;
# the hosted exact-head CI run is the authoritative toolchain result).
[[ -n $(docker images --format '{{.ID}}' golang:1.26-bookworm) ]] || docker pull golang:1.26-bookworm

# The dedicated synthetic identity for the separated continuity authority
# (round-3 §6): a synthetic uid owning the authority's key and journal
# files. The ordinary-domain test process (the mounting user) is denied by
# the OS on every direct file access; the boundary is enforced, not
# conventional. No production custody infrastructure: a disposable uid on
# disposable synthetic topology.
authuid=4242

# The run directory keeps 0700 (fully private). The separated authority
# root lives in a traversable temporary location instead (the authority
# container runs as a different synthetic identity and cannot traverse the
# mounting identity's private home tree).
mkdir -m700 "$out"
authroot=$(mktemp -d /tmp/charter-pp09proto-auth.XXXXXX)
chmod 0711 "$authroot"
net=charter-pp09proto
pg=charter-pp09proto-pg
authd=charter-pp09proto-authd
pg_volume=charter-pp09proto-pg-"$run_id"
# Ownership binding: run_id is caller-visible (caller-overridable) attribution
# only, not teardown ownership proof on its own. Every resource created by
# this invocation carries these labels plus this invocation's fresh,
# non-overridable owner_token, and teardown removes only an object whose exact
# ID was captured from this invocation's create call (or, when a signal
# interrupted that call before its ID was recorded, an object discovered by
# name whose labels prove it is this invocation's -- matching run_id, launcher
# and owner_token). A same-run_id object from another invocation (different
# owner_token) is never adopted or removed. The owner_token is recorded in
# "$out/pg-volume.txt" before creation. A pre-existing object of the same name
# is never adopted or removed; precheck below records any such object before
# creation starts.
launcher_label=charter-pp09proto-run.sh
net_id=; pg_id=; authd_id=; pg_volume_id=
net_attempted=no; pg_attempted=no; authd_attempted=no; pg_volume_attempted=no
net_preexisting=no; pg_preexisting=no; authd_preexisting=no; pg_volume_preexisting=no
cleanup_errors=none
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
  # Teardown order: authorityd first (its log is captured by exact ID before
  # removal), then PostgreSQL, then its volume, then the network.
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
  # Remove the separated authority root: contents as root (the dedicated
  # identity's files), ownership back to the mounting user, then the
  # (empty) directory itself. $authroot is this invocation's own mktemp
  # directory, created before the trap was installed.
  docker run --rm --user 0 --entrypoint rm -v "$authroot:/a" "$pgimage" -rf /a >/dev/null 2>&1
  docker run --rm --user 0 --entrypoint chown -v "$authroot:/a" "$pgimage" "$(id -u):$(id -g)" /a >/dev/null 2>&1
  rmdir -- "$authroot" >/dev/null 2>&1
  authroot_absent=$(test ! -e "$authroot" && printf yes || printf no)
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
  printf 'pg_container=%s network=%s authd_container=%s authroot_absent=%s pg_volume=%s pg_volume_absent=%s run_id=%s pg_container_id=%s network_id=%s authd_container_id=%s pg_volume_id=%s pg_container_status=%s network_status=%s authd_container_status=%s pg_volume_status=%s cleanup=%s cleanup_errors=%s owner_token=%s\n' \
    "$pg_count" "$network_count" "$authd_count" \
    "$authroot_absent" "$pg_volume" "$pg_volume_absent" "$run_id" \
    "$pg_receipt_id" "$network_receipt_id" "$authd_receipt_id" "$pg_volume_receipt_id" \
    "$pg_status" "$network_status" "$authd_status" "$pg_volume_status" \
    "$cleanup_state" "$cleanup_errors" "$owner_token" > "$out/container-cleanup.txt"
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
# only; this invocation's fresh owner_token is recorded here before creation
# and, together with run_id/launcher, is required for teardown ownership.
# Cleanup never deletes this file.
printf 'run_id=%s\nvolume=%s\nnetwork=%s\npg_container=%s\nauthd_container=%s\nlauncher=%s\nowner_token=%s\n' \
  "$run_id" "$pg_volume" "$net" "$pg" "$authd" "$launcher_label" "$owner_token" > "$out/pg-volume.txt"

# Precheck: refuse to start (creating nothing) if any planned name is already
# taken, whoever owns it. This fails closed on an uninspectable daemon and
# records pre-existing objects so teardown provably leaves them alone. A
# same-name object carrying this run's labels cannot exist yet: run_id is
# freshly generated unless forced, and a forced collision lands here.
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

pg_attempted=yes
pg_id=$(docker run -d --name "$pg" --network "$net" --network-alias "$pg" \
  --label "run_id=$run_id" --label "launcher=$launcher_label" --label "owner_token=$owner_token" \
  --mount "type=volume,source=$pg_volume,target=/var/lib/postgresql/data" \
  -e POSTGRES_USER=pp09proto -e POSTGRES_PASSWORD="$pgpass" -e POSTGRES_DB=postgres \
  "$pgimage" -c fsync=on)
[[ $pg_id =~ ^[0-9a-f]{64}$ ]] || { echo "PostgreSQL container create did not return an exact container ID" >&2; exit 1; }
verify_created container "$pg_id" || { echo "refusing PostgreSQL container '$pg': could not verify ownership labels for run_id=$run_id" >&2; exit 1; }
for i in $(seq 1 60); do
  if docker exec "$pg_id" pg_isready -U pp09proto -d postgres >/dev/null 2>&1; then break; fi
  sleep 1
done
docker exec "$pg_id" pg_isready -U pp09proto -d postgres >/dev/null

# Phase 1 — compile (the tagged test binary and the separated-authority
# daemon) inside the Go toolchain container as the mounting user.
docker run --rm --network "$net" --user "$(id -u):$(id -g)" \
  -v "$root:/src:ro" \
  -v "$weed:/opt/weed/weed:ro" \
  -v "$out:/out" \
  -v /home/zutfen/go/pkg/mod:/gomod:ro \
  -w /src \
  -e GOCACHE=/out/gocache -e GOMODCACHE=/gomod -e GOTMPDIR=/out/gotmp \
  -e GOPATH=/out/gopath -e HOME=/out/home \
  -e PP09_PROTO_REPO_HEAD="$(git -C "$root" rev-parse HEAD)" \
  golang:1.26-bookworm bash scripts/pp09-prototype/run-inner.sh compile

# Round-3 §6 — provision the separated authority root (owned by the
# dedicated synthetic identity; one-time root-in-helper-container setup)
# in a traversable temporary location, and start the authority daemon
# container as that identity with the root mounted at its own absolute
# path. The RUNTIME boundary between the test process's identity and the
# authority's identity is enforced by the OS.
docker run --rm --user 0 --entrypoint chown -v "$authroot:/a" "$pgimage" "$authuid:$authuid" /a
authd_attempted=yes
authd_id=$(docker run -d --name "$authd" --user "$authuid" \
  --label "run_id=$run_id" --label "launcher=$launcher_label" --label "owner_token=$owner_token" \
  --tmpfs /var/lib/postgresql/data:size=16m \
  -v "$authroot:$authroot" \
  -v "$out/authorityd:$out/authorityd:ro" \
  --entrypoint "$out/authorityd" "$pgimage" -root "$authroot")
[[ $authd_id =~ ^[0-9a-f]{64}$ ]] || { echo "authority container create did not return an exact container ID" >&2; exit 1; }
verify_created container "$authd_id" || { echo "refusing authority container '$authd': could not verify ownership labels for run_id=$run_id" >&2; exit 1; }
for i in $(seq 1 40); do
  if [ -S "$authroot/control.sock" ]; then break; fi
  sleep 0.5
done
[ -S "$authroot/control.sock" ] || { echo 'separated authority daemon not serving' >&2; exit 1; }

# Phase 2 — run the tagged test suite. The authority root is mounted at
# the same absolute path so the sockets the daemon hands out are valid in
# the test process's view.
docker run --rm --network "$net" --user "$(id -u):$(id -g)" \
  -v "$root:/src:ro" \
  -v "$weed:/opt/weed/weed:ro" \
  -v "$out:/out" \
  -v "$authroot:$authroot" \
  -v /home/zutfen/go/pkg/mod:/gomod:ro \
  -w /src \
  -e GOCACHE=/out/gocache -e GOMODCACHE=/gomod -e GOTMPDIR=/out/gotmp \
  -e GOPATH=/out/gopath -e HOME=/out/home \
  -e PP09_PROTO_PG_URL="postgres://pp09proto:$pgpass@$pg:5432/postgres?sslmode=disable" \
  -e PP09_PROTO_REPO_HEAD="$(git -C "$root" rev-parse HEAD)" \
  -e PP09_PROTO_TEST_FILTER="${PP09_PROTO_TEST_FILTER:-}" \
  -e PP09_PROTO_AUTHD_ROOT="$authroot" \
  -e PP09_DEBUG="${PP09_DEBUG:-}" \
  golang:1.26-bookworm bash scripts/pp09-prototype/run-inner.sh run
rc=$?
{ go_pinned=$(grep '^go ' "$root/go.mod" | awk '{print $2}'); printf 'weed_sha256=%s\npg_image=%s\ngo_mod_pin=%s\nlocal_toolchain=golang:1.26-bookworm (hosted CI is authoritative)\nseparated_authority_uid=%s\n' "$want" "$pgimage" "$go_pinned" "$authuid"; } > "$out/pins.txt"
exit $rc
