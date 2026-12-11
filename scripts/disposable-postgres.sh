#!/usr/bin/env bash
# Supported disposable PostgreSQL launcher for external
# CHARTER_TEST_DATABASE_URL fixtures (Charter issue #85).
#
# This replaces the ad-hoc pattern that leaked one anonymous Docker volume
# per round: starting a named postgres container with no mount for
# /var/lib/postgresql/data and later removing it by name with docker rm -f
# without -v. Docker creates an anonymous volume for the postgres image's
# declared data volume, and a name-only container removal strands it.
#
# Scope: this protects only workloads using this launcher; arbitrary external docker commands are NOT protected by repository code. Another
# shell that improvises its own docker run / docker rm commands gets no
# protection from this file, from the state file, or from the receipt.
#
# Usage:
#   scripts/disposable-postgres.sh start <state-dir>
#   scripts/disposable-postgres.sh stop <state-dir>
#   scripts/disposable-postgres.sh run <state-dir> -- <workload...>
#   scripts/disposable-postgres.sh dsn <state-dir>
#
# start: creates a run-owned network, a named volume mounted at
# /var/lib/postgresql/data, and a labelled PostgreSQL container publishing
# an ephemeral loopback port, waits until ready, updates the 0600 state
# file with exact IDs and the DSN, and prints only state paths (never the
# password or DSN). On any failure (daemon unavailable, planned-name
# collision, image absent locally, create/readiness failure) it fails
# closed with a nonzero exit, creating nothing further and tearing down
# only objects this invocation provably owns; pre-existing objects are
# left untouched. Exit status 0 means the database is ready for use.
#
# stop: loads the state file, removes only this run's container, volume
# and network (exact IDs, label-verified; volume only when its created
# flag is set in the state file and its labels match), verifies each by
# exact inspect, and writes cleanup-receipt.txt. It is idempotent-safe:
# already-absent owned objects are success. Exit is 0 iff
# cleanup_status=ok, otherwise 1. If the daemon cannot answer, the
# receipt records cleanup_status=unknown (never absent), the exit is
# nonzero, and the state file is retained so stop can be retried.
#
# run: starts as above, reads the DSN back from the state file, exports
# it as CHARTER_TEST_DATABASE_URL for the workload only (never printed),
# runs the workload, then tears down exactly as stop does. The workload
# exit status is preserved, with these documented exceptions:
#   - INT/TERM received before the workload starts: teardown, exit
#     130/143 respectively.
#   - INT/TERM received while the workload runs: the signal is forwarded
#     to the workload process group, teardown follows; the exit is the
#     workload status if it reports a nonzero one, otherwise 130/143 (a
#     signalled run is never reported as success). With set -m the
#     workload is a process-group leader (pgid == pid), so forwarding
#     targets the negative pid (the whole group, including a shell's
#     foreground child) only after verifying via /proc/<pid>/stat
#     field 5 that pgrp == pid when /proc exists; if that check cannot
#     be made or fails, forwarding falls back to the plain pid.
#   - Cleanup failure: recorded distinctly in cleanup-receipt.txt and on
#     stderr. If the (possibly signal-normalised) workload exit is 0 and
#     cleanup failed or is unknown, run exits 1; if the workload exit is
#     already nonzero it is preserved unchanged and cleanup failure is
#     visible only in the receipt/stderr, never masking the workload.
#   SIGINT precondition (start and run modes): handling works only
#   when the launcher starts with SIGINT not ignored — e.g. from an
#   interactive shell, a job-control shell, or a supervisor that
#   resets the disposition. A launcher started as a
#   background job from a non-interactive shell without job control
#   inherits SIGINT as ignored, and
#   bash cannot trap a signal ignored on entry, so the INT trap never
#   fires (in run mode the workload then runs to natural completion).
#   The workload side is handled by the launcher:
#   it enables monitor mode (set -m) around the workload spawn so the
#   workload starts with default SIGINT/SIGQUIT dispositions instead
#   of the ignored dispositions a plain async spawn would inherit.
#   SIGTERM handling is unaffected by this precondition.
#
# dsn: prints the stored DSN to stdout only. The DSN embeds the per-run
# password and is secret-bearing: consume it into an environment variable
# and do not log, echo into evidence, or commit it.
#
# Identity and ownership (mirrors the discipline of
# scripts/pp09-prototype/run.sh, scripts/pp09-prototype/run-pinned.sh and
# scripts/pp10_drill.sh): every invocation gets a fresh run_id and a
# fresh, non-overridable owner_token. CHARTER_DISPOSABLE_PG_RUN_ID may
# override run_id only to force a planned-name collision during
# qualification; it is charset-validated like PP09_PROTO_RUN_ID and is
# attribution only, never ownership proof. Planned names are
# charter-dpg-<run_id>-pg (container), charter-dpg-<run_id>-net
# (network) and charter-dpg-<run_id>-data (volume); all carry run_id,
# launcher and owner_token labels. The 0600 state file in <state-dir> is
# written BEFORE any docker create with the planned names, run_id,
# owner_token and password, then updated with exact IDs, created flags
# and DSN. Cleanup never deletes the state file: it is the hard-kill
# attribution receipt. Teardown order is container, then volume, then
# network, always by exact captured/inspected ID with label checks; the
# volume is removed only when its created flag is set and labels match
# (a same-name create return alone proves nothing, since creating a
# volume by an existing name silently adopts it). No name-pattern,
# label-filter, listing-based or bulk removal is used anywhere.
#
# Receipt: <state-dir>/cleanup-receipt.txt is written by every teardown
# path with exactly these fields: run_id, workload_exit (workload status;
# the causing exit for a failed start; "none" for a standalone stop),
# cleanup_exit, container_absent, volume_absent, network_absent (each
# yes|no|unknown) and cleanup_status (ok|failed|unknown; unknown wins
# over failed when the daemon cannot verify absence). INT/TERM/HUP/QUIT
# received during teardown are ignored so teardown completes and writes
# its receipt; the state file is retained for a later `stop` retry
# regardless. The receipt is written to a mktemp file in the state dir,
# chmodded 600, and mv-replaced into place (atomic, and replacing rather
# than following a pre-planted receipt symlink). If any receipt-write
# step (mktemp, chmod, write or mv) fails, cleanup_exit is forced to 1
# before the final content is written, the failure is printed to
# stderr, and the exit status is forced nonzero, so an on-disk receipt
# never claims cleanup_exit=0 when a receipt-write step failed.
#
# Environment:
#   CHARTER_DISPOSABLE_PG_RUN_ID  collision-forcing override (see above)
#   CHARTER_DISPOSABLE_PG_IMAGE   image to use (default postgres:16);
#                                 always run with --pull=never semantics,
#                                 absent locally means fail closed
# The password is generated per run, passed to the container by variable
# passthrough only (never as an argument value), and stored only in the
# 0600 state file. Requires bash, python3 (secret generation) and a
# reachable Docker daemon with the image already present locally.
set -euo pipefail
umask 077

launcher_label=charter-disposable-postgres.sh
pg_user=charter
pg_db=charter
state_dir=
state_file=
receipt_file=
run_id=
owner_token=
pg_password=
image=
container_name=
network_name=
volume_name=
container_id=
network_id=
volume_id=
volume_created=no
pg_port=
dsn=
container_attempted=no
network_attempted=no
volume_attempted=no
container_preexisting=no
network_preexisting=no
volume_preexisting=no
cleanup_errors=none
teardown_on_exit=no
mode=
workload_pid=
signal_received=
receipt_write_failed=no
cleanup_exit=1
container_status=not_created
volume_status=not_created
network_status=not_created
T_KEY=
T_KIND=
T_NAME=
T_CAPTURED=
T_ATTEMPTED=
T_PREEXISTING=
T_STATUS=not_created
T_COUNT=0
T_RECEIPT_ID=none
INSP_STATE=unknown
INSP_ID=
INSP_RUN=
INSP_LAUNCHER=
INSP_OWNER=

usage() {
  echo "usage: scripts/disposable-postgres.sh start|stop|dsn <state-dir>" >&2
  echo "       scripts/disposable-postgres.sh run <state-dir> -- <workload...>" >&2
  exit 2
}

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

# --- State file ---------------------------------------------------------------
# write_state_file: (re)writes the 0600 state file atomically from the
# current globals. First called before any docker create with planned
# names only; called again after each verified create so exact IDs, the
# volume created flag, the assigned port and the DSN are recorded as soon
# as they are known.
write_state_file() {
  # mktemp (O_EXCL, random name) inside the state dir: never follows a
  # pre-planted symlink. The state dir is created (0700) in do_start
  # before the first write_state_file call on every path. On any
  # printf/chmod/mv failure the mktemp orphan is removed before
  # returning nonzero; on success the mv consumes it.
  local tmp=
  tmp=$(mktemp "$state_dir/state.txt.tmp.XXXXXX") || return 1
  if ! printf 'run_id=%s\nowner_token=%s\nlauncher=%s\ncontainer_name=%s\nnetwork_name=%s\nvolume_name=%s\ncontainer_id=%s\nnetwork_id=%s\nvolume_id=%s\nvolume_created=%s\npg_port=%s\ndsn=%s\npostgres_password=%s\nimage=%s\n' \
    "$run_id" "$owner_token" "$launcher_label" "$container_name" "$network_name" "$volume_name" \
    "$container_id" "$network_id" "$volume_id" "$volume_created" "$pg_port" "$dsn" "$pg_password" "$image" > "$tmp"; then
    rm -f "$tmp"
    return 1
  fi
  if ! chmod 600 "$tmp"; then
    rm -f "$tmp"
    return 1
  fi
  if ! mv -- "$tmp" "$state_file"; then
    rm -f "$tmp"
    return 1
  fi
}
# state_value <key>: prints the value of a key in the state file (first
# '=' separates key from value; values may themselves contain '=').
state_value() {
  local key=$1 line=
  line=$(grep -m 1 -- "^${key}=" "$state_file" 2>/dev/null || true)
  if [[ $line == *=* ]]; then printf '%s' "${line#*=}"; fi
}
# load_state_file: reads and validates the state file into globals for
# stop/dsn. Planned names must match the names derived from the recorded
# run_id; a tampered or foreign state file is refused, never acted on.
load_state_file() {
  [[ -f $state_file && ! -L $state_file ]] || { echo "state file not found: $state_file" >&2; return 1; }
  run_id=$(state_value run_id)
  owner_token=$(state_value owner_token)
  local recorded_launcher recorded_container recorded_network recorded_volume
  recorded_launcher=$(state_value launcher)
  recorded_container=$(state_value container_name)
  recorded_network=$(state_value network_name)
  recorded_volume=$(state_value volume_name)
  [[ $run_id =~ ^[a-zA-Z0-9][a-zA-Z0-9_.-]*$ ]] || { echo "state file has invalid run_id" >&2; return 1; }
  [[ -n $owner_token ]] || { echo "state file has no owner_token" >&2; return 1; }
  [[ $recorded_launcher == "$launcher_label" ]] || { echo "state file launcher mismatch" >&2; return 1; }
  container_name=charter-dpg-$run_id-pg
  network_name=charter-dpg-$run_id-net
  volume_name=charter-dpg-$run_id-data
  [[ $recorded_container == "$container_name" && $recorded_network == "$network_name" && $recorded_volume == "$volume_name" ]] || { echo "state file planned names do not match its run_id" >&2; return 1; }
  container_id=$(state_value container_id)
  network_id=$(state_value network_id)
  volume_id=$(state_value volume_id)
  volume_created=$(state_value volume_created)
  pg_port=$(state_value pg_port)
  dsn=$(state_value dsn)
  pg_password=$(state_value postgres_password)
  image=$(state_value image)
  [[ -z $container_id || $container_id =~ ^[0-9a-f]{64}$ ]] || { echo "state file has invalid container_id" >&2; return 1; }
  [[ -z $network_id || $network_id =~ ^[0-9a-f]{64}$ ]] || { echo "state file has invalid network_id" >&2; return 1; }
  [[ -z $volume_id || $volume_id == "$volume_name" ]] || { echo "state file has invalid volume_id" >&2; return 1; }
  [[ $volume_created == yes || $volume_created == no ]] || { echo "state file has invalid volume_created" >&2; return 1; }
  [[ -z $pg_port || $pg_port =~ ^[0-9]+$ ]] || { echo "state file has invalid pg_port" >&2; return 1; }
  [[ -n $image ]] || image=postgres:16
  container_attempted=no; network_attempted=no; volume_attempted=no
  container_preexisting=no; network_preexisting=no; volume_preexisting=no
  if [[ -n $container_id ]]; then container_attempted=yes; fi
  if [[ -n $network_id ]]; then network_attempted=yes; fi
  if [[ $volume_created == yes ]]; then volume_attempted=yes; fi
  cleanup_errors=none
}
init_state_paths() {
  state_dir=$1
  [[ -n $state_dir ]] || usage
  state_file="$state_dir/state.txt"
  receipt_file="$state_dir/cleanup-receipt.txt"
}
# init_run_identity <state-dir>: fresh run_id + fresh non-overridable
# owner_token + per-run password for start/run invocations, plus planned
# names and fresh state flags.
init_run_identity() {
  init_state_paths "$1"
  if [[ -e $state_dir && ! -d $state_dir ]]; then echo "state-dir is not a directory: $state_dir" >&2; exit 2; fi
  if [[ -L $state_dir ]]; then echo "state-dir must not be a symlink: $state_dir" >&2; exit 2; fi
  run_id=${CHARTER_DISPOSABLE_PG_RUN_ID-$(date +%s%N)-$$-$RANDOM}
  [[ $run_id =~ ^[a-zA-Z0-9][a-zA-Z0-9_.-]*$ ]] || { echo 'invalid CHARTER_DISPOSABLE_PG_RUN_ID: use letters, digits, underscores, dots or hyphens, starting with a letter or digit' >&2; exit 2; }
  owner_token=$(python3 -c 'import secrets; print(secrets.token_hex(32))')
  pg_password=$(python3 -c 'import secrets; print(secrets.token_hex(24))')
  image=${CHARTER_DISPOSABLE_PG_IMAGE:-postgres:16}
  [[ $image =~ ^[A-Za-z0-9][A-Za-z0-9._/:@-]*$ ]] || { echo 'invalid CHARTER_DISPOSABLE_PG_IMAGE' >&2; exit 2; }
  container_name=charter-dpg-$run_id-pg
  network_name=charter-dpg-$run_id-net
  volume_name=charter-dpg-$run_id-data
  container_id=; network_id=; volume_id=
  volume_created=no
  pg_port=
  dsn=
  container_attempted=no; network_attempted=no; volume_attempted=no
  container_preexisting=no; network_preexisting=no; volume_preexisting=no
  cleanup_errors=none
}

# --- Start --------------------------------------------------------------------
# do_start: assumes init_run_identity has run. Writes the state file
# BEFORE any docker create, verifies the daemon is reachable, collides
# fail-closed on any pre-existing planned name, refuses an absent local
# image, then creates network, volume and container (each labelled and
# verified) and waits for readiness by exact container ID.
do_start() {
  if [[ -e $state_file ]]; then
    # A previous run's state file: refuse without touching its objects or
    # receipt; this invocation's fresh identity proves nothing about them.
    teardown_on_exit=no
    echo "refusing to overwrite existing state file: $state_file" >&2; exit 1
  fi
  mkdir -m 700 -p -- "$state_dir"
  chmod 700 -- "$state_dir"
  # State file BEFORE any docker create and before daemon/precheck: the
  # hard-kill attribution receipt. Cleanup never deletes this file.
  write_state_file
  if ! docker info >/dev/null 2>&1; then
    echo "refusing to start: docker daemon unavailable; nothing created" >&2; exit 1
  fi
  # Precheck: refuse to start (creating nothing) if any planned name is
  # already taken, whoever owns it. This fails closed on an uninspectable
  # daemon and records pre-existing objects so teardown provably leaves
  # them alone. A same-name object carrying this run's labels cannot
  # exist yet: owner_token is freshly generated on every invocation even
  # when run_id is forced equal, and a forced collision lands here.
  local precheck_failed=no
  inspect_object network "$network_name"
  case $INSP_STATE in
    ok) network_preexisting=yes; echo "refusing pre-existing network '$network_name' (run_id=$run_id): not owned by this invocation" >&2; precheck_failed=yes ;;
    unknown) echo "refusing network '$network_name': could not verify absence of a pre-existing network" >&2; precheck_failed=yes ;;
  esac
  inspect_object container "$container_name"
  case $INSP_STATE in
    ok) container_preexisting=yes; echo "refusing pre-existing PostgreSQL container '$container_name' (run_id=$run_id): not owned by this invocation" >&2; precheck_failed=yes ;;
    unknown) echo "refusing PostgreSQL container '$container_name': could not verify absence of a pre-existing container" >&2; precheck_failed=yes ;;
  esac
  inspect_object volume "$volume_name"
  case $INSP_STATE in
    ok) volume_preexisting=yes; echo "refusing to use pre-existing PostgreSQL volume '$volume_name' (run_id=$run_id)" >&2; precheck_failed=yes ;;
    unknown) echo "refusing PostgreSQL volume '$volume_name': could not verify absence of a pre-existing volume" >&2; precheck_failed=yes ;;
  esac
  [[ $precheck_failed == no ]] || exit 1
  if ! docker image inspect "$image" >/dev/null 2>&1; then
    echo "refusing to start: image '$image' is not present locally (images are never pulled by this launcher)" >&2; exit 1
  fi
  network_attempted=yes
  network_id=$(docker network create --label "run_id=$run_id" --label "launcher=$launcher_label" --label "owner_token=$owner_token" "$network_name")
  [[ $network_id =~ ^[0-9a-f]{64}$ ]] || { echo "network create did not return an exact network ID" >&2; exit 1; }
  verify_created network "$network_id" || { echo "refusing network '$network_name': could not verify ownership labels for run_id=$run_id" >&2; exit 1; }
  write_state_file
  volume_attempted=yes
  docker volume create --label "run_id=$run_id" --label "launcher=$launcher_label" --label "owner_token=$owner_token" "$volume_name" >/dev/null
  # Creating a volume by an existing name silently adopts it, so the
  # created flag is set only after its run_id/launcher/owner_token labels
  # are verified to be this invocation's.
  inspect_object volume "$volume_name"
  if [[ $INSP_STATE != ok || $INSP_ID != "$volume_name" ]] || ! owned_labels; then
    echo "refusing PostgreSQL volume '$volume_name': could not verify run_id=$run_id" >&2
    exit 1
  fi
  volume_created=yes
  volume_id=$INSP_ID
  write_state_file
  export POSTGRES_PASSWORD="$pg_password"
  container_attempted=yes
  container_id=$(docker run --pull=never -d --name "$container_name" --network "$network_name" \
    --label "run_id=$run_id" --label "launcher=$launcher_label" --label "owner_token=$owner_token" \
    --mount "type=volume,source=$volume_name,target=/var/lib/postgresql/data" \
    -p 127.0.0.1::5432 \
    -e POSTGRES_USER=charter -e POSTGRES_PASSWORD -e POSTGRES_DB=charter \
    "$image")
  [[ $container_id =~ ^[0-9a-f]{64}$ ]] || { echo "PostgreSQL container create did not return an exact container ID" >&2; exit 1; }
  verify_created container "$container_id" || { echo "refusing PostgreSQL container '$container_name': could not verify ownership labels for run_id=$run_id" >&2; exit 1; }
  pg_port=$(docker inspect --format '{{(index (index .NetworkSettings.Ports "5432/tcp") 0).HostPort}}' "$container_id")
  [[ $pg_port =~ ^[0-9]+$ ]] || { echo "could not read back the assigned loopback port for container '$container_name'" >&2; exit 1; }
  dsn="postgres://${pg_user}:${pg_password}@127.0.0.1:${pg_port}/${pg_db}?sslmode=disable"
  write_state_file  # final update with exact container ID, assigned port and DSN
  local i ready=no
  for i in $(seq 1 180); do
    if docker exec "$container_id" pg_isready -U "$pg_user" -d "$pg_db" >/dev/null 2>&1; then ready=yes; break; fi
    sleep 1
  done
  if [[ $ready != yes ]]; then
    echo "PostgreSQL container '$container_name' readiness timed out after 180 attempts: pg_isready did not succeed" >&2; exit 1
  fi
}

# --- Teardown -----------------------------------------------------------------
# teardown_resource: removes one container/network iff it is this run's.
# Inputs (globals): T_KEY T_KIND T_NAME T_CAPTURED T_ATTEMPTED T_PREEXISTING.
# Outputs: T_STATUS T_COUNT T_RECEIPT_ID. Removal is by exact resolved ID:
# either the ID captured at create (label-verified by inspect), or, when no
# ID was captured (create interrupted, or a separate stop process whose
# state predates the ID update), the exact ID discovered by planned name
# whose run_id/launcher/owner_token labels match this run. A pre-existing
# or foreign same-name object is never counted or touched.
teardown_resource() {
  T_STATUS=not_created; T_COUNT=0; T_RECEIPT_ID=none
  local resolved= state=
  if [[ $T_PREEXISTING == yes ]]; then
    T_STATUS=preexisting; return 0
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
    # No captured ID: name recovery. This covers attempted-but-uncaptured
    # creates in this process and stop-after-hard-kill in a fresh process;
    # T_ATTEMPTED is not trusted to distinguish them, labels are.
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
# teardown_volume: same ownership discipline for the named volume, whose
# exact ID is its name as returned by inspect. Removal happens only when
# the created flag is set (proven at create time by label verification,
# persisted in the state file) AND the current labels still match; a
# same-name volume without the created flag is never removed here.
teardown_volume() {
  T_STATUS=not_created; T_COUNT=0; T_RECEIPT_ID=none
  if [[ $volume_preexisting == yes ]]; then
    T_STATUS=preexisting; return 0
  fi
  if [[ $volume_created != yes ]]; then
    inspect_object volume "$volume_name"
    case $INSP_STATE in
      absent) T_STATUS=not_created ;;
      unknown) T_STATUS=unknown; T_COUNT=unknown; add_cleanup_error volume_inspect_unknown ;;
      ok) T_STATUS=preexisting ;;
    esac
    return 0
  fi
  inspect_object volume "$volume_name"
  case $INSP_STATE in
    absent) T_STATUS=absent; return 0 ;;
    unknown) T_STATUS=unknown; T_COUNT=unknown; add_cleanup_error volume_inspect_unknown; return 0 ;;
    ok)
      if [[ $INSP_ID != "$volume_name" ]] || ! owned_labels; then
        T_STATUS=not_owned; return 0
      fi ;;
  esac
  T_RECEIPT_ID=$INSP_ID
  docker volume rm "$INSP_ID" >/dev/null 2>&1 || add_cleanup_error volume_rm_failed
  inspect_object volume "$volume_name"
  case $INSP_STATE in
    absent) T_STATUS=absent; T_COUNT=0 ;;
    unknown) T_STATUS=unknown; T_COUNT=unknown; add_cleanup_error volume_verify_unknown ;;
    ok) T_STATUS=present; T_COUNT=1; add_cleanup_error volume_still_present ;;
  esac
}
# do_teardown <workload_exit-for-receipt>: container, then volume, then
# network; computes *_absent and cleanup_status/cleanup_exit and writes
# cleanup-receipt.txt. Daemon errors during verification classify as
# unknown, never absent. The state file is retained. INT/TERM/HUP/QUIT
# are ignored from entry through receipt writing so a second signal
# cannot abort teardown with partial residue and no receipt; the ignore
# is installed before the EXIT trap is removed, so there is no
# default-disposition window; nothing is restored afterwards because
# the process is exiting. The receipt is written via mktemp+chmod in
# the state dir and mv-replaced into place; if mktemp/chmod failed,
# cleanup_exit is forced to 1 before the final receipt content is
# written. Always returns 0; the outcome is in cleanup_exit (0 iff
# cleanup_status=ok and every receipt-write step succeeded).
do_teardown() {
  local receipt_workload_exit=$1
  local receipt_tmp=
  trap '' INT TERM HUP QUIT
  trap - EXIT
  set +e
  cleanup_errors=none
  receipt_write_failed=no
  T_KEY=container_container T_KIND=container T_NAME=$container_name T_CAPTURED=$container_id \
    T_ATTEMPTED=$container_attempted T_PREEXISTING=$container_preexisting teardown_resource
  container_status=$T_STATUS
  teardown_volume
  volume_status=$T_STATUS
  T_KEY=network_network T_KIND=network T_NAME=$network_name T_CAPTURED=$network_id \
    T_ATTEMPTED=$network_attempted T_PREEXISTING=$network_preexisting teardown_resource
  network_status=$T_STATUS
  case $container_status in
    absent|not_created) container_absent=yes ;;
    unknown) container_absent=unknown ;;
    *) container_absent=no ;;
  esac
  case $volume_status in
    absent|not_created) volume_absent=yes ;;
    unknown) volume_absent=unknown ;;
    *) volume_absent=no ;;
  esac
  case $network_status in
    absent|not_created) network_absent=yes ;;
    unknown) network_absent=unknown ;;
    *) network_absent=no ;;
  esac
  cleanup_status=ok; cleanup_exit=0
  if [[ $container_absent == unknown || $volume_absent == unknown || $network_absent == unknown ]]; then
    cleanup_status=unknown; cleanup_exit=1
  elif [[ $container_absent == no || $volume_absent == no || $network_absent == no ]]; then
    cleanup_status=failed; cleanup_exit=1
  fi
  # Receipt via mktemp in the state dir (never follows a pre-planted
  # receipt symlink; mv below rename-replaces it). mktemp+chmod are
  # checked and cleanup_exit is forced to 1 BEFORE the final receipt
  # content is written, so an installed receipt never claims
  # cleanup_exit=0 after a failed receipt-write step. If the final
  # write or mv fails, no receipt is installed from this tmp file, the
  # tmp orphan is removed, and cleanup_exit stays forced to 1.
  receipt_tmp=$(mktemp "$state_dir/cleanup-receipt.txt.tmp.XXXXXX" 2>/dev/null) || receipt_tmp=
  if [[ -z $receipt_tmp ]]; then
    receipt_write_failed=yes
    add_cleanup_error receipt_write_failed
    echo "cleanup: failed to write cleanup receipt: $receipt_file" >&2
  elif ! chmod 600 "$receipt_tmp" 2>/dev/null; then
    receipt_write_failed=yes
    add_cleanup_error receipt_chmod_failed
    echo "cleanup: failed to chmod cleanup receipt: $receipt_file" >&2
  fi
  if [[ $receipt_write_failed == yes ]]; then cleanup_exit=1; fi
  if [[ -n $receipt_tmp ]]; then
    if ! printf 'run_id=%s\nworkload_exit=%s\ncleanup_exit=%s\ncontainer_absent=%s\nvolume_absent=%s\nnetwork_absent=%s\ncleanup_status=%s\n' \
      "$run_id" "$receipt_workload_exit" "$cleanup_exit" "$container_absent" "$volume_absent" "$network_absent" "$cleanup_status" > "$receipt_tmp"; then
      receipt_write_failed=yes
      cleanup_exit=1
      add_cleanup_error receipt_write_failed
      echo "cleanup: failed to write cleanup receipt: $receipt_file" >&2
      rm -f -- "$receipt_tmp"
    elif ! mv -- "$receipt_tmp" "$receipt_file"; then
      receipt_write_failed=yes
      cleanup_exit=1
      add_cleanup_error receipt_write_failed
      echo "cleanup: failed to write cleanup receipt: $receipt_file" >&2
      rm -f -- "$receipt_tmp"
    fi
  fi
  if [[ $cleanup_status != ok ]]; then
    echo "cleanup: status=$cleanup_status errors=$cleanup_errors (original exit status $receipt_workload_exit preserved)" >&2
  fi
  return 0
}
# cleanup_on_exit: EXIT trap for start/run. Tears down only when this
# process still owns a started-or-partial run (teardown_on_exit=yes);
# a successful start clears the flag so its objects survive for stop.
# The original exit status is always preserved here.
cleanup_on_exit() {
  local rc=$?
  trap '' INT TERM HUP QUIT
  trap - EXIT
  set +e
  if [[ ${teardown_on_exit:-no} == yes ]]; then
    do_teardown "$rc"
  fi
  exit "$rc"
}
# Signal forwarding for run mode. Before the workload exists, a signal
# aborts startup (130/143 via the EXIT trap teardown). While the workload
# runs, the signal is forwarded to the workload process group and wait
# resumes. With set -m the workload is a process-group leader, so a
# shell-wrapped workload's foreground child is in its group; forwarding
# to the leader pid alone would leave that child running.
# forward_signal_to_workload <INT|TERM>: group-kill (negative pid) only
# when the target is verified to be a group leader: /proc/<pid>/stat
# field 5 is pgrp (field 2 comm is parenthesised and may contain
# spaces/parens, so strip through the closing ') ' first; the third
# remaining field is field 5). If /proc is absent or the check cannot
# be made or pgrp != pid, fall back to the plain pid kill.
forward_signal_to_workload() {
  local sig=$1 pgrp= stat_rest= _state= _ppid= _pgrp= _rest=
  if [[ -r /proc/$workload_pid/stat ]]; then
    IFS= read -r stat_rest < "/proc/$workload_pid/stat" || stat_rest=
    stat_rest=${stat_rest##*) }
    read -r _state _ppid _pgrp _rest <<<"$stat_rest" || true
    pgrp=$_pgrp
  fi
  if [[ -n $pgrp && $pgrp == "$workload_pid" ]]; then
    kill -"$sig" "-$workload_pid" 2>/dev/null || true
  else
    kill -"$sig" "$workload_pid" 2>/dev/null || true
  fi
}
handle_int() {
  signal_received=INT
  if [[ -n ${workload_pid:-} ]]; then forward_signal_to_workload INT; else exit 130; fi
}
handle_term() {
  signal_received=TERM
  if [[ -n ${workload_pid:-} ]]; then forward_signal_to_workload TERM; else exit 143; fi
}

# --- Subcommands --------------------------------------------------------------
cmd_start() {
  init_run_identity "$1"
  teardown_on_exit=yes
  trap cleanup_on_exit EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  do_start
  teardown_on_exit=no
  # Paths only: the password and DSN are never printed by start.
  printf 'state_dir=%s\nstate_file=%s\ncleanup_receipt=%s\n' "$state_dir" "$state_file" "$receipt_file"
}
cmd_stop() {
  init_state_paths "$1"
  load_state_file || exit 2
  set +e
  do_teardown none
  if [[ $receipt_write_failed == yes ]]; then exit 1; fi
  exit "$cleanup_exit"
}
cmd_dsn() {
  init_state_paths "$1"
  load_state_file || exit 2
  if [[ -z $dsn ]]; then echo "no DSN recorded in state file (run not started?): $state_file" >&2; exit 1; fi
  printf '%s\n' "$dsn"
}
cmd_run() {
  local state_dir_arg=$1
  shift
  [[ ${1:-} == -- ]] || usage
  shift
  [[ $# -ge 1 ]] || usage
  init_run_identity "$state_dir_arg"
  teardown_on_exit=yes
  trap cleanup_on_exit EXIT
  trap handle_int INT
  trap handle_term TERM
  do_start
  # Read the DSN back from the state file and inject it into the
  # workload's environment only; it is never printed here.
  export CHARTER_TEST_DATABASE_URL="$(state_value dsn)"
  [[ -n $CHARTER_TEST_DATABASE_URL ]] || { echo "no DSN recorded in state file after start" >&2; exit 1; }
  # Monitor mode around the spawn only: without job control bash would
  # start the async workload with SIGINT/SIGQUIT ignored, making the
  # forwarded INT a no-op. With set -m the workload starts with
  # default dispositions; the launcher's own traps are unchanged.
  set -m
  "$@" & workload_pid=$!
  set +m
  local workload_exit=0
  while kill -0 "$workload_pid" 2>/dev/null; do
    workload_exit=0
    wait "$workload_pid" || workload_exit=$?
    if [[ -z $signal_received ]]; then break; fi
  done
  workload_pid=
  trap '' INT TERM HUP QUIT
  trap - EXIT
  teardown_on_exit=no
  local final_exit=$workload_exit
  if [[ $signal_received == INT && $workload_exit == 0 ]]; then final_exit=130; fi
  if [[ $signal_received == TERM && $workload_exit == 0 ]]; then final_exit=143; fi
  set +e
  do_teardown "$final_exit"
  if [[ $final_exit == 0 && $cleanup_exit != 0 ]]; then final_exit=1; fi
  if [[ $final_exit == 0 && $receipt_write_failed == yes ]]; then final_exit=1; fi
  exit "$final_exit"
}

[[ $# -ge 1 ]] || usage
mode=$1; shift
case $mode in
  start) [[ $# -eq 1 ]] || usage; cmd_start "$1" ;;
  stop) [[ $# -eq 1 ]] || usage; cmd_stop "$1" ;;
  dsn) [[ $# -eq 1 ]] || usage; cmd_dsn "$1" ;;
  run) [[ $# -ge 3 && $2 == -- ]] || usage; cmd_run "$@" ;;
  *) usage ;;
esac
