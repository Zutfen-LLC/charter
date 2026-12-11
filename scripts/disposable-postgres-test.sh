#!/usr/bin/env bash
# Narrow structural regression test for disposable-postgres.sh ownership
# discipline (Charter issue #85).
#
# Honest scope: this does NOT execute disposable-postgres.sh. Executing it
# needs a real Docker daemon and a local postgres image, which are
# deliberately not used here (no daemon, no network). A stub `docker` is
# placed first on PATH and must never be invoked. What is asserted is the
# ownership discipline in the launcher text: fresh non-overridable
# owner_token, run_id-derived planned names, the 0600 state file written
# before any docker create and updated with exact IDs/DSN, collision
# precheck on exact planned names, post-create volume label verification
# before the created flag is set, the named-volume mount at the PGDATA
# path (no anonymous volume), loopback ephemeral port read back from
# inspect, password by env passthrough only, --pull=never create,
# exact-ID label-verified teardown (container, volume only-if-created,
# network; no name-only volume removal, no listing/prune removal), the
# cleanup receipt fields, daemon-down unknown semantics, signal traps
# with forwarding to the workload process group (guarded by a /proc
# pgrp==pid check, plain-pid fallback), monitor-mode workload spawn
# (so the workload does not inherit ignored SIGINT), teardown
# INT/TERM/HUP/QUIT ignore installed before EXIT untrap in every
# cleanup path, receipt mktemp+chmod+mv with cleanup_exit forced
# before the final write, mktemp state-file writes with tmp orphan
# cleanup on failure, and workload-exit preservation.
# To demonstrate failure on a defective launcher, point this test at a
# defective variant in scratch space (see the usage line below).
#
# Usage: bash disposable-postgres-test.sh [path-to-disposable-postgres.sh]
# Exit 0 iff every assertion passes.
set -uo pipefail

script=${1:-$(cd "$(dirname "$0")" && pwd)/disposable-postgres.sh}
failures=0

ok() { printf 'ok %s\n' "$1"; }
bad() { printf 'FAIL %s\n' "$1" >&2; failures=$((failures + 1)); }
has() {
  if grep -Fq -- "$2" "$script"; then ok "$1"; else bad "$1 (missing: $2)"; fi
}
hasnt() {
  if grep -Fq -- "$2" "$script"; then bad "$1 (unexpected: $2)"; else ok "$1"; fi
}
line_of() {
  local n
  n=$(grep -n -F -- "$1" "$script" | head -n 1 | cut -d: -f1)
  printf '%s' "$n"
}
ordered() {
  local desc=$1; shift
  local prev=0 cur pat
  for pat in "$@"; do
    cur=$(line_of "$pat")
    if [[ -z $cur || $cur -le $prev ]]; then bad "$desc (order/absence at: $pat)"; return; fi
    prev=$cur
  done
  ok "$desc"
}
# scoped_ordered <desc> <function-start-literal> <pat1> <pat2> [...]:
# patterns must appear in order in successive lines inside the first
# function whose opening line contains the start literal (functions end
# with a bare '}' at column 0 in the launcher). Unlike ordered(), this
# is not confused by the same literal occurring in other functions.
scoped_ordered() {
  local desc=$1 start=$2; shift 2
  local -a pats=("$@")
  local idx=0 line= infunc=no
  while IFS= read -r line || [[ -n $line ]]; do
    if [[ $infunc == no ]]; then
      if [[ $line == *"$start"* ]]; then infunc=yes; fi
      continue
    fi
    if [[ $idx -lt ${#pats[@]} && $line == *"${pats[$idx]}"* ]]; then
      idx=$((idx + 1))
    fi
    if [[ $line == '}' ]]; then break; fi
  done < "$script"
  if [[ $idx -eq ${#pats[@]} ]]; then ok "$desc"; else bad "$desc (only $idx/${#pats[@]} matched in order inside: $start)"; fi
}
# scoped_hasnt <desc> <function-start-literal> <pattern>: pattern must
# not occur inside the first matching function.
scoped_hasnt() {
  local desc=$1 start=$2 pat=$3 line= infunc=no found=no
  while IFS= read -r line || [[ -n $line ]]; do
    if [[ $infunc == no ]]; then
      if [[ $line == *"$start"* ]]; then infunc=yes; fi
      continue
    fi
    if [[ $line == *"$pat"* ]]; then found=yes; fi
    if [[ $line == '}' ]]; then break; fi
  done < "$script"
  if [[ $found == no ]]; then ok "$desc"; else bad "$desc (unexpected inside $start: $pat)"; fi
}
# scoped_count <desc> <function-start-literal> <pattern> <expected>:
# exact occurrence count of pattern inside the first matching function.
scoped_count() {
  local desc=$1 start=$2 pat=$3 expected=$4 line= infunc=no count=0
  while IFS= read -r line || [[ -n $line ]]; do
    if [[ $infunc == no ]]; then
      if [[ $line == *"$start"* ]]; then infunc=yes; fi
      continue
    fi
    if [[ $line == *"$pat"* ]]; then count=$((count + 1)); fi
    if [[ $line == '}' ]]; then break; fi
  done < "$script"
  if [[ $count -eq $expected ]]; then ok "$desc"; else bad "$desc (count $count != $expected inside: $start)"; fi
}

[[ -f $script ]] || { echo "launcher not found: $script" >&2; exit 1; }

# Stub docker first on PATH: the test must never invoke it.
tmpdir=$(mktemp -d "${TMPDIR:-/tmp}/disposable-postgres-test.XXXXXX") || exit 1
trap 'rm -rf -- "$tmpdir"' EXIT
stub_log="$tmpdir/docker.log"
cat > "$tmpdir/docker" <<'EOS'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"$DPG_TEST_STUB_LOG"
exit 99
EOS
chmod +x "$tmpdir/docker"
export DPG_TEST_STUB_LOG="$stub_log"
PATH="$tmpdir:$PATH"; export PATH

if bash -n "$script"; then ok "launcher is bash -n clean"; else bad "launcher fails bash -n"; fi

# Header scope, shell discipline, image/password policy.
has "protection scope limited to launcher workloads" 'protects only workloads using this launcher'
has "arbitrary external docker not protected" 'arbitrary external docker commands are NOT protected by repository code'
has "set -euo pipefail" 'set -euo pipefail'
has "umask 077" 'umask 077'
has "image default postgres:16 with override" 'image=${CHARTER_DISPOSABLE_PG_IMAGE:-postgres:16}'
has "image never pulled marker" 'images are never pulled by this launcher'
hasnt "no docker pull invocation" 'docker pull '
has "fresh per-run password generation" "pg_password=\$(python3 -c 'import secrets; print(secrets.token_hex(24))')"

# Identity: run_id attribution, fresh non-overridable owner_token.
has "run_id default form" 'run_id=${CHARTER_DISPOSABLE_PG_RUN_ID-$(date +%s%N)-$$-$RANDOM}'
has "run_id validation regex" '[[ $run_id =~ ^[a-zA-Z0-9][a-zA-Z0-9_.-]*$ ]]'
has "run_id validation message" "invalid CHARTER_DISPOSABLE_PG_RUN_ID: use letters, digits, underscores, dots or hyphens, starting with a letter or digit"
has "fresh owner_token generation" "owner_token=\$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
hasnt "owner_token has no parameter expansion" 'owner_token=${'
hasnt "owner_token not read from env override" 'CHARTER_DISPOSABLE_PG_OWNER_TOKEN'
hasnt "owner_token not read from CHARTER env" 'owner_token=$CHARTER'
has "distinct launcher label" 'launcher_label=charter-disposable-postgres.sh'

# Planned names derived from run_id; state paths and flags initialised.
has "planned container name" 'container_name=charter-dpg-$run_id-pg'
has "planned network name" 'network_name=charter-dpg-$run_id-net'
has "planned volume name" 'volume_name=charter-dpg-$run_id-data'
has "state file path in state-dir" 'state_file="$state_dir/state.txt"'
has "receipt file path in state-dir" 'receipt_file="$state_dir/cleanup-receipt.txt"'
has "captured ids initialised in run identity" 'container_id=; network_id=; volume_id='
has "attempted flags initialised" 'container_attempted=no; network_attempted=no; volume_attempted=no'
has "preexisting flags initialised" 'container_preexisting=no; network_preexisting=no; volume_preexisting=no'
has "volume created flag initialised" 'volume_created=no'
has "state file written 0600" 'chmod 600 "$tmp"'
has "state file replaced atomically" 'mv -- "$tmp" "$state_file"'
has "state tmp created via mktemp in state dir" 'tmp=$(mktemp "$state_dir/state.txt.tmp.XXXXXX")'
hasnt "no predictable state tmp name" 'state_file.tmp.$$'
scoped_count "state tmp orphan removed on printf/chmod/mv failure" 'write_state_file() {' 'rm -f "$tmp"' 3
scoped_ordered "state tmp removed before return on mv failure" 'write_state_file() {' \
  'if ! mv -- "$tmp" "$state_file"; then' 'rm -f "$tmp"' 'return 1'
has "state file records owner_token" 'owner_token=%s\nlauncher=%s\n'
has "state file records password key" 'postgres_password=%s\n'
has "state file records dsn key" 'dsn=%s\n'
has "cleanup never deletes state file (comment)" 'Cleanup never deletes the state file'
hasnt "state file never removed" 'rm -f "$state_file"'
hasnt "state file never removed (rm form)" 'rm -- "$state_file"'
has "existing state file refused" 'refusing to overwrite existing state file'

# Ownership helpers (exact-ID teardown, label-proven name recovery).
has "inspect absent only on no-such/not-found" "grep -qiE 'no such|not found'"
has "owned_labels requires run_id+launcher+owner_token" 'owned_labels() { [[ ${INSP_RUN:-} == "$run_id" && ${INSP_LAUNCHER:-} == "$launcher_label" && ${INSP_OWNER:-} == "$owner_token" ]]; }'
has "verify_created helper" 'verify_created() {'
has "teardown_resource helper" 'teardown_resource() {'
has "teardown_volume helper" 'teardown_volume() {'
has "container removal by exact resolved id" 'docker rm -f "$resolved"'
has "network removal by exact resolved id" 'docker network rm "$resolved"'
has "volume removal by inspected id" 'docker volume rm "$INSP_ID"'
hasnt "no container rm by planned name" 'docker rm -f "$container_name"'
hasnt "no network rm by planned name" 'docker network rm "$network_name"'
hasnt "no name-only volume removal" 'docker volume rm "$volume_name"'
hasnt "no rm -fv shortcut" 'docker rm -fv'
hasnt "no docker ps name counting" 'docker ps -a'
hasnt "no volume ls inventory removal" 'docker volume ls'
hasnt "no network ls inventory removal" 'docker network ls'
hasnt "no volume prune" 'docker volume prune'
hasnt "no network prune" 'docker network prune'
hasnt "no system prune" 'docker system prune'
hasnt "no container prune" 'docker container prune'

# Ordering: identity -> trap -> state-before-create -> precheck -> creates.
ordered "identity init before EXIT trap" \
  'init_run_identity "$1"' 'trap cleanup_on_exit EXIT'
ordered "state write before daemon-checked precheck" \
  '  write_state_file' 'if ! docker info >/dev/null 2>&1; then'
ordered "state write before precheck inspect" \
  '  write_state_file' 'inspect_object network "$network_name"'
ordered "state write before any docker create" \
  '  write_state_file' 'network_id=$(docker network create'
ordered "daemon check before precheck" \
  'if ! docker info >/dev/null 2>&1; then' 'inspect_object network "$network_name"'
ordered "precheck before network create" \
  'inspect_object volume "$volume_name"' 'network_id=$(docker network create'
ordered "network attempted before create" \
  'network_attempted=yes' 'network_id=$(docker network create'
ordered "volume attempted before create" \
  'volume_attempted=yes' 'docker volume create'
ordered "container attempted before create" \
  'container_attempted=yes' 'container_id=$(docker run'
ordered "network and volume created before container" \
  'network_id=$(docker network create' 'docker volume create' 'container_id=$(docker run'
ordered "volume label guard before created flag" \
  'if [[ $INSP_STATE != ok || $INSP_ID != "$volume_name" ]] || ! owned_labels; then' 'volume_created=yes'
ordered "volume verified before container create" \
  'if [[ $INSP_STATE != ok || $INSP_ID != "$volume_name" ]] || ! owned_labels; then' 'container_id=$(docker run'
ordered "container verified before port readback" \
  'verify_created container "$container_id"' 'pg_port=$(docker inspect'
ordered "port readback before dsn build" \
  'pg_port=$(docker inspect' 'dsn="postgres://${pg_user}:${pg_password}@127.0.0.1:${pg_port}/${pg_db}?sslmode=disable"'
ordered "dsn build before final state update" \
  'dsn="postgres://${pg_user}:${pg_password}@127.0.0.1:${pg_port}/${pg_db}?sslmode=disable"' 'write_state_file  # final update'

# Precheck records each planned name and fails closed.
has "daemon unavailable refuses start" 'refusing to start: docker daemon unavailable; nothing created'
has "precheck network" 'inspect_object network "$network_name"'
has "precheck container" 'inspect_object container "$container_name"'
has "precheck volume" 'inspect_object volume "$volume_name"'
has "precheck network preexisting" 'network_preexisting=yes'
has "precheck container preexisting" 'container_preexisting=yes'
has "precheck volume preexisting" 'volume_preexisting=yes'
has "precheck fails closed" '[[ $precheck_failed == no ]] || exit 1'
has "absent image fails closed" 'if ! docker image inspect "$image" >/dev/null 2>&1; then'

# Labelled creation, verification, mounts preventing anonymous volumes.
has "network create labels" 'docker network create --label "run_id=$run_id" --label "launcher=$launcher_label" --label "owner_token=$owner_token" "$network_name"'
has "volume create labels" 'docker volume create --label "run_id=$run_id" --label "launcher=$launcher_label" --label "owner_token=$owner_token" "$volume_name"'
has "container create pull-never" 'container_id=$(docker run --pull=never -d --name "$container_name"'
has "container attaches to labelled network" '--network "$network_name"'
has "container labels" '--label "run_id=$run_id" --label "launcher=$launcher_label" --label "owner_token=$owner_token"'
has "named-volume mount at data path" '--mount "type=volume,source=$volume_name,target=/var/lib/postgresql/data"'
has "loopback ephemeral published port" '-p 127.0.0.1::5432'
has "password exported for passthrough" 'export POSTGRES_PASSWORD="$pg_password"'
has "password passthrough without value" '-e POSTGRES_PASSWORD -e POSTGRES_DB=charter'
hasnt "password never an argv value" '-e POSTGRES_PASSWORD='
hasnt "password value never in docker run env" '-e POSTGRES_PASSWORD="$pg_password"'
has "network verified" 'verify_created network "$network_id"'
has "container verified" 'verify_created container "$container_id"'
has "volume id set only from inspect" 'volume_id=$INSP_ID'
has "assigned port read back from inspect" '{{(index (index .NetworkSettings.Ports "5432/tcp") 0).HostPort}}'
has "assigned port validated numeric" '[[ $pg_port =~ ^[0-9]+$ ]]'
has "dsn built from read-back port" 'dsn="postgres://${pg_user}:${pg_password}@127.0.0.1:${pg_port}/${pg_db}?sslmode=disable"'
hasnt "dsn password is never the masked placeholder" ':***@127.0.0.1'
has "readiness by exact id" 'docker exec "$container_id" pg_isready -U "$pg_user" -d "$pg_db"'
hasnt "readiness not by planned name" 'docker exec "$container_name" pg_isready'
has "readiness loop budget 180 attempts" 'seq 1 180'
hasnt "old readiness loop budget removed" 'seq 1 60'
has "readiness timeout checks ready flag" 'if [[ $ready != yes ]]; then'
has "readiness timeout message names container" "readiness timed out after 180 attempts"
has "start prints state paths only" 'printf '\''state_dir=%s\nstate_file=%s\ncleanup_receipt=%s\n'\'' "$state_dir" "$state_file" "$receipt_file"'

# Teardown: order, created-flag volume guard, absent mapping, receipt.
ordered "teardown order container, volume, network" \
  'T_KEY=container_container' '  teardown_volume' 'T_KEY=network_network'
has "volume teardown requires created flag" 'if [[ $volume_created != yes ]]; then'
has "volume teardown label guard" 'if [[ $INSP_ID != "$volume_name" ]] || ! owned_labels; then'
has "container absent yes mapping" 'absent|not_created) container_absent=yes ;;'
has "volume absent yes mapping" 'absent|not_created) volume_absent=yes ;;'
has "network absent yes mapping" 'absent|not_created) network_absent=yes ;;'
has "container absent unknown mapping" 'unknown) container_absent=unknown ;;'
has "volume absent unknown mapping" 'unknown) volume_absent=unknown ;;'
has "network absent unknown mapping" 'unknown) network_absent=unknown ;;'
has "cleanup unknown state" 'cleanup_status=unknown; cleanup_exit=1'
has "cleanup failed state" 'cleanup_status=failed; cleanup_exit=1'
has "cleanup ok state" 'cleanup_status=ok; cleanup_exit=0'
has "cleanup stderr preserves original status" 'echo "cleanup: status=$cleanup_status errors=$cleanup_errors (original exit status $receipt_workload_exit preserved)" >&2'
has "cleanup-receipt.txt field order" 'run_id=%s\nworkload_exit=%s\ncleanup_exit=%s\ncontainer_absent=%s\nvolume_absent=%s\nnetwork_absent=%s\ncleanup_status=%s\n'
hasnt "no combined EXIT INT TERM untrap (no default-disposition window)" 'trap - EXIT INT TERM'
has "teardown ignores INT TERM HUP QUIT" "trap '' INT TERM HUP QUIT"
ordered "teardown ignore installed before resource teardown" \
  "trap '' INT TERM HUP QUIT" 'T_KEY=container_container'
scoped_ordered "do_teardown ignores signals before untrapping EXIT" 'do_teardown() {' \
  "trap '' INT TERM HUP QUIT" 'trap - EXIT'
scoped_ordered "cleanup_on_exit ignores signals before untrapping EXIT" 'cleanup_on_exit() {' \
  "trap '' INT TERM HUP QUIT" 'trap - EXIT'
scoped_ordered "cmd_run ignores signals before untrapping EXIT" 'cmd_run() {' \
  "trap '' INT TERM HUP QUIT" 'trap - EXIT'
has "receipt tmp created via mktemp in state dir" 'receipt_tmp=$(mktemp "$state_dir/cleanup-receipt.txt.tmp.XXXXXX"'
has "receipt tmp chmodded 600" 'chmod 600 "$receipt_tmp"'
has "receipt tmp mv-replaced into place" 'mv -- "$receipt_tmp" "$receipt_file"'
hasnt "receipt never written directly to receipt file" '> "$receipt_file"'
scoped_ordered "receipt cleanup_exit forced before final write and mv" 'do_teardown() {' \
  'receipt_tmp=$(mktemp "$state_dir/cleanup-receipt.txt.tmp.XXXXXX"' \
  'if [[ $receipt_write_failed == yes ]]; then cleanup_exit=1; fi' \
  'run_id=%s\nworkload_exit=%s\ncleanup_exit=%s\n' \
  'mv -- "$receipt_tmp" "$receipt_file"'
scoped_count "receipt tmp orphan removed on write/mv failure" 'do_teardown() {' 'rm -f -- "$receipt_tmp"' 2
has "receipt write failure flagged" 'receipt_write_failed=yes'
has "receipt write failure reported on stderr" 'echo "cleanup: failed to write cleanup receipt: $receipt_file" >&2'
has "receipt chmod failure token kept" 'add_cleanup_error receipt_chmod_failed'
has "receipt chmod failure reported on stderr" 'echo "cleanup: failed to chmod cleanup receipt: $receipt_file" >&2'
has "receipt failure forces cleanup_exit nonzero" 'if [[ $receipt_write_failed == yes ]]; then cleanup_exit=1; fi'
has "teardown signal-ignore documented in header" 'INT/TERM/HUP/QUIT'
has "teardown ignore during teardown documented in header" 'received during teardown are ignored'
has "exit trap preserves original rc" 'exit "$rc"'
has "stop writes receipt with workload none" 'do_teardown none'
has "stop exit reflects cleanup_exit" 'exit "$cleanup_exit"'

# Run mode: DSN from state file, signal forwarding, exit preservation.
has "state_value reads state file" 'state_value() {'
has "workload env injected from state file dsn" 'export CHARTER_TEST_DATABASE_URL="$(state_value dsn)"'
has "workload spawned in background" '"$@" & workload_pid=$!'
has "monitor mode enabled around workload spawn" '  set -m'
ordered "monitor mode wraps workload spawn" \
  '  set -m' '"$@" & workload_pid=$!' '  set +m'
has "workload SIGINT disposition handled by launcher (header)" 'enables monitor mode (set -m) around the workload'
has "workload waited with exit capture" 'wait "$workload_pid" || workload_exit=$?'
has "forwarding documented as workload process group" 'to the workload process group'
has "pgrp read from workload proc stat" '/proc/$workload_pid/stat'
has "pgrp is proc stat field 5" 'field 5 is pgrp'
has "group kill requires pgrp == workload pid" '$pgrp == "$workload_pid"'
has "INT/TERM forwarded to workload process group" 'kill -"$sig" "-$workload_pid"'
has "fallback to plain pid kill when pgrp check fails" 'kill -"$sig" "$workload_pid"'
hasnt "INT not forwarded pid-only" 'kill -INT "$workload_pid"'
hasnt "TERM not forwarded pid-only" 'kill -TERM "$workload_pid"'
scoped_hasnt "handle_int has no pid-only kill" 'handle_int() {' 'kill -INT "$workload_pid"'
scoped_hasnt "handle_term has no pid-only kill" 'handle_term() {' 'kill -TERM "$workload_pid"'
scoped_ordered "pgrp check precedes group kill with pid fallback" 'forward_signal_to_workload() {' \
  '/proc/$workload_pid/stat' '$pgrp == "$workload_pid"' 'kill -"$sig" "-$workload_pid"' 'kill -"$sig" "$workload_pid"'
has "forward helper used for INT" 'forward_signal_to_workload INT'
has "forward helper used for TERM" 'forward_signal_to_workload TERM'
has "run INT trap handler" 'trap handle_int INT'
has "run TERM trap handler" 'trap handle_term TERM'
has "SIGINT precondition documented in header" 'launcher starts with SIGINT not ignored'
has "SIGINT precondition covers start and run modes" 'SIGINT precondition (start and run modes)'
has "SIGINT ignored-on-entry limitation documented" 'bash cannot trap a signal ignored on entry'
has "SIGTERM unaffected by SIGINT precondition" 'SIGTERM handling is unaffected by this precondition'
has "start INT trap 130" "trap 'exit 130' INT"
has "start TERM trap 143" "trap 'exit 143' TERM"
has "signal during start exits 130" 'else exit 130; fi'
has "signal during start exits 143" 'else exit 143; fi'
has "INT normalises zero workload to 130" 'if [[ $signal_received == INT && $workload_exit == 0 ]]; then final_exit=130; fi'
has "TERM normalises zero workload to 143" 'if [[ $signal_received == TERM && $workload_exit == 0 ]]; then final_exit=143; fi'
has "cleanup failure distinct nonzero only when workload clean" 'if [[ $final_exit == 0 && $cleanup_exit != 0 ]]; then final_exit=1; fi'
has "run receipt failure forces nonzero final exit" 'if [[ $final_exit == 0 && $receipt_write_failed == yes ]]; then final_exit=1; fi'
has "stop receipt failure forces nonzero exit" 'if [[ $receipt_write_failed == yes ]]; then exit 1; fi'
has "run exits with final workload status" 'exit "$final_exit"'
has "run teardown recorded with final exit" 'do_teardown "$final_exit"'

# dsn subcommand: stdout only, from loaded state.
has "dsn prints stored dsn only" 'printf '\''%s\n'\'' "$dsn"'
has "dsn refuses when none recorded" 'no DSN recorded in state file (run not started?)'
has "stop/dsn load validates planned names" 'state file planned names do not match its run_id'

if [[ -e $stub_log ]]; then
  bad "stub docker was invoked (test must not need a daemon)"
else
  ok "stub docker never invoked (no daemon needed)"
fi

if (( failures > 0 )); then
  printf '%d assertion(s) failed for %s\n' "$failures" "$script" >&2
  exit 1
fi
printf 'all assertions passed for %s\n' "$script"
