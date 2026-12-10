#!/usr/bin/env bash
# Narrow structural regression test for run-pinned.sh ownership binding.
#
# Honest scope: this does NOT execute run-pinned.sh. Executing it needs the
# hash-pinned weed binary and go tarball plus a real Docker daemon, which
# are deliberately not used here (no daemon, no network). A stub `docker`
# is placed first on PATH and must never be invoked. What is asserted is
# the ownership discipline in the launcher text that is reachable without
# those inputs: fresh non-overridable owner_token, run_id-derived planned
# names, state initialised before the trap, attribution receipt
# (trap -> receipt -> precheck -> creates), labelled creates with
# attempted-before-create and verify_created, exact-ID teardown helpers
# with label-proven name recovery, no name-based removal / docker ps
# counting / prune, the named-volume mount + authd tmpfs, cleanup receipt
# field order, and preservation of the pinned lane anchors (pins,
# loopback published port, PP09_PROTO_PG_URL, traps, exit precedence).
#
# Usage: bash run-pinned-ownership-test.sh [path-to-run-pinned.sh]
# Exit 0 iff every assertion passes. Fails on the pre-patch launcher.
set -uo pipefail

script=${1:-$(cd "$(dirname "$0")" && pwd)/run-pinned.sh}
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

[[ -f $script ]] || { echo "launcher not found: $script" >&2; exit 1; }

# Stub docker first on PATH: the test must never invoke it.
tmpdir=$(mktemp -d "${TMPDIR:-/tmp}/pp09pinned-ownership-test.XXXXXX") || exit 1
trap 'rm -rf -- "$tmpdir"' EXIT
stub_log="$tmpdir/docker.log"
cat > "$tmpdir/docker" <<'EOS'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"$PP09_TEST_STUB_LOG"
exit 99
EOS
chmod +x "$tmpdir/docker"
export PP09_TEST_STUB_LOG="$stub_log"
PATH="$tmpdir:$PATH"; export PATH

# Identity: run_id attribution, fresh non-overridable owner_token.
has "run_id default form" 'run_id=${PP09_PROTO_RUN_ID-$(date +%s%N)-$$-$RANDOM}'
has "run_id validation regex" '[[ $run_id =~ ^[a-zA-Z0-9][a-zA-Z0-9_.-]*$ ]]'
has "run_id validation message" "invalid PP09_PROTO_RUN_ID: use letters, digits, underscores, dots or hyphens, starting with a letter or digit"
has "fresh owner_token generation" "owner_token=\$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
hasnt "owner_token has no parameter expansion" 'owner_token=${'
hasnt "owner_token not read from PP09 env" 'owner_token=$PP09'
has "distinct launcher label" 'launcher_label=charter-pp09proto-run-pinned.sh'

# Planned names derived from run_id; state initialised before the trap.
has "planned network name" 'net=pp09pinned-net-$run_id'
has "planned pg name" 'pg=pp09pinned-pg-$run_id'
has "planned authd name" 'authd=pp09pinned-authd-$run_id'
has "planned pg volume name" 'pg_volume=pp09pinned-pgdata-$run_id'
has "captured ids initialised" 'net_id=; pg_id=; authd_id=; pg_volume_id='
has "attempted flags initialised" 'net_attempted=no; pg_attempted=no; authd_attempted=no; pg_volume_attempted=no'
has "preexisting flags initialised" 'net_preexisting=no; pg_preexisting=no; authd_preexisting=no; pg_volume_preexisting=no'
has "cleanup_errors initialised" 'cleanup_errors=none'

# Ownership helpers (exact-ID teardown, label-proven name recovery).
has "inspect absent only on no-such/not-found" "grep -qiE 'no such|not found'"
has "owned_labels requires run_id+launcher+owner_token" 'owned_labels() { [[ ${INSP_RUN:-} == "$run_id" && ${INSP_LAUNCHER:-} == "$launcher_label" && ${INSP_OWNER:-} == "$owner_token" ]]; }'
has "verify_created helper" 'verify_created() {'
has "teardown_resource helper" 'teardown_resource() {'
has "teardown_volume helper" 'teardown_volume() {'
has "removal by exact resolved id" 'docker rm -f "$resolved"'
has "volume removal by inspected id" 'docker volume rm "$INSP_ID"'
hasnt "no rm by planned pg name" 'docker rm -f "$pg"'
hasnt "no rm by planned authd name" 'docker rm -f "$authd"'
hasnt "no docker ps name counting" 'docker ps -a'
hasnt "no volume prune" 'docker volume prune'
hasnt "no network prune" 'docker network prune'
hasnt "no system prune" 'docker system prune'

# Ordering: token/state -> trap -> receipt -> precheck -> creates.
ordered "mkdir, then trap, then receipt, then precheck" \
  'mkdir -m700 "$out"' 'trap cleanup EXIT' '> "$out/pg-volume.txt"' 'inspect_object network "$net"'
ordered "owner_token generated before trap" \
  'owner_token=$(python3 -c' 'trap cleanup EXIT'
ordered "state initialised before trap" \
  'cleanup_errors=none' 'trap cleanup EXIT'
ordered "receipt before network create" \
  '> "$out/pg-volume.txt"' 'net_id=$(docker network create'
ordered "net attempted before create" \
  'net_attempted=yes' 'net_id=$(docker network create'
ordered "volume attempted before create" \
  'pg_volume_attempted=yes' 'docker volume create'
ordered "pg attempted before create" \
  'pg_attempted=yes' 'pg_id=$(docker run -d'
ordered "authd attempted before create" \
  'authd_attempted=yes' 'authd_id=$(docker run -d'
ordered "network and volume created before pg" \
  'net_id=$(docker network create' 'docker volume create' 'pg_id=$(docker run -d'

# Attribution receipt format.
has "pg-volume.txt receipt fields" 'run_id=%s\nvolume=%s\nnetwork=%s\npg_container=%s\nauthd_container=%s\nlauncher=%s\nowner_token=%s\n'

# Precheck records each planned name.
has "precheck network" 'inspect_object network "$net"'
has "precheck pg container" 'inspect_object container "$pg"'
has "precheck authd container" 'inspect_object container "$authd"'
has "precheck pg volume" 'inspect_object volume "$pg_volume"'
has "precheck net preexisting" 'net_preexisting=yes'
has "precheck pg preexisting" 'pg_preexisting=yes'
has "precheck authd preexisting" 'authd_preexisting=yes'
has "precheck volume preexisting" 'pg_volume_preexisting=yes'
has "precheck fails closed" '[[ $precheck_failed == no ]] || exit 1'

# Labelled creation, verification, mounts preventing anonymous volumes.
has "network create labels" 'docker network create --label "run_id=$run_id" --label "launcher=$launcher_label" --label "owner_token=$owner_token" "$net"'
has "volume create labels" 'docker volume create --label "run_id=$run_id" --label "launcher=$launcher_label" --label "owner_token=$owner_token" "$pg_volume"'
has "pg attaches to labelled network" '--network "$net"'
has "pg named-volume mount at data path" '--mount "type=volume,source=$pg_volume,target=/var/lib/postgresql/data"'
has "authd tmpfs at PG data path" '--tmpfs /var/lib/postgresql/data:size=16m'
has "network verified" 'verify_created network "$net_id"'
has "pg verified" 'verify_created container "$pg_id"'
has "authd verified" 'verify_created container "$authd_id"'
has "volume ownership guard before use" 'if [[ $INSP_STATE != ok || $INSP_ID != "$pg_volume" ]] || ! owned_labels; then'
has "volume id set only from inspect" 'pg_volume_id=$INSP_ID'
has "pg readiness by exact id" 'docker exec "$pg_id" pg_isready'
hasnt "pg readiness not by planned name" 'docker exec "$pg" pg_isready'

# Cleanup: preserved weed/scratch handling, ownership teardown order,
# pinned authroot helpers, state computation, receipt order, rc preserved.
has "cleanup untraps INT/TERM too" 'trap - EXIT INT TERM'
has "weed pid kill guarded" 'if [[ -n ${pid:-} ]]; then'
has "scratch removal" 'rm -rf -- "$out/native/scratch"'
ordered "cleanup teardown order authd, pg, volume, network" \
  'T_KEY=authd_container' 'T_KEY=pg_container' '  teardown_volume' 'T_KEY=network'
has "authroot rm helper kept" 'docker run --rm --user 0 --entrypoint rm -v "${authroot:-/nonexistent}:/a" "$pgimage" -rf /a'
has "authroot chown helper kept" 'docker run --rm --user 0 --entrypoint chown -v "${authroot:-/nonexistent}:/a" "$pgimage" "$(id -u):$(id -g)" /a'
has "authroot rmdir kept" 'rmdir -- "${authroot:-/nonexistent}"'
has "authroot_not_removed error" 'add_cleanup_error authroot_not_removed'
has "scratch_absent computed" 'scratch_absent=$(test ! -e "$out/native/scratch" && printf yes || printf no)'
has "listener probe kept" 'listener=0; (exec 3<>/dev/tcp/127.0.0.1/7481) 2>/dev/null && listener=1'
has "pg_volume_absent yes mapping" 'absent|not_created) pg_volume_absent=yes ;;'
has "pg_volume_absent unknown mapping" 'unknown) pg_volume_absent=unknown ;;'
has "cleanup failed state" 'cleanup_state=failed'
has "cleanup unknown state" 'cleanup_state=unknown'
has "cleanup stderr line preserves rc" 'echo "cleanup: status=$cleanup_state errors=$cleanup_errors (original exit status $rc preserved)" >&2'
has "cleanup always exits with original rc" 'exit "$rc"'
has "cleanup.txt receipt field order" 'pg_container=%s authd_container=%s listener7481=%s scratch_absent=%s authroot_absent=%s network=%s pg_volume=%s pg_volume_absent=%s run_id=%s pg_container_id=%s network_id=%s authd_container_id=%s pg_volume_id=%s pg_container_status=%s network_status=%s authd_container_status=%s pg_volume_status=%s cleanup=%s cleanup_errors=%s owner_token=%s\n'
has "cleanup.txt receipt id order" '"$pg_receipt_id" "$network_receipt_id" "$authd_receipt_id" "$pg_volume_receipt_id"'

# Preserved pinned-lane anchors.
has "weed sha256 pin" 'want_weed=b0e48a0d0bd26d206cc4e96b3edcfebded8086b47d77f619b9a676f4f51abd36'
has "go sha256 pin" 'want_go=da18191ddb7db8a9339816f3e2b54bdded8047cdc2a5d67059478f8d1595c43f'
has "postgres image-ID prefix pin" '[[ $pgimage == a3c40a6a77a9* ]]'
has "host toolchain extraction" 'tar -C "$out/goroot" -xzf "$gotar"'
has "published loopback pg port" '-p 127.0.0.1:"$pgport":5432'
has "host-side PG url" 'export PP09_PROTO_PG_URL="postgres://pp09proto:$pgpass@127.0.0.1:$pgport/postgres?sslmode=disable"'
has "pinned go env" 'export GOCACHE="$out/gocache" GOMODCACHE=/home/zutfen/go/pkg/mod GOTMPDIR="$out/gotmp" GOPATH="$out/gopath" HOME="$out"'
has "authroot mktemp prefix kept" 'authroot=$(mktemp -d /tmp/pp09pinned-auth.$$-XXXXXX)'
has "exit-status precedence vet>compile>suite" 'rc=$(( vet_rc != 0 ? vet_rc : (compile_rc != 0 ? compile_rc : suite_rc) ))'
has "INT trap 130" "trap 'exit 130' INT"
has "TERM trap 143" "trap 'exit 143' TERM"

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
