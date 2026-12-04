#!/usr/bin/env bash
# PP10 two-PostgreSQL disposable drill controller (issue #74).
#
# Provisions: docker network, pgA (live serving), pgB (restore target),
# a separately provisioned charter-ac host, and the drill test container.
# Coordinates snapshot / rollback / dump-restore / partition / restart
# actions with the running test through marker files.
#
# Usage: scripts/pp10_drill.sh [row-id...]   (default: all rows)
set -euo pipefail

REPO=$(cd "$(dirname "$0")/.." && git rev-parse --show-toplevel)
W=${PP10_DRILL_WORK:-/home/zutfen/charter-74-drill}
NET=charter74drill
PGPW=${PP10_DRILL_PG_PASSWORD:-test}
E=${PP10_DRILL_EVIDENCE:-/home/zutfen/charter-74-evidence}
ROWS=${*:-}

mkdir -p "$W"/{markers,acstore,out,snaps,build-cache}
rm -f "$W"/markers/*
# The AC store must start empty each run: the rig provisions it with fresh
# operator keys (root-owned leftovers from prior runs are removed in-container).
docker run --rm -v "$W/acstore":/store golang:1.26-bookworm sh -c 'rm -rf /store/*' >/dev/null 2>&1 || true

cleanup() {
  docker rm -f drill-go >/dev/null 2>&1 || true
  docker rm -f drill-ac >/dev/null 2>&1 || true
  docker rm -f drill-pgA drill-pgB >/dev/null 2>&1 || true
  docker network rm "$NET" >/dev/null 2>&1 || true
}
trap cleanup EXIT

log() { printf '[drill] %s\n' "$*"; }

wait_pg() {
  local c=$1 i
  # pg_isready can pass against the temporary server postgres starts during
  # initdb before shutting it down; poll a real query instead.
  for i in $(seq 1 60); do
    if docker exec "$c" psql -U charter -d charter -tAc 'SELECT 1' >/dev/null 2>&1; then return 0; fi
    sleep 0.5
  done
  log "postgres $c did not become ready"; exit 1
}

docker network create "$NET" >/dev/null 2>&1 || true

docker run -d --name drill-pgA --network "$NET" --network-alias pgA \
  -e POSTGRES_PASSWORD="$PGPW" -e POSTGRES_USER=charter -e POSTGRES_DB=charter \
  postgres:16 -c max_prepared_transactions=10 >/dev/null
docker run -d --name drill-pgB --network "$NET" --network-alias pgB \
  -e POSTGRES_PASSWORD="$PGPW" -e POSTGRES_USER=charter -e POSTGRES_DB=charter \
  postgres:16 -c max_prepared_transactions=10 >/dev/null
wait_pg drill-pgA
wait_pg drill-pgB

# The fixture migrates its own per-test schema on pgA; pgA's public schema
# must stay empty (the composition ACL check requires it). pgB needs only the
# cluster-level group roles the dump/restore grants reference; they are
# created idempotently without touching public.
docker exec -i drill-pgB psql -U charter -d charter -q -v ON_ERROR_STOP=1 <<'SQL'
DO $$ BEGIN
  CREATE ROLE charter_synthetic_inspection NOLOGIN;
EXCEPTION WHEN duplicate_object THEN NULL; END $$;
DO $$ BEGIN
  CREATE ROLE charter_synthetic_recovery NOLOGIN;
EXCEPTION WHEN duplicate_object THEN NULL; END $$;
SQL
log "pgB group roles provisioned (pgA left clean for the fixture) sysid=$(docker exec drill-pgB psql -U charter -d charter -tAc 'SELECT system_identifier::text FROM pg_control_system()' | tr -d '[:space:]')"

handle() {
  local name=$1
  case $name in
    keygen)
      local pub
      pub=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["operator_pub"])' "$W/markers/keygen.payload")
      docker run -d --name drill-ac --network "$NET" --network-alias ac \
        -v "$W/acstore":/store -v "$W/out":/ac \
        golang:1.26-bookworm /ac/charter-ac -store /store -addr :9091 \
        -deployment charter74-drill -operator-key "$pub" >/dev/null
      sleep 2
      log "charter-ac host provisioned"
      ;;
    q07-snapshot|q08-snapshot)
      SNAP=${name%%-*}
      docker stop drill-pgA >/dev/null
      rm -rf "$W/snaps/$SNAP"
      docker cp drill-pgA:/var/lib/postgresql/data "$W/snaps/$SNAP" 2>/dev/null || {
        docker start drill-pgA >/dev/null; log "snapshot failed"; exit 1; }
      docker start drill-pgA >/dev/null; wait_pg drill-pgA
      log "pgA snapshot taken ($SNAP)"
      ;;
    q07-rollback|q08-rollback)
      SNAP=${name%%-*}
      docker stop drill-pgA >/dev/null
      # Empty the data directory through a helper container (exec cannot run
      # on a stopped container), then restore the snapshot wholesale so no
      # post-snapshot WAL survives.
      docker run --rm --volumes-from drill-pgA golang:1.26-bookworm \
        sh -c 'rm -rf /var/lib/postgresql/data/*' >/dev/null 2>&1 || true
      docker cp "$W/snaps/$SNAP/." drill-pgA:/var/lib/postgresql/data/
      docker run --rm --volumes-from drill-pgA -v "$W/snaps/$SNAP":/snap --user 0:0 golang:1.26-bookworm chown -R 999:999 /var/lib/postgresql/data >/dev/null
      docker start drill-pgA >/dev/null; wait_pg drill-pgA
      log "pgA rolled back to the pre-revocation data directory ($SNAP)"
      ;;
    dump)
      python3 - "$W/markers/dump.payload" "$W/snaps/dump.sql" <<'PY'
import json, os, subprocess, sys
payload = json.load(open(sys.argv[1]))
out = sys.argv[2]
with open(out, "wb") as fh:
    subprocess.run(["docker", "exec", "drill-pgA", "pg_dump", "-U", "charter", "charter"], stdout=fh, check=True)
for role in payload["roles"]:
    group = role.get("group")
    grant = f" GRANT {group} TO {role['name']};" if group else ""
    sql = f"BEGIN; CREATE ROLE {role['name']} LOGIN PASSWORD '{role['password']}';{grant} EXCEPTION WHEN duplicate_object THEN NULL; END;"
    sql = "DO $$ " + f"BEGIN CREATE ROLE {role['name']} LOGIN PASSWORD '{role['password']}';{grant} EXCEPTION WHEN duplicate_object THEN NULL; END $$;"
    if os.environ.get("PP10_DEBUG"):
        print(f"create role {role['name']} pw={role['password']!r}")
    subprocess.run(["docker", "exec", "drill-pgB", "psql", "-U", "charter", "-d", "charter", "-c", sql], check=True, stdout=subprocess.DEVNULL)
    probe = subprocess.run(["docker", "exec", "-e", f"PGPASSWORD={role['password']}", "drill-pgB", "psql", "-U", role["name"], "-d", "postgres", "-h", "pgB", "-tAc", "SELECT 1"], capture_output=True, text=True)
    if probe.returncode != 0:
        print(f"ROLE AUTH PROBE FAILED for {role['name']}: {probe.stderr.strip()}")
chk = subprocess.run(["docker", "exec", "drill-pgB", "psql", "-U", "charter", "-d", "charter", "-tAc", "SELECT rolname FROM pg_roles WHERE rolname LIKE 'charter_syn_%'"], capture_output=True, text=True)
print(f"roles right after creation: {chk.stdout.strip()!r} err={chk.stderr.strip()!r}")
print("roles created on pgB")
PY
      docker exec drill-pgB psql -U charter -d charter -c 'DROP DATABASE IF EXISTS charter_copy' -q >/dev/null
      docker exec drill-pgB psql -U charter -d charter -c 'CREATE DATABASE charter_copy OWNER charter' -q >/dev/null
      docker exec -i drill-pgB psql -U charter -d charter_copy -q -v ON_ERROR_STOP=0 <"$W/snaps/dump.sql" >"$W/out/restore.log" 2>&1 || true
      docker exec drill-pgB psql -U charter -d charter -tAc "SELECT rolname FROM pg_roles WHERE rolname LIKE 'charter_syn_%'" > "$W/out/roles.txt"
      log "post-restore roles: $(tr '\n' ' ' < "$W/out/roles.txt")"
      echo "post-restore sysid: $(docker exec drill-pgB psql -U charter -d charter -tAc 'SELECT system_identifier::text FROM pg_control_system()')"
      log "pgA dumped and restored to pgB:charter_copy"
      ;;
    partition|measure-partition)
      docker network disconnect "$NET" drill-ac >/dev/null
      log "AC host partitioned from the network"
      ;;
    reunite|measure-reunite)
      docker network connect --alias ac "$NET" drill-ac >/dev/null
      sleep 1
      log "AC host reattached"
      ;;
    restart-ac)
      docker restart drill-ac >/dev/null
      sleep 2
      log "AC host restarted (durable store preserved)"
      ;;
    *)
      log "unknown marker: $name"; return 1
      ;;
  esac
  touch "$W/markers/$name.done"
}

# Build the AC binary first so the AC container can start on keygen.
docker run --rm -v "$REPO":/src -v /home/zutfen/go/pkg/mod:/mods \
  -v "$W/out":/out -w /src -e GOTOOLCHAIN=local -e GOMODCACHE=/mods \
  -e GOCACHE=/cache -e GOPROXY=off -e HOME=/cache \
  -v "$W/build-cache":/cache golang:1.26-bookworm \
  go build -o /out/charter-ac ./cmd/charter-ac
log "charter-ac binary built"

# Only the drill test runs by default; the in-process matrix is executed
# separately against its own fixture PostgreSQL.
RUNARGS="-run TestPP10ContinuityDrill"
if [ -n "$ROWS" ]; then
  RUNARGS="$RUNARGS/$(echo "$ROWS" | tr ' ' '|')"
fi

docker run --rm --name drill-go --network "$NET" \
  -v "$REPO":/src -v /home/zutfen/go/pkg/mod:/mods -v "$W/build-cache":/cache \
  -v "$W":/work -w /src \
  -e GOTOOLCHAIN=local -e GOMODCACHE=/mods -e GOCACHE=/cache -e GOPROXY=off -e HOME=/cache \
  -e "CHARTER_TEST_DATABASE_URL=postgres://charter:${PGPW}@pgA:5432/charter?sslmode=disable" \
  -e "PP10_DRILL_AC_URL=http://ac:9091" \
  -e "PP10_DRILL_STORE=/work/acstore" \
  -e "PP10_DRILL_MARKERS=/work/markers" \
  -e "PP10_DRILL_RESULTS=/work/out/drill-results.json" \
  -e "PP10_DRILL_COPY_URL=postgres://charter:${PGPW}@pgB:5432/charter_copy?sslmode=disable" \
  -e "PP10_DEBUG=${PP10_DEBUG:-}" \
  golang:1.26-bookworm \
  go test -tags "pp10continuity pp10drill" -count=1 -timeout 30m $RUNARGS ./internal/server/ \
  >"$W/out/drill-test.log" 2>&1 &
TESTPID=$!

while kill -0 $TESTPID 2>/dev/null; do
  for req in "$W"/markers/*.request; do
    [ -e "$req" ] || continue
    name=$(basename "$req" .request)
    if [ ! -e "$W/markers/$name.done" ]; then
      handle "$name" || exit 1
    fi
  done
  sleep 0.3
done
wait $TESTPID || { log "drill test FAILED"; tail -40 "$W/out/drill-test.log"; exit 1; }
log "drill test completed"

mkdir -p "$E"
cp "$W/out/drill-results.json" "$E/pp10-drill-results.json" 2>/dev/null || true
cp "$W/out/drill-test.log" "$E/pp10-drill-test.log"
log "results retained in $E"
