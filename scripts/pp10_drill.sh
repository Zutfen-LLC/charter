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
umask 077
CONTROLLER_UID=$(id -u)
CONTROLLER_GID=$(id -g)

REPO=$(cd "$(dirname "$0")/.." && git rev-parse --show-toplevel)
BASE_W=${PP10_DRILL_WORK:-/home/zutfen/charter-74-drill}
SHARED="${PP10_SHARED_CACHE:-$BASE_W/shared}"
GOCACHE_DIR="${PP10_SHARED_GOCACHE_DIR:-$SHARED/gocache}"
BIN_DIR="${PP10_SHARED_BIN_DIR:-$SHARED/bin}"
# Shared artifacts are reused across attempts, so their root gets the same
# custody check as the attempt base (see owned_base in pp10_snapshot.py):
# refuse symlinked or foreign-owned components, create owner-only, and
# fail closed with exit 2 rather than falling back to a per-attempt cache.
ensure_shared_root() {
  local target=$1 current='' component remainder owner absolute=0
  if [[ -z $target ]]; then
    printf '[drill] refusing empty shared root\n' >&2
    exit 2
  fi
  # Match owned_base (pp10_snapshot.py): lexically absolutize first, so
  # '.'/'..' components and relative overrides resolve the same way.
  if ! target=$(python3 -c "import os,sys; print(os.path.abspath(sys.argv[1]))" "$target"); then
    printf '[drill] refusing shared root with unsafe component: %s\n' "$target" >&2
    exit 2
  fi
  if [[ $target == /* ]]; then absolute=1; fi
  remainder=${target#/}
  while [[ -n $remainder ]]; do
    if [[ $remainder == */* ]]; then
      component=${remainder%%/*}
      remainder=${remainder#*/}
    else
      component=$remainder
      remainder=''
    fi
    [[ -n $component ]] || continue
    if [[ $component == '.' || $component == '..' ]]; then
      printf '[drill] refusing shared root with unsafe component: %s\n' "$target" >&2
      exit 2
    fi
    if [[ $absolute -eq 1 ]]; then
      current="$current/$component"
    elif [[ -n $current ]]; then
      current="$current/$component"
    else
      current=$component
    fi
    if [[ -L $current ]]; then
      printf '[drill] refusing symlinked shared root: %s\n' "$current" >&2
      exit 2
    fi
    if [[ -e $current && ! -d $current ]]; then
      printf '[drill] refusing non-directory shared root: %s\n' "$current" >&2
      exit 2
    fi
    if [[ -e $current ]]; then
      owner=$(stat -c %u "$current")
      if [[ $owner != "$CONTROLLER_UID" && $owner != "0" ]]; then
        printf '[drill] refusing foreign-owned shared root: %s\n' "$current" >&2
        exit 2
      fi
    fi
  done
  if [[ -z $current ]]; then
    printf '[drill] refusing empty shared root\n' >&2
    exit 2
  fi
  if ! mkdir -p -m 700 "$target"; then
    printf '[drill] refusing unavailable shared root: %s\n' "$target" >&2
    exit 2
  fi
  if [[ -L $target || ! -d $target || $(stat -c %u "$target") != "$CONTROLLER_UID" ]]; then
    printf '[drill] refusing symlinked or foreign-owned shared root: %s\n' "$target" >&2
    exit 2
  fi
  chmod 700 "$target" || { printf '[drill] refusing shared root that cannot be secured: %s\n' "$target" >&2; exit 2; }
}
ensure_shared_root "$SHARED"
ensure_shared_root "$GOCACHE_DIR"
ensure_shared_root "$BIN_DIR"
NET=charter74drill
PGA=drill-pgA
PGB=drill-pgB
AC=drill-ac
GO=drill-go
if [[ -n ${PP10_DRILL_NAMESPACE:-} ]]; then
  if [[ ! $PP10_DRILL_NAMESPACE =~ ^[a-z0-9][a-z0-9-]{0,31}$ ]]; then
    printf '[drill] invalid resource namespace\n' >&2
    exit 2
  fi
  NET=$PP10_DRILL_NAMESPACE-net
  PGA=$PP10_DRILL_NAMESPACE-pgA
  PGB=$PP10_DRILL_NAMESPACE-pgB
  AC=$PP10_DRILL_NAMESPACE-ac
  GO=$PP10_DRILL_NAMESPACE-go
fi
PGPW=${PP10_DRILL_PG_PASSWORD:-test}
E=${PP10_DRILL_EVIDENCE:-/home/zutfen/charter-74-evidence}
ROWS=${*:-}
for row in "$@"; do
  if [[ ! "$row" =~ ^[A-Za-z0-9][A-Za-z0-9_-]*$ ]]; then
    printf '[drill] invalid literal row id\n' >&2
    exit 2
  fi
done
HEAD=$(git -C "$REPO" rev-parse HEAD)
EXPECTED=${PP10_EXPECT_HEAD:-}
if [ -z "$EXPECTED" ] || [ "$HEAD" != "$EXPECTED" ]; then
  printf '[drill] expected-head pin required and must equal %s\n' "$HEAD" >&2
  exit 2
fi
if [ -n "$(git -C "$REPO" status --porcelain=v1)" ]; then
  printf '[drill] refusing dirty worktree: %s\\n' "$REPO" >&2
  exit 2
fi
RUN_ID="$(date -u +%Y%m%dT%H%M%SZ)-$$-$(openssl rand -hex 8)"
VOL_A="pp10-$RUN_ID-pga"
VOL_B="pp10-$RUN_ID-pgb"
W="$BASE_W/attempt-$RUN_ID"
ACSTORE="$BASE_W/acstore-$RUN_ID"
PRIVATE="$BASE_W/private-$RUN_ID"
for resource in "$NET" "$PGA" "$PGB" "$AC" "$GO"; do
  if docker inspect "$resource" >/dev/null 2>&1; then
    printf '[drill] refusing pre-existing resource: %s\\n' "$resource" >&2
    exit 2
  fi
done
OWN_NET=0
OWN_PGA=0
OWN_PGB=0
OWN_AC=0
OWN_GO=0
VOL_A_CLAIM=0
VOL_B_CLAIM=0

# Stream the helper from the immutable Git object, not the mutable checkout.
git -C "$REPO" show "$HEAD:scripts/pp10_snapshot.py" | \
  PP10_PRIVATE_PG_PASSWORD="$PGPW" python3 - prepare \
    --repo "$REPO" --head "$HEAD" --base "$BASE_W" --run-id "$RUN_ID"
SOURCE="$BASE_W/source-$RUN_ID"
verify_source_snapshot() {
  python3 "$SOURCE/scripts/pp10_snapshot.py" verify \
    --source "$SOURCE" --manifest "$W/out/source-manifest.json"
}
verify_selected_rows() {
  python3 - "$W/out/drill-results.json" "$HEAD" "$@" <<'PY'
import json
import sys
from collections import Counter

def refuse(reason):
    raise SystemExit("row coverage refused: " + reason)

try:
    with open(sys.argv[1]) as handle:
        rows = json.load(handle)
except (OSError, ValueError):
    refuse("missing or malformed result file")
if not isinstance(rows, list) or not rows:
    refuse("no executed rows")
if any(not isinstance(row, dict) or not isinstance(row.get("id"), str) or not row["id"] for row in rows):
    refuse("invalid row identities")
actual = Counter(row["id"] for row in rows)
if any(count != 1 for count in actual.values()):
    refuse("duplicate execution identities")
wanted = sys.argv[3:]
if wanted and actual != Counter(wanted):
    refuse("requested and executed populations differ")
if any(row.get("producer_sha") != sys.argv[2] or row.get("execution_status") != "assertions_passed" for row in rows):
    refuse("stale, failed or skipped row")
print("verified executed row population: " + ", ".join(actual))
PY
}
# The AC store must start empty each run: the rig provisions it with fresh
# operator keys (root-owned leftovers from prior runs are removed in-container).
test -z "$(docker ps -q --filter "name=^/$AC$")"

preserve_attempt() {
  python3 - "$SOURCE/scripts/pp10_snapshot.py" "$E" <<'PY' || return 1
import importlib.util, sys
spec = importlib.util.spec_from_file_location('snapshot', sys.argv[1])
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
module.owned_base(sys.argv[2])
PY
  ATTEMPT_E="$E/pp10-drill-$RUN_ID"
  if ! mkdir -m 700 "$ATTEMPT_E" 2>/dev/null; then return 1; fi
  for file in "$W"/out/*; do
    [ -f "$file" ] || continue
    file=${file##*/}
    # The charter-ac binary is referenced by sha256 in build-identity.json
    # and kept once in the shared store; do not copy it per attempt.
    if [ "$file" = "charter-ac" ]; then continue; fi
    if [ -f "$W/out/$file" ]; then
      cp -- "$W/out/$file" "$ATTEMPT_E/$file" || return 1
      chmod 600 "$ATTEMPT_E/$file" || return 1
    fi
  done
  # Write the completion marker only after every artifact was copied.
  printf '%s\n' "$HEAD" > "$ATTEMPT_E/producer.sha" || return 1
  return 0
}
cleanup() {
  local rc=$? cleanup_failed=0 resource label inventory retained_bytes retained_attempt_bytes_partial
  trap - EXIT
  # Remove only this invocation's exact staging directory if one is still
  # present (pattern-bound under BIN_DIR, mirroring
  # cleanup_own_build_staging); residue left by a killed builder is
  # preserved for attribution and never swept here.
  if [ -n "${BUILD_STAGING_DIR:-}" ] && [ -d "$BUILD_STAGING_DIR" ] && [ ! -L "$BUILD_STAGING_DIR" ]; then
    case "$BUILD_STAGING_DIR" in
      "$BIN_DIR"/.charter-ac-staging-*) rm -rf -- "$BUILD_STAGING_DIR" || cleanup_failed=1 ;;
    esac
  fi
  # Release the publish lock if still held (e.g. an unguarded failure
  # under the lock), so cleanup never blocks other identities on it.
  if [ "${STORE_LOCK_HELD:-0}" = 1 ]; then
    flock -u 9 2>/dev/null || true
    exec 9>&-
    STORE_LOCK_HELD=0
  fi
  for resource in "$GO" "$AC" "$PGA" "$PGB"; do
    if [ "$(docker inspect -f '{{ index .Config.Labels "pp10-run" }}' "$resource" 2>/dev/null || true)" = "$RUN_ID" ]; then
      if ! docker rm -fv "$resource" >/dev/null; then
        printf '[drill] failed to remove owned container %s\n' "$resource" >&2
        cleanup_failed=1
      fi
    fi
  done
  if [ -n "${TESTPID:-}" ]; then wait "$TESTPID" 2>/dev/null || true; fi
  for resource in "$VOL_A" "$VOL_B"; do
    if [ "$resource" = "$VOL_A" ]; then claim=$VOL_A_CLAIM; else claim=$VOL_B_CLAIM; fi
    [ "$claim" = 1 ] || continue
    label=$(docker volume inspect -f '{{ index .Labels "pp10-run" }}' "$resource" 2>/dev/null || true)
    if [ "$label" = "$RUN_ID" ]; then
      if ! docker volume rm "$resource" >/dev/null; then
        printf '[drill] failed to remove owned volume %s\n' "$resource" >&2
        cleanup_failed=1
      fi
    fi
  done
  if [ "$(docker network inspect -f '{{ index .Labels "pp10-run" }}' "$NET" 2>/dev/null || true)" = "$RUN_ID" ]; then
    if ! docker network rm "$NET" >/dev/null; then
      printf '[drill] failed to remove owned network %s\n' "$NET" >&2
      cleanup_failed=1
    fi
  fi
  # Measure retained bytes before writing the readback so a du failure
  # (unreadable docker-cp trees) sets cleanup_failed before cleanup_exit
  # is recorded. Capturing into a variable propagates the pipeline status
  # under pipefail; printf of a command substitution did not.
  retained_attempt_bytes_partial=0
  if ! retained_bytes=$(du -sb "$W" | cut -f1); then
    cleanup_failed=1
    retained_attempt_bytes_partial=1
  fi
  # Failed inventories are unknown, not proof of absence.
  {
    printf 'run=%s\nprimary_exit=%s\n' "$RUN_ID" "$rc"
    for resource in "$GO" "$AC" "$PGA" "$PGB"; do
      if ! inventory=$(docker container ls -a --format '{{.Names}}'); then cleanup_failed=1; printf 'container %s inventory-error\n' "$resource"; continue; fi
      if printf '%s\n' "$inventory" | grep -Fxq -- "$resource"; then cleanup_failed=1; printf 'container %s PRESENT\n' "$resource"; else printf 'container %s absent\n' "$resource"; fi
    done
    if ! inventory=$(docker network ls --format '{{.Name}}'); then cleanup_failed=1; printf 'network %s inventory-error\n' "$NET";
    elif printf '%s\n' "$inventory" | grep -Fxq -- "$NET"; then cleanup_failed=1; printf 'network %s PRESENT\n' "$NET"; else printf 'network %s absent\n' "$NET"; fi
    if ! inventory=$(docker volume ls --format '{{.Name}}'); then cleanup_failed=1; printf 'volumes inventory-error\n';
    else
      for resource in "$VOL_A" "$VOL_B"; do
        if printf '%s\n' "$inventory" | grep -Fxq -- "$resource"; then cleanup_failed=1; printf 'volume %s PRESENT\n' "$resource"; else printf 'volume %s absent\n' "$resource"; fi
      done
    fi
    printf 'cleanup_exit=%s\n' "$cleanup_failed"
  } > "$W/out/cleanup-readback.txt" || cleanup_failed=1
  if [ -n "$retained_bytes" ]; then
    printf 'retained_attempt_bytes=%s\n' "$retained_bytes" >>"$W/out/cleanup-readback.txt" || cleanup_failed=1
  fi
  if [ "$retained_attempt_bytes_partial" = 1 ]; then
    printf 'retained_attempt_bytes_partial=1\n' >>"$W/out/cleanup-readback.txt" || cleanup_failed=1
  fi
  if ! preserve_attempt; then
    printf '[drill] failed to preserve attempt %s\n' "$RUN_ID" >&2
    cleanup_failed=1
  fi
  printf '[drill] primary_exit=%s cleanup_exit=%s\n' "$rc" "$cleanup_failed" >&2
  if [ "$rc" -ne 0 ]; then exit "$rc"; fi
  exit "$cleanup_failed"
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

network_args=(--internal --label "pp10-run=$RUN_ID")
if [[ -n ${PP10_DRILL_SUBNET:-} ]]; then
  network_args+=(--subnet "$PP10_DRILL_SUBNET")
fi
docker network create "${network_args[@]}" "$NET" >/dev/null
OWN_NET=1

for resource in "$VOL_A" "$VOL_B"; do
  if docker volume inspect "$resource" >/dev/null 2>&1; then
    printf '[drill] refusing pre-existing volume %s\n' "$resource" >&2; exit 2
  fi
  if [ "$resource" = "$VOL_A" ]; then VOL_A_CLAIM=1; else VOL_B_CLAIM=1; fi
  created=$(docker volume create --label "pp10-run=$RUN_ID" "$resource")
  [ "$created" = "$resource" ] || { printf '[drill] volume identity mismatch\n' >&2; exit 1; }
  [ "$(docker volume inspect -f '{{.Name}} {{ index .Labels "pp10-run" }}' "$resource")" = "$resource $RUN_ID" ] || {
    printf '[drill] volume ownership verification failed %s\n' "$resource" >&2; exit 1; }
  printf 'volume %s pp10-run=%s\n' "$resource" "$RUN_ID" >> "$W/out/volume-ownership.txt"
done

# Create an attempt-local CA plus role-separated server/client certificates.
# Private keys remain in the owner-only attempt directory and are never logged.
openssl req -x509 -newkey rsa:3072 -nodes -days 1 -subj /CN=charter74-drill-ca \
  -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign,cRLSign' \
  -keyout "$PRIVATE/tls/ca-key.pem" -out "$PRIVATE/tls/ca.pem" >/dev/null 2>&1
openssl req -newkey rsa:3072 -nodes -subj /CN=ac \
  -keyout "$PRIVATE/tls/server-key.pem" -out "$PRIVATE/tls/server.csr" >/dev/null 2>&1
printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nsubjectAltName=DNS:ac\nextendedKeyUsage=serverAuth\n' > "$PRIVATE/tls/server.ext"
openssl x509 -req -in "$PRIVATE/tls/server.csr" -CA "$PRIVATE/tls/ca.pem" -CAkey "$PRIVATE/tls/ca-key.pem" \
  -CAcreateserial -days 1 -extfile "$PRIVATE/tls/server.ext" -out "$PRIVATE/tls/server.pem" >/dev/null 2>&1
openssl req -newkey rsa:3072 -nodes -subj /CN=charter74-drill-client \
  -keyout "$PRIVATE/tls/client-key.pem" -out "$PRIVATE/tls/client.csr" >/dev/null 2>&1
printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n' > "$PRIVATE/tls/client.ext"
openssl x509 -req -in "$PRIVATE/tls/client.csr" -CA "$PRIVATE/tls/ca.pem" -CAkey "$PRIVATE/tls/ca-key.pem" \
  -CAcreateserial -days 1 -extfile "$PRIVATE/tls/client.ext" -out "$PRIVATE/tls/client.pem" >/dev/null 2>&1
chmod 600 "$PRIVATE/tls"/*-key.pem "$PRIVATE/tls/ca-key.pem"
cp "$PRIVATE/tls/ca.pem" "$PRIVATE/tls/client.pem" "$PRIVATE/tls/client-key.pem" "$W/client-tls/"
chmod 600 "$W/client-tls/"*

docker run -d --name "$PGA" --label "pp10-run=$RUN_ID" --network "$NET" --network-alias pgA \
  -v "$VOL_A:/var/lib/postgresql/data" \
  --env-file "$PRIVATE/postgres.env" \
  postgres:16 -c max_prepared_transactions=10 >/dev/null
OWN_PGA=1
docker run -d --name "$PGB" --label "pp10-run=$RUN_ID" --network "$NET" --network-alias pgB \
  -v "$VOL_B:/var/lib/postgresql/data" \
  --env-file "$PRIVATE/postgres.env" \
  postgres:16 -c max_prepared_transactions=10 >/dev/null
OWN_PGB=1
wait_pg "$PGA"
wait_pg "$PGB"
# Authenticate over TCP with the actual private credential before any row.
for endpoint in pgA pgB; do
  docker run --rm --network "$NET" --env-file "$PRIVATE/postgres.env" \
    -e "PGHOST=$endpoint" postgres:16 psql -XAt -v ON_ERROR_STOP=1 \
    -c 'SELECT current_database(),system_identifier::text FROM pg_control_system()' \
    > "$W/out/database-preflight-$endpoint.txt"
done
python3 - "$W/out" <<'PY'
import json, pathlib, sys
root = pathlib.Path(sys.argv[1])
identities = {}
for name in ('pgA', 'pgB'):
    fields = (root / ('database-preflight-' + name + '.txt')).read_text().strip().split('|')
    if len(fields) != 2 or fields[0] != 'charter' or not fields[1].isdigit():
        raise SystemExit('database identity/authentication preflight refused')
    identities[name] = {'database': fields[0], 'system_identifier': fields[1]}
if identities['pgA']['system_identifier'] == identities['pgB']['system_identifier']:
    raise SystemExit('independent PostgreSQL rollback-domain identity preflight refused')
(root / 'database-preflight.json').write_text(json.dumps(identities, indent=2) + '\n')
PY

# The fixture migrates its own per-test schema on pgA; pgA's public schema
# must stay empty (the composition ACL check requires it). pgB needs only the
# cluster-level group roles the dump/restore grants reference; they are
# created idempotently without touching public.
docker exec -i "$PGB" psql -U charter -d charter -q -v ON_ERROR_STOP=1 <<'SQL'
DO $$ BEGIN
  CREATE ROLE charter_synthetic_inspection NOLOGIN;
EXCEPTION WHEN duplicate_object THEN NULL; END $$;
DO $$ BEGIN
  CREATE ROLE charter_synthetic_recovery NOLOGIN;
EXCEPTION WHEN duplicate_object THEN NULL; END $$;
SQL
log "pgB group roles provisioned (pgA left clean for the fixture) sysid=$(docker exec "$PGB" psql -U charter -d charter -tAc 'SELECT system_identifier::text FROM pg_control_system()' | tr -d '[:space:]')"

handle() {
  local name=$1
  case $name in
    keygen)
      local pub
      pub=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["operator_pub"])' "$W/markers/keygen.payload")
      docker run -d --name "$AC" --label "pp10-run=$RUN_ID" --network "$NET" --network-alias ac \
        -v "$ACSTORE":/store -v "$W/out":/ac:ro -v "$PRIVATE/tls":/tls:ro \
        golang:1.26-bookworm /ac/charter-ac -store /store -addr :9091 \
        -deployment charter74-drill -operator-key "$pub" \
        -tls-cert /tls/server.pem -tls-key /tls/server-key.pem -tls-client-ca /tls/ca.pem >/dev/null
      OWN_AC=1
      sleep 2
      docker cp "$AC:/store/genesis.json" "$W/public/genesis.json" >/dev/null
      chmod 600 "$W/public/genesis.json"
      log "charter-ac host provisioned with verified mTLS; only public genesis shared"
      ;;
    q07-snapshot|q08-snapshot|q07r-snapshot)
      # q07r-* targets the restored-copy instance (pgB) for the accepted
      # Q-07 row; every other snapshot/rollback marker targets pgA.
      SNAP=${name%%-*}
      PG=$PGA
      if [[ $name == q07r-* ]]; then PG=$PGB; fi
      docker stop "$PG" >/dev/null
      rm -rf "$W/snaps/$SNAP"
      docker cp "$PG:/var/lib/postgresql/data" "$W/snaps/$SNAP" 2>/dev/null || {
        docker start "$PG" >/dev/null; log "snapshot failed"; exit 1; }
      docker start "$PG" >/dev/null; wait_pg "$PG"
      log "$PG snapshot taken ($SNAP)"
      ;;
    q07-rollback|q08-rollback|q07r-rollback)
      SNAP=${name%%-*}
      PG=$PGA
      if [[ $name == q07r-* ]]; then PG=$PGB; fi
      docker stop "$PG" >/dev/null
      # Empty the data directory through a helper container (exec cannot run
      # on a stopped container), then restore the snapshot wholesale so no
      # post-snapshot WAL survives.
      docker run --rm --network none --volumes-from "$PG" golang:1.26-bookworm \
        sh -ec 'find /var/lib/postgresql/data -mindepth 1 -maxdepth 1 -exec rm -rf -- {} +' >/dev/null
      docker cp "$W/snaps/$SNAP/." "$PG:/var/lib/postgresql/data/"
      docker run --rm --volumes-from "$PG" -v "$W/snaps/$SNAP":/snap --user 0:0 golang:1.26-bookworm chown -R 999:999 /var/lib/postgresql/data >/dev/null
      docker start "$PG" >/dev/null; wait_pg "$PG"
      log "$PG rolled back to the pre-revocation data directory ($SNAP)"
      ;;
    dump|q07l-dump)
      # q07l-dump is the Q-07 supported logical-restore qualification arm:
      # it captures the strict archive of the restored-copy image itself
      # (pgB:charter_copy) at the exact pre-revocation checkpoint and
      # validates the cluster-wide fixture logins the archive's grants
      # reference. It restores nothing — the granted lineage stays bound
      # to exactly one database, and the supported logical replacement of
      # that same bound database from this archive is the separate
      # q07l-replace arm, run only after the revocation and the fixture's
      # serving quiesce. The legacy dump arm still restores pgA:charter
      # into pgB:charter_copy.
      local src_host src_db target_db restore_log
      if [[ $name == q07l-* ]]; then
        src_host=$PGB
        src_db=charter_copy
        target_db=
        restore_log=
      else
        src_host=$PGA
        src_db=charter
        target_db=charter_copy
        restore_log="$W/out/restore.log"
      fi
      python3 - "$W/markers/$name.payload" "$W/snaps/${name%%-*}.custom" "$src_host" "$src_db" "$PGB" "$RUN_ID" <<'PY'
import json, re, subprocess, sys
payload = json.load(open(sys.argv[1]))
out, src_host, src_db, pgb, run_id = sys.argv[2:7]
if not re.fullmatch(r'[a-zA-Z0-9-]+', run_id):
    raise SystemExit('invalid drill identity')
role_owner = f'pp10 archive fixture: {run_id}'
psql = ['docker', 'exec', '-i', pgb, 'psql', '-X', '-v', 'ON_ERROR_STOP=1', '-U', 'charter', '-d', 'charter']
schema = payload['schema']
if not re.fullmatch(r'[a-z_][a-z0-9_]*', schema):
    raise SystemExit('invalid fixture schema')
with open(out, 'wb') as fh:
    subprocess.run(['docker', 'exec', src_host, 'pg_dump', '-U', 'charter', '-Fc', '-n', schema, src_db], stdout=fh, check=True)
# Only named, non-login fixture roles can be referenced by migration ACLs.
groups = ('charter_evidence_app', 'charter_workspace_app', 'charter_budget_app', 'charter_records_app')
for group in groups:
    sql = f'DO $$ BEGIN CREATE ROLE {group} NOLOGIN; EXCEPTION WHEN duplicate_object THEN NULL; END $$;'
    subprocess.run(['docker', 'exec', pgb, 'psql', '-X', '-v', 'ON_ERROR_STOP=1', '-U', 'charter', '-d', 'charter', '-c', sql], stdout=subprocess.DEVNULL, check=True)
# Reject all group drift, including every parent edge regardless of INHERIT
# or SET options. A parentless group cannot reach any transitive parent.
for group in (*groups, 'charter_synthetic_inspection', 'charter_synthetic_recovery'):
    query = f"""SELECT CASE WHEN NOT r.rolcanlogin AND r.rolinherit AND NOT r.rolsuper
        AND NOT r.rolcreatedb AND NOT r.rolcreaterole AND NOT r.rolreplication
        AND NOT r.rolbypassrls AND r.rolconnlimit=-1 AND r.rolvaliduntil IS NULL
        AND NOT EXISTS (SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid)
        THEN 'owned' ELSE 'conflict' END FROM pg_roles r WHERE r.rolname='{group}'"""
    check = subprocess.run(psql + ['-Atq'], input=query, capture_output=True, text=True)
    if check.returncode or check.stdout.strip() not in ('owned', 'conflict'):
        raise SystemExit('fixture group catalog validation failed (diagnostic suppressed)')
    if check.stdout.strip() != 'owned':
        raise SystemExit('refusing conflicting fixture group')
for role in payload['roles']:
    name, password, group = role['name'], role['password'], role.get('group')
    if len(name) > 63 or not re.fullmatch(r'charter_syn_[a-z0-9_]+', name) or not re.fullmatch(r'[a-zA-Z0-9_-]+', password):
        raise SystemExit('invalid synthetic login metadata')
    if group not in (None, 'charter_synthetic_inspection', 'charter_synthetic_recovery'):
        raise SystemExit('invalid synthetic group')
    def role_state():
        membership = 'count(*)=0' if group is None else (
            f"count(*)=1 AND coalesce(bool_and(g.rolname='{group}' "
            "AND NOT m.admin_option AND m.inherit_option AND m.set_option),false)")
        query = f"""SELECT CASE WHEN r.rolcanlogin AND r.rolinherit AND NOT r.rolsuper
            AND NOT r.rolcreatedb AND NOT r.rolcreaterole AND NOT r.rolreplication
            AND NOT r.rolbypassrls AND r.rolconnlimit=-1 AND r.rolvaliduntil IS NULL
            AND shobj_description(r.oid, 'pg_authid')='{role_owner}'
            AND (SELECT {membership} FROM pg_auth_members m JOIN pg_roles g ON g.oid=m.roleid WHERE m.member=r.oid)
            THEN 'owned' ELSE 'conflict' END FROM pg_roles r WHERE r.rolname='{name}'"""
        check = subprocess.run(psql + ['-Atq'], input=query, capture_output=True, text=True)
        if check.returncode or check.stdout.strip() not in ('', 'owned', 'conflict'):
            raise SystemExit('role catalog validation failed (diagnostic suppressed)')
        return check.stdout.strip()

    state = role_state()
    if not state:
        grant = f' GRANT {group} TO {name};' if group else ''
        sql = f"BEGIN; CREATE ROLE {name} LOGIN PASSWORD '{password}'; COMMENT ON ROLE {name} IS '{role_owner}';{grant} COMMIT;"
        created = subprocess.run(psql, input=sql, text=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if created.returncode:
            raise SystemExit('role provisioning failed (diagnostic suppressed)')
        state = role_state()
    if state != 'owned':
        raise SystemExit('refusing conflicting synthetic login')
    # Feed the validated synthetic secret over the exec stdin stream, never
    # Docker argv. The environment exists only in the disposable container
    # process; no password file is created or retained.
    try:
        probe = subprocess.run(
            ['docker', 'exec', '-i', pgb, 'sh', '-ec',
             'IFS= read -r PGPASSWORD; export PGPASSWORD; exec psql -U "$1" -d postgres -h pgB -tAc "SELECT 1"',
             'role-probe', name], input=password + '\n', text=True,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except OSError:
        raise SystemExit('role authentication probe failed (diagnostic suppressed)')
    if probe.returncode:
        raise SystemExit('role authentication probe failed (diagnostic suppressed)')
PY
      if [[ $name != q07l-* ]]; then
        docker exec "$PGB" psql -X -v ON_ERROR_STOP=1 -U charter -d charter -c "DROP DATABASE IF EXISTS $target_db" -q >/dev/null
        docker exec "$PGB" psql -X -v ON_ERROR_STOP=1 -U charter -d charter -c "CREATE DATABASE $target_db OWNER charter" -q >/dev/null
        docker exec -i "$PGB" pg_restore --exit-on-error -U charter -d "$target_db" <"$W/snaps/${name%%-*}.custom" >"$restore_log" 2>&1
        log "schema archive restored to pgB:$target_db with errors fatal"
      else
        log "supported logical archive of pgB:charter_copy captured at the checkpoint (no restore, no second database)"
      fi
      ;;
    q07l-replace)
      # Supported logical replacement of the already-bound serving database
      # (pgB:charter_copy) from its own captured checkpoint archive: drop,
      # recreate with the same name and owner on the same pgB image, and
      # pg_restore with errors fatal. The drop carries no force option and
      # fails closed while any session or prepared transaction remains, so
      # this arm only runs after the fixture positively quiesced the
      # database. The independent AC host and the lineage custody are
      # never touched, and nothing is provisioned to a second database.
      docker exec "$PGB" psql -X -v ON_ERROR_STOP=1 -U charter -d charter -c "DROP DATABASE charter_copy" -q >/dev/null
      docker exec "$PGB" psql -X -v ON_ERROR_STOP=1 -U charter -d charter -c "CREATE DATABASE charter_copy OWNER charter" -q >/dev/null
      docker exec -i "$PGB" pg_restore --exit-on-error -U charter -d charter_copy <"$W/snaps/q07l.custom" >"$W/out/q07l-restore.log" 2>&1
      log "pgB:charter_copy logically replaced from the checkpoint archive with errors fatal"
      ;;
    partition|measure-partition)
      docker network disconnect "$NET" "$AC" >/dev/null
      log "AC host partitioned from the network"
      ;;
    reunite|measure-reunite)
      docker network connect --alias ac "$NET" "$AC" >/dev/null
      sleep 1
      log "AC host reattached"
      ;;
    restart-ac)
      docker restart "$AC" >/dev/null
      sleep 2
      log "AC host restarted (durable store preserved)"
      ;;
    q10-ac-snapshot)
      # The Q-10 surfaces row rolls the AC's durable store back below the
      # PostgreSQL acked position. The store is written by the AC container
      # (root), so the copy goes through the docker daemon like the pgA
      # snapshots: stop, docker cp out, restart.
      docker stop "$AC" >/dev/null
      rm -rf "$W/ac-snapshot"
      docker cp "$AC:/store" "$W/ac-snapshot" 2>/dev/null || {
        docker start "$AC" >/dev/null; log "ac snapshot failed"; exit 1; }
      docker start "$AC" >/dev/null
      sleep 2
      log "AC store snapshot taken (q10)"
      ;;
    q10-ac-restore)
      # Empty the live store through a helper container (exec cannot run on
      # a stopped container), restore the snapshot wholesale, restart the
      # AC on it — the physical rollback the row asserts.
      docker stop "$AC" >/dev/null
      docker run --rm --network none --volumes-from "$AC" golang:1.26-bookworm \
        sh -ec 'find /store -mindepth 1 -maxdepth 1 -exec rm -rf -- {} +' >/dev/null
      docker cp "$W/ac-snapshot/." "$AC:/store/"
      docker start "$AC" >/dev/null
      sleep 2
      log "AC store restored to the pre-append snapshot (q10)"
      ;;
    *)
      log "unknown marker: $name"; return 1
      ;;
  esac
  rm -f "$W/markers/$name.request"
  touch "$W/markers/$name.done"
}

# Build the AC binary first so the AC container can start on keygen.
verify_source_snapshot
BINARY_SHA256=""
BINARY_STORE_PATH=""
LINK_MODE=""
BUILD_STAGING_DIR=""
BUILD_TMP=""
BUILT_SHA256=""
VERIFIED_SHA256=""
STORE_LOCK_HELD=0
BUILD_IMAGE="${PP10_BUILD_IMAGE:-golang:1.26-bookworm}"
BUILD_GOFLAGS="${PP10_BUILD_GOFLAGS:-}"
# Resolve the complete build-input identity from the same image and
# toolchain that will perform the build, and key cache reuse by that
# identity (never by HEAD alone). Fail closed (exit 2) on any ambiguous
# input so a changed image, toolchain, platform, or flag set at the same
# commit cannot silently hit a stale cache entry.
if [[ -z $BUILD_IMAGE || $BUILD_IMAGE == *[[:space:]]* || $BUILD_IMAGE == -* ]]; then
  printf '[drill] refusing ambiguous build image identity\n' >&2
  exit 2
fi
# Resolve the reference once (this pulls the image if absent), then pin
# every subsequent probe and the build itself to the inspected image
# ID. Running by the mutable tag instead would let a concurrent
# retag/pull mix identity fields from different images.
if ! docker run --rm --user "$CONTROLLER_UID:$CONTROLLER_GID" -v "$SOURCE":/src:ro -v /home/zutfen/go/pkg/mod:/mods \
    -v "$GOCACHE_DIR":/gocache -v "$W/build-home":/build-home -w /src \
    -e GOTOOLCHAIN=local -e GOMODCACHE=/mods -e GOCACHE=/gocache -e GOPROXY=off -e HOME=/build-home \
    "$BUILD_IMAGE" go version >/dev/null 2>&1; then
  printf '[drill] refusing unresolved Go toolchain version\n' >&2
  exit 2
fi
if ! BUILD_IMAGE_ID=$(docker image inspect --format '{{.Id}}' "$BUILD_IMAGE" 2>/dev/null) || [[ ! $BUILD_IMAGE_ID =~ ^sha256:[0-9a-f]{64}$ ]]; then
  printf '[drill] refusing unresolved build image identity: %s\n' "$BUILD_IMAGE" >&2
  exit 2
fi
BUILD_IMAGE_PINNED="$BUILD_IMAGE_ID"
if ! GO_VERSION=$(docker run --rm --user "$CONTROLLER_UID:$CONTROLLER_GID" -v "$SOURCE":/src:ro -v /home/zutfen/go/pkg/mod:/mods \
    -v "$GOCACHE_DIR":/gocache -v "$W/build-home":/build-home -w /src \
    -e GOTOOLCHAIN=local -e GOMODCACHE=/mods -e GOCACHE=/gocache -e GOPROXY=off -e HOME=/build-home \
    "$BUILD_IMAGE_PINNED" go version 2>/dev/null) || [[ ! $GO_VERSION =~ ^go\ version\ go[0-9] ]]; then
  printf '[drill] refusing unresolved Go toolchain version\n' >&2
  exit 2
fi
if ! GO_ENV_OUTPUT=$(docker run --rm --user "$CONTROLLER_UID:$CONTROLLER_GID" -v "$SOURCE":/src:ro -v /home/zutfen/go/pkg/mod:/mods \
    -v "$GOCACHE_DIR":/gocache -v "$W/build-home":/build-home -w /src \
    -e GOTOOLCHAIN=local -e GOMODCACHE=/mods -e GOCACHE=/gocache -e GOPROXY=off -e HOME=/build-home \
    "$BUILD_IMAGE_PINNED" go env GOOS GOARCH 2>/dev/null); then
  printf '[drill] refusing unresolved Go target platform\n' >&2
  exit 2
fi
mapfile -t GO_ENV_VALUES <<<"$GO_ENV_OUTPUT"
TARGET_GOOS="${PP10_TARGET_GOOS:-${GO_ENV_VALUES[0]:-}}"
TARGET_GOARCH="${PP10_TARGET_GOARCH:-${GO_ENV_VALUES[1]:-}}"
TREE_OID=$(git -C "$REPO" rev-parse "$HEAD^{tree}" 2>/dev/null || true)
if [[ ! $HEAD =~ ^[0-9a-f]{40}$ || ! $TREE_OID =~ ^[0-9a-f]{40}$ ]]; then
  printf '[drill] refusing ambiguous build identity inputs\n' >&2
  exit 2
fi
if [[ ! $TARGET_GOOS =~ ^[a-z0-9_]+$ || ! $TARGET_GOARCH =~ ^[a-z0-9_]+$ ]]; then
  printf '[drill] refusing ambiguous build target platform\n' >&2
  exit 2
fi
# Probe CGO under the intended target platform (not the host defaults),
# so a cross build is identified by the settings it actually runs with.
if ! CGO_ENABLED_VALUE=$(docker run --rm --user "$CONTROLLER_UID:$CONTROLLER_GID" -v "$SOURCE":/src:ro -v /home/zutfen/go/pkg/mod:/mods \
    -v "$GOCACHE_DIR":/gocache -v "$W/build-home":/build-home -w /src \
    -e GOTOOLCHAIN=local -e GOMODCACHE=/mods -e GOCACHE=/gocache -e GOPROXY=off -e HOME=/build-home \
    -e GOOS="$TARGET_GOOS" -e GOARCH="$TARGET_GOARCH" \
    "$BUILD_IMAGE_PINNED" go env CGO_ENABLED 2>/dev/null); then
  printf '[drill] refusing unresolved CGO setting\n' >&2
  exit 2
fi
if [[ $CGO_ENABLED_VALUE != 0 && $CGO_ENABLED_VALUE != 1 ]]; then
  printf '[drill] refusing ambiguous CGO setting\n' >&2
  exit 2
fi
BUILD_IDENTITY_JSON=$(python3 - "$HEAD" "$TREE_OID" "$BUILD_IMAGE" "$BUILD_IMAGE_ID" "$GO_VERSION" "$TARGET_GOOS" "$TARGET_GOARCH" "$CGO_ENABLED_VALUE" "$BUILD_GOFLAGS" <<'PY' 2>/dev/null || true
import json
import sys

identity = {
    "schema": "charter-ac-build-inputs-v2",
    "producer_sha": sys.argv[1],
    "tree_oid": sys.argv[2],
    "build_image": sys.argv[3],
    "build_image_id": sys.argv[4],
    "go_version": sys.argv[5],
    "target_goos": sys.argv[6],
    "target_goarch": sys.argv[7],
    "cgo_enabled": int(sys.argv[8]),
    "gotoolchain": "local",
    "goproxy": "off",
    "goflags": sys.argv[9],
    "build_flags": [],
}
print(json.dumps(identity, sort_keys=True, separators=(",", ":")))
PY
)
if [[ ! $BUILD_IDENTITY_JSON =~ ^\{.*\}$ ]]; then
  printf '[drill] refusing malformed build identity\n' >&2
  exit 2
fi
BUILD_ID=$(printf '%s' "$BUILD_IDENTITY_JSON" | sha256sum | cut -d' ' -f1 || true)
if [[ ! $BUILD_ID =~ ^[0-9a-f]{64}$ ]]; then
  printf '[drill] refusing malformed build identity hash\n' >&2
  exit 2
fi
POINTER_FILE="$BIN_DIR/.charter-ac-build-$BUILD_ID.sha256"
STORE_LOCK_FILE="$BIN_DIR/.charter-ac-store.lock"
# Echo the stored binary sha only when this identity's pointer and the
# content-addressed object it names both verify; echo nothing (and
# return nonzero) otherwise, so corrupt entries never look like hits.
charter_ac_verified_pointer() {
  local pointer_file=$1 recorded='' object='' observed=''
  [ -f "$pointer_file" ] && [ ! -L "$pointer_file" ] || return 1
  recorded=$(tr -d '[:space:]' <"$pointer_file" 2>/dev/null || true)
  [[ $recorded =~ ^[0-9a-f]{64}$ ]] || return 1
  object="$BIN_DIR/charter-ac-$recorded"
  [ -f "$object" ] && [ ! -L "$object" ] || return 1
  observed=$(sha256sum "$object" 2>/dev/null | cut -d' ' -f1 || true)
  [ "$observed" = "$recorded" ] || return 1
  printf '%s\n' "$recorded"
}
# Exact invocation-bound cleanup: remove only this invocation's own
# staging directory (pattern-bound under BIN_DIR). There is deliberately
# no wildcard sweep: residue from a killed builder at another identity
# is preserved for attribution and never deleted by this invocation.
cleanup_own_build_staging() {
  if [ -n "${BUILD_STAGING_DIR:-}" ] && [ -d "$BUILD_STAGING_DIR" ] && [ ! -L "$BUILD_STAGING_DIR" ]; then
    case "$BUILD_STAGING_DIR" in
      "$BIN_DIR"/.charter-ac-staging-*)
        rm -rf -- "$BUILD_STAGING_DIR" || printf '[drill] warning: could not remove own staging directory: %s\n' "$BUILD_STAGING_DIR" >&2 ;;
    esac
  fi
  BUILD_STAGING_DIR=""
  BUILD_TMP=""
}
release_store_lock() {
  if [ "${STORE_LOCK_HELD:-0}" = 1 ]; then
    flock -u 9 2>/dev/null || true
    exec 9>&-
    STORE_LOCK_HELD=0
  fi
}
# First quarantine destination that does not already exist (any type):
# an existing .corrupt sample is never overwritten or nested into, and
# repeated corruption recovers instead of aborting under the lock.
quarantine_path_for() {
  local target=$1 candidate="$1.corrupt" suffix=1
  while [ -e "$candidate" ] || [ -L "$candidate" ]; do
    candidate="$target.corrupt-$$-$suffix"
    suffix=$((suffix + 1))
  done
  printf '%s\n' "$candidate"
}
# Lock-free fast path: a verified pointer/object pair is only a hint to
# skip the build (renames are atomic and hashes are re-verified). The
# authoritative check repeats under the store lock before any use, so a
# stale hint can cause at most a rebuild, never a wrong hit.
if ! VERIFIED_SHA256=$(charter_ac_verified_pointer "$POINTER_FILE"); then
  VERIFIED_SHA256=""
fi
if [ -z "$VERIFIED_SHA256" ]; then
  # Build OUTSIDE the publish lock into a uniquely owned staging
  # directory, so concurrent builders at other identities can neither
  # block on nor delete this invocation's temporary output.
  if ! BUILD_STAGING_DIR=$(mktemp -d "$BIN_DIR/.charter-ac-staging-XXXXXX"); then
    printf '[drill] refusing unavailable charter-ac staging directory\n' >&2
    exit 2
  fi
  BUILD_TMP="$BUILD_STAGING_DIR/charter-ac.build.tmp"
  # The build runs with the exact resolved image, platform, CGO, and
  # flag environment recorded in the identity above. No additional go
  # build flags are passed (build_flags is [] in the identity).
  if ! docker run --rm --user "$CONTROLLER_UID:$CONTROLLER_GID" -v "$SOURCE":/src:ro -v /home/zutfen/go/pkg/mod:/mods \
      -v "$BIN_DIR":/bin-store -v "$GOCACHE_DIR":/gocache -v "$W/build-home":/build-home -w /src \
      -e GOTOOLCHAIN=local -e GOMODCACHE=/mods -e GOCACHE=/gocache -e GOPROXY=off -e HOME=/build-home \
      -e GOOS="$TARGET_GOOS" -e GOARCH="$TARGET_GOARCH" -e CGO_ENABLED="$CGO_ENABLED_VALUE" -e GOFLAGS="$BUILD_GOFLAGS" \
      "$BUILD_IMAGE_PINNED" \
      go build -o "/bin-store/$(basename -- "$BUILD_STAGING_DIR")/charter-ac.build.tmp" ./cmd/charter-ac; then
    printf '[drill] refusing failed charter-ac build\n' >&2
    cleanup_own_build_staging
    exit 2
  fi
  if [ ! -f "$BUILD_TMP" ] || [ -L "$BUILD_TMP" ]; then
    printf '[drill] refusing missing charter-ac build output\n' >&2
    cleanup_own_build_staging
    exit 2
  fi
  chmod 0555 "$BUILD_TMP"
  BUILT_SHA256=$(sha256sum "$BUILD_TMP" 2>/dev/null | cut -d' ' -f1 || true)
  if [[ ! $BUILT_SHA256 =~ ^[0-9a-f]{64}$ ]]; then
    printf '[drill] refusing unverified charter-ac build output\n' >&2
    cleanup_own_build_staging
    exit 2
  fi
fi
# Publish under a single correctly scoped store lock. The lock is held
# only for re-verification, atomic renames, and attempt materialization
# -- never across a build -- so it serializes publication of the shared
# store (including same-identity publishers) without serializing builds.
if [ -L "$STORE_LOCK_FILE" ] || { [ -e "$STORE_LOCK_FILE" ] && [ ! -f "$STORE_LOCK_FILE" ]; }; then
  printf '[drill] refusing non-regular charter-ac store lock: %s\n' "$STORE_LOCK_FILE" >&2
  exit 2
fi
exec 9>"$STORE_LOCK_FILE"
flock 9
STORE_LOCK_HELD=1
if VERIFIED_SHA256=$(charter_ac_verified_pointer "$POINTER_FILE"); then
  BINARY_SHA256="$VERIFIED_SHA256"
  BINARY_STORE_PATH="$BIN_DIR/charter-ac-$BINARY_SHA256"
  log "charter-ac binary store hit"
  cleanup_own_build_staging
else
  VERIFIED_SHA256=""
  if [ -z "$BUILT_SHA256" ]; then
    printf '[drill] refusing unverified charter-ac store entry\n' >&2
    release_store_lock
    exit 2
  fi
  # A non-regular pointer (e.g. a directory) would make the publish
  # rename move the pointer temp inside it instead of replacing the
  # pointer. Quarantine that exact path aside; never sweep others.
  if [ -e "$POINTER_FILE" ] || [ -L "$POINTER_FILE" ]; then
    if [ -L "$POINTER_FILE" ] || [ ! -f "$POINTER_FILE" ]; then
      printf '[drill] shared charter-ac pointer is not a regular file; quarantining: %s\n' "$POINTER_FILE" >&2
      QUARANTINE_PATH=$(quarantine_path_for "$POINTER_FILE")
      mv -- "$POINTER_FILE" "$QUARANTINE_PATH"
    fi
  fi
  BINARY_SHA256="$BUILT_SHA256"
  BINARY_STORE_PATH="$BIN_DIR/charter-ac-$BINARY_SHA256"
  if [ -e "$BINARY_STORE_PATH" ] || [ -L "$BINARY_STORE_PATH" ]; then
    EXISTING_SHA256=''
    if [ -f "$BINARY_STORE_PATH" ] && [ ! -L "$BINARY_STORE_PATH" ]; then
      EXISTING_SHA256=$(sha256sum "$BINARY_STORE_PATH" 2>/dev/null | cut -d' ' -f1 || true)
    fi
    if [ "$EXISTING_SHA256" = "$BINARY_SHA256" ]; then
      chmod 0555 "$BINARY_STORE_PATH"
      rm -f -- "$BUILD_TMP"
    else
      printf '[drill] shared charter-ac object failed sha256 verification; quarantining: %s\n' "$BINARY_STORE_PATH" >&2
      QUARANTINE_PATH=$(quarantine_path_for "$BINARY_STORE_PATH")
      mv -- "$BINARY_STORE_PATH" "$QUARANTINE_PATH"
      mv -- "$BUILD_TMP" "$BINARY_STORE_PATH"
    fi
  else
    mv -- "$BUILD_TMP" "$BINARY_STORE_PATH"
  fi
  BUILD_TMP=""
  # Verify the published canonical object before publishing the pointer,
  # so an interrupted publication can never leave a pointer naming an
  # unverified object (object rename precedes pointer rename, both atomic).
  PUBLISHED_SHA256=$(sha256sum "$BINARY_STORE_PATH" 2>/dev/null | cut -d' ' -f1 || true)
  if [ "$PUBLISHED_SHA256" != "$BINARY_SHA256" ]; then
    printf '[drill] refusing unverified published charter-ac object\n' >&2
    cleanup_own_build_staging
    release_store_lock
    exit 2
  fi
  chmod 0555 "$BINARY_STORE_PATH"
  POINTER_TMP="$BUILD_STAGING_DIR/pointer.tmp"
  printf '%s\n' "$BINARY_SHA256" >"$POINTER_TMP"
  if [ ! -f "$POINTER_TMP" ] || [ -L "$POINTER_TMP" ]; then
    printf '[drill] refusing unverified charter-ac pointer temp\n' >&2
    cleanup_own_build_staging
    release_store_lock
    exit 2
  fi
  mv -- "$POINTER_TMP" "$POINTER_FILE"
  cleanup_own_build_staging
fi
# Materialize the attempt artifact as an independent inode: a verified
# copy-on-write reflink where the filesystem supports it, otherwise a
# plain copy. A hard link would share the canonical inode and let any
# per-attempt mutation (chmod + write by the inode owner) corrupt the
# shared store and every other attempt; chmod alone is not immutability.
if [ -e "$W/out/charter-ac" ] || [ -L "$W/out/charter-ac" ]; then
  printf '[drill] refusing pre-existing charter-ac linked path\n' >&2
  release_store_lock
  exit 2
fi
LINK_MODE=""
if cp --reflink=always -- "$BINARY_STORE_PATH" "$W/out/charter-ac" 2>/dev/null; then
  LINK_MODE="reflink"
else
  # Remove only the partial destination this invocation just created,
  # then fall back to an independent-inode copy (also covers EXDEV).
  rm -f -- "$W/out/charter-ac"
  cp --reflink=never -- "$BINARY_STORE_PATH" "$W/out/charter-ac"
  LINK_MODE="copy"
fi
chmod 0555 "$W/out/charter-ac"
if [ ! -f "$W/out/charter-ac" ] || [ -L "$W/out/charter-ac" ]; then
  printf '[drill] refusing unverified charter-ac attempt artifact\n' >&2
  release_store_lock
  exit 2
fi
STORE_INODE=$(stat -c '%d:%i' "$BINARY_STORE_PATH")
ATTEMPT_INODE=$(stat -c '%d:%i' "$W/out/charter-ac")
if [ "$STORE_INODE" = "$ATTEMPT_INODE" ]; then
  printf '[drill] refusing charter-ac attempt artifact sharing the canonical inode\n' >&2
  release_store_lock
  exit 2
fi
LINKED_SHA256=$(sha256sum "$W/out/charter-ac" 2>/dev/null | cut -d' ' -f1 || true)
CANONICAL_SHA256=$(sha256sum "$BINARY_STORE_PATH" 2>/dev/null | cut -d' ' -f1 || true)
if [ "$LINKED_SHA256" != "$BINARY_SHA256" ] || [ "$CANONICAL_SHA256" != "$BINARY_SHA256" ]; then
  printf '[drill] refusing unverified charter-ac attempt artifact\n' >&2
  release_store_lock
  exit 2
fi
BINARY_BYTES=$(stat -c %s "$BINARY_STORE_PATH")
release_store_lock
python3 - "$W/out/build-identity.json" "$HEAD" "$TREE_OID" "$BINARY_SHA256" "$BINARY_BYTES" "$BINARY_STORE_PATH" "$LINK_MODE" "$GOCACHE_DIR" "$SHARED" "$BUILD_ID" "$BUILD_IDENTITY_JSON" <<'PY'
import hashlib
import json
import sys

path = sys.argv[1]
producer_sha, tree_oid = sys.argv[2], sys.argv[3]
binary_sha256, binary_bytes, binary_store_path = sys.argv[4], sys.argv[5], sys.argv[6]
link_mode, gocache_root, shared_root = sys.argv[7], sys.argv[8], sys.argv[9]
build_id, build_identity_json = sys.argv[10], sys.argv[11]
try:
    inputs = json.loads(build_identity_json)
except ValueError:
    raise SystemExit("refusing malformed build identity inputs")
canonical = json.dumps(inputs, sort_keys=True, separators=(",", ":"))
if hashlib.sha256(canonical.encode()).hexdigest() != build_id:
    raise SystemExit("refusing build identity hash mismatch")
if inputs.get("schema") != "charter-ac-build-inputs-v2" \
        or inputs.get("producer_sha") != producer_sha \
        or inputs.get("tree_oid") != tree_oid or len(inputs) != 13:
    raise SystemExit("refusing build identity inputs inconsistent with this run")
receipt = {
    "schema": "pp10-build-identity-v2",
    "producer_sha": producer_sha,
    "tree_oid": tree_oid,
    "build_id": build_id,
    "build_inputs": inputs,
    "go_version": inputs["go_version"],
    "build_image": inputs["build_image"],
    "build_image_id": inputs["build_image_id"],
    "target_goos": inputs["target_goos"],
    "target_goarch": inputs["target_goarch"],
    "cgo_enabled": inputs["cgo_enabled"],
    "binary_sha256": binary_sha256,
    "binary_bytes": int(binary_bytes),
    "binary_store_path": binary_store_path,
    "attempt_materialization": link_mode,
    "link_mode": link_mode,
    "gocache_root": gocache_root,
    "shared_root": shared_root,
    "build_cache": "shared-reference-not-copied",
}
with open(path, "w", encoding="utf-8") as handle:
    handle.write(json.dumps(receipt, indent=2, sort_keys=True) + "\n")
PY
chmod 600 "$W/out/build-identity.json"
log "charter-ac binary built"

# Only the drill test runs by default; the in-process matrix is executed
# separately against its own fixture PostgreSQL.
RUNARGS=(-run '^TestPP10ContinuityDrill$')
if [ -n "$ROWS" ]; then
  RUNARGS=(-run "^TestPP10ContinuityDrill$/^($(printf '%s' "$ROWS" | tr ' ' '|'))$")
fi

verify_source_snapshot
OWN_GO=1
docker run --rm --user "$CONTROLLER_UID:$CONTROLLER_GID" --name "$GO" --label "pp10-run=$RUN_ID" --network "$NET" \
  -v "$SOURCE":/src:ro -v /home/zutfen/go/pkg/mod:/mods -v "$GOCACHE_DIR":/gocache \
  -v "$W/build-home":/build-home \
  -v "$W":/work -v "$W/client-tls":/tls:ro -w /src \
  -e GOTOOLCHAIN=local -e GOMODCACHE=/mods -e GOCACHE=/gocache -e GOPROXY=off -e HOME=/build-home \
  --env-file "$W/test.env" \
  -e "PP10_DRILL_AC_URL=https://ac:9091" \
  -e "PP10_DRILL_STORE=/work/public" \
  -e "PP10_DRILL_MARKERS=/work/markers" \
  -e "PP10_DRILL_TLS_DIR=/tls" \
  -e "PP10_PRODUCER_SHA=$HEAD" \
  -e "PP10_EXPECT_SOURCE_HEAD=$HEAD" \
  -e "PP10_DRILL_RESULTS=/work/out/drill-results.json" \
  golang:1.26-bookworm \
  go test -json -tags "pp10continuity pp10drill" -count=1 -timeout 30m "${RUNARGS[@]}" ./internal/server/ \
  >"$W/out/drill-test.log" 2>&1 &
TESTPID=$!

while kill -0 $TESTPID 2>/dev/null; do
  for req in "$W"/markers/*.request; do
    [ -e "$req" ] || continue
    name=$(basename "$req" .request)
    if [ ! -e "$W/markers/$name.done" ]; then
      # A conditional function invocation disables errexit inside its body.
      # Keep dispatch unconditional: any failed stage must abort before ACK.
      handle "$name"
    fi
  done
  sleep 0.3
done
if ! wait "$TESTPID"; then
  log "drill test FAILED; retaining attempt during cleanup"
  exit 1
fi
verify_selected_rows "$@"
log "drill test completed; retaining attempt during cleanup"