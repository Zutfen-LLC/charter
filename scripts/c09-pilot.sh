#!/usr/bin/env bash
# C09 disposable native qualification, adapted from accepted C08 native driver.
set -Eeuo pipefail
umask 077
repo=$(cd "$(dirname "$0")/.." && pwd)
source "$repo/scripts/c09-source-preflight.sh"
c09_require_source "$repo"
out=${CHARTER_C09_EVIDENCE:?set CHARTER_C09_EVIDENCE to a new durable evidence directory}
go= weed= mode=full
while (($#)); do case "$1" in
 --probe-only) mode=probe; shift;;
 --c08-regressions) mode=c08; shift;;
 --disposal-only) mode=disposal; shift;;
 --lane) (($# >= 2)) || exit 64; case "$2" in workflow|fault|race|disposal|history) mode="lane:$2";; *) echo 'unknown lane' >&2; exit 64;; esac; shift 2;;
 --go) (($# >= 2)) || exit 64; go=$2; shift 2;;
 --weed) (($# >= 2)) || exit 64; weed=$2; shift 2;;
 *) echo 'usage: c09-pilot.sh [--probe-only|--c08-regressions|--disposal-only|--lane workflow|fault|race|disposal|history] --go /pinned/go --weed /pinned/weed' >&2; exit 64;; esac; done
[[ -x $go && -x $weed && -d $out && -z $(find "$out" -mindepth 1 -maxdepth 1 -print -quit) ]] || { echo 'require executable pinned tools and a new empty evidence directory' >&2; exit 1; }
[[ $(sha256sum "$weed" | cut -d' ' -f1) == b0e48a0d0bd26d206cc4e96b3edcfebded8086b47d77f619b9a676f4f51abd36 ]] || { echo 'weed digest mismatch' >&2; exit 1; }
[[ $($go version) == 'go version go1.24.7 linux/amd64' ]] || { echo 'Go version mismatch' >&2; exit 1; }
exec 9>"$out/.c09-native.lock"; flock -n 9 || exit 1
run=$(cat /proc/sys/kernel/random/uuid); suffix=${run//-/}; name="c09-pg-$suffix"; runner="c09-run-$suffix"
scratch=${TMPDIR:-${XDG_CACHE_HOME:-$HOME/.cache}/tmp}; mkdir -p "$scratch"
root=$(mktemp -d "$scratch/c09-$run.XXXXXX")
pgimg=sha256:a3c40a6a77a9a545ed6d766860c45f82ab8bc254148266e56c4139f91beec635
runnerimg=sha256:700238531223c52ae1d664d7568dd343614e8cc9752a11520123519c636f85a8
integrated_ready=0
cleanup(){
  local saved=$? listing n status="$out/full-scope-status.txt"
  docker rm -f "$runner" "$name" >/dev/null 2>&1 || true
  if ! listing=$(docker container ls -a --format '{{.Names}}' 2>>"$out/teardown-$run.txt"); then
    printf 'UNKNOWN containers: Docker inventory failed\n' >> "$out/teardown-$run.txt"; saved=1
  else
    for n in "$runner" "$name"; do
      if grep -Fxq "$n" <<< "$listing"; then
        printf 'PRESENT %s\n' "$n" >> "$out/teardown-$run.txt"; saved=1
      else
        printf 'absent %s\n' "$n" >> "$out/teardown-$run.txt"
      fi
    done
  fi
  if rm -rf -- "$root" && [[ ! -e $root && ! -L $root ]]; then
    printf 'absent scratch %s\n' "$root" >> "$out/teardown-$run.txt"
  else
    printf 'PRESENT scratch %s\n' "$root" >> "$out/teardown-$run.txt"; saved=1
  fi
  if [[ $mode == full ]]; then
    if [[ $saved == 0 && $integrated_ready == 1 ]]; then
      printf 'offline_exit=0\nmatrix_exit=0\nintegrated_execution=COMPLETE\n' > "$status"
    else
      printf 'integrated_execution=INCOMPLETE\n' >> "$status"
    fi
    printf 'qualification=NOT_EVALUATED\n' >> "$status"
  fi
  printf 'finished=%s exit=%s\n' "$(date -u +%FT%TZ)" "$saved" >> "$out/teardown-$run.txt"
  exit "$saved"
}
trap cleanup EXIT
export GOPROXY=off GOSUMDB=off
cd "$repo"; mkdir -p "$root/payload" "$root/results/run" "$root/src"
for n in "$name" "$runner"; do ! docker container inspect "$n" >/dev/null 2>&1 || { echo "UUID resource collision: $n" >&2; exit 1; }; done
# The build input is an immutable snapshot of the exact candidate commit, never
# the live checkout: no concurrent edit of the working tree can reach the
# binaries, and every staged file is hashed before the guest executes it.
repo_head=$(git rev-parse HEAD); repo_tree=$(git rev-parse "$repo_head^{tree}")
[[ $repo_head == "${CHARTER_C09_CANDIDATE:?}" ]] || { echo 'candidate pin mismatch' >&2; exit 1; }
git archive "$repo_head" | tar -x -C "$root/src"
p=$root/payload
cp "$root/src/scripts/retention-lab/"{native-probe.py,lab-qualification.py} "$root/src/scripts/provision-runtime-roles.sql" "$p/"
cp "$weed" "$p/weed"; cp "$root/src/scripts/c09-native-guest.sh" "$p/run.sh"
CGO_ENABLED=0 GOTOOLCHAIN=local "$go" build -C "$root/src" -o "$p/charter" ./cmd/charter
if [[ $mode != probe ]]; then CGO_ENABLED=0 GOTOOLCHAIN=local "$go" test -C "$root/src" -tags retention_drill -c -o "$p/c09-pilot.test" ./cmd/charter; fi
printf '%s\n' "$repo_head" >"$p/charter.head" # consumed by the unchanged C08 recovery drill
printf 'repo_head=%s\nrepo_tree=%s\npayload_source=git-archive:%s\nrun_uuid=%s\nguest_container_name=%s\n' "$repo_head" "$repo_tree" "$repo_head" "$run" "$runner" >"$p/source.txt"
(cd "$p" && find . -maxdepth 1 -type f ! -name MANIFEST.sha256 -printf '%f\n' | sort | xargs sha256sum -- >MANIFEST.sha256)
c09_require_source "$repo"
{ printf 'started=%s\nrun=%s\nmode=%s\nrepo_head=%s\nrepo_tree=%s\nrepo_status=clean\npayload_source=git-archive:%s\n' "$(date -u +%FT%TZ)" "$run" "$mode" "$repo_head" "$repo_tree" "$repo_head"; printf 'go=%s\nweed_sha256=%s\n' "$($go version)" "$(sha256sum "$weed" | cut -d' ' -f1)"; "$weed" version | head -1; printf 'pg_image=%s\nrunner_image=%s\nmanifest_sha256=%s\n' "$pgimg" "$runnerimg" "$(sha256sum "$p/MANIFEST.sha256" | cut -d' ' -f1)"; } >"$out/inputs-$run.txt"
cp "$p/MANIFEST.sha256" "$out/payload-$run.sha256"
cp "$p/source.txt" "$out/source-$run.txt"
docker image inspect "$pgimg" "$runnerimg" >"$out/images-$run.json"
export POSTGRES_PASSWORD=$(openssl rand -hex 24)
docker run --pull=never -d --name "$name" --network none -e POSTGRES_PASSWORD --tmpfs /var/lib/postgresql/data "$pgimg" postgres -c listen_addresses=127.0.0.1 -p 55439 >"$out/events-$run.log"
ready=0; for i in $(seq 1 45); do if docker exec "$name" pg_isready -h 127.0.0.1 -p 55439 >/dev/null 2>&1; then ready=1; break; fi; sleep 1; done
[[ $ready == 1 ]] || { docker logs "$name" >"$out/postgres-$run.log" 2>&1 || true; echo 'PostgreSQL readiness failed; see redacted-safe postgres log' >&2; exit 1; }
docker exec "$name" postgres --version >>"$out/events-$run.log"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=charter-c09-lab -keyout "$root/server.key" -out "$root/server.crt" >"$root/tls-gen.log" 2>&1
tar -C "$root" -cf - server.key server.crt | docker exec -i "$name" sh -c 'tar -C "$PGDATA" -xf -; chown postgres:postgres "$PGDATA/server.key" "$PGDATA/server.crt"; chmod 600 "$PGDATA/server.key"'
docker exec -i "$name" psql -Xq -p 55439 -U postgres -v ON_ERROR_STOP=1 <<'SQL' >>"$out/events-$run.log"
ALTER SYSTEM SET ssl='on';
SELECT pg_reload_conf();
SQL
spki=$(openssl x509 -in "$root/server.crt" -pubkey -noout | openssl pkey -pubin -outform DER | sha256sum | cut -d' ' -f1); rm -f "$root/server.key"
db="charter_c04_disposable_${suffix}"; foreign="${db}_foreign"; runshort=${suffix:0:16}; wspw=$(openssl rand -hex 24); evpw=$(openssl rand -hex 24); bpw=$(openssl rand -hex 24)
docker exec "$name" psql -Xq -p 55439 -U postgres -v ON_ERROR_STOP=1 -c "CREATE DATABASE $db" >>"$out/events-$run.log"
docker run --rm --pull=never --network "container:$name" -v "$p:/payload:ro" -e "CHARTER_MIGRATE_DATABASE_URL=postgres://postgres:$POSTGRES_PASSWORD@127.0.0.1:55439/$db?sslmode=require" "$runnerimg" /payload/charter migrate >>"$out/events-$run.log" 2>&1
{ printf '\\set ws_user charter_ws\n\\set ws_password %s\n\\set ev_user charter_ev\n\\set ev_password %s\n\\set budget_user charter_budget\n\\set budget_password %s\n' "$wspw" "$evpw" "$bpw"; cat "$p/provision-runtime-roles.sql"; printf "ALTER DATABASE %s SET charter.evidence_binding TO 'charter-s3-compliance-v1:lab-%s';\n" "$db" "$runshort"; printf 'GRANT EXECUTE ON FUNCTION pg_catalog.pg_control_system() TO charter_workspace_app, charter_evidence_app, charter_budget_app;\n'; } | docker exec -i "$name" psql -Xq -p 55439 -U postgres -d "$db" -v ON_ERROR_STOP=1 >>"$out/events-$run.log"
docker exec "$name" psql -Xq -p 55439 -U postgres -v ON_ERROR_STOP=1 -c "CREATE DATABASE $foreign" >>"$out/events-$run.log"
# The foreign tenant controls (C09 B03) run a second production-composed pilot instance on
# its own database: migrated, bound and granted like the primary so its evidence fence is independent.
docker run --rm --pull=never --network "container:$name" -v "$p:/payload:ro" -e "CHARTER_MIGRATE_DATABASE_URL=postgres://postgres:$POSTGRES_PASSWORD@127.0.0.1:55439/$foreign?sslmode=require" "$runnerimg" /payload/charter migrate >>"$out/events-$run.log" 2>&1
docker exec "$name" psql -Xq -p 55439 -U postgres -d "$foreign" -v ON_ERROR_STOP=1 -c "ALTER DATABASE $foreign SET charter.evidence_binding TO 'charter-s3-compliance-v1:lab-$runshort-foreign'" -c 'GRANT EXECUTE ON FUNCTION pg_catalog.pg_control_system() TO charter_workspace_app, charter_evidence_app, charter_budget_app' >>"$out/events-$run.log"
foreigncat=$(docker exec "$name" psql -XAt -p 55439 -U postgres -d "$foreign" -c "SELECT (SELECT system_identifier::text FROM pg_catalog.pg_control_system()) || ':' || (SELECT oid FROM pg_catalog.pg_database WHERE datname=pg_catalog.current_database())::text")
cat=$(docker exec "$name" psql -XAt -p 55439 -U postgres -d "$db" -c "SELECT (SELECT system_identifier::text FROM pg_catalog.pg_control_system()) || ':' || (SELECT oid FROM pg_catalog.pg_database WHERE datname=pg_catalog.current_database())::text")
coord="$cat:sha256:$spki"; fcoord="$foreigncat:sha256:$spki"; chmod 755 "$p" "$p/charter" "$p/run.sh"
set +e
docker run --name "$runner" --cap-add SYS_PTRACE --pull=never --network "container:$name" -v "$p:/mnt/rgw-payload:ro" -v "$root/results:/mnt/rgw-evidence" --tmpfs /run/c05-private:rw,mode=0700 \
 -e C04_RUN="$runshort" -e C04_COORDINATION_DATABASE="$coord" -e C04_FOREIGN_COORDINATION_DATABASE="$fcoord" \
 -e "CHARTER_DRILL_OWNER_DSN=postgres://postgres:$POSTGRES_PASSWORD@127.0.0.1:55439/$db?sslmode=require" \
 -e "CHARTER_DRILL_FOREIGN_OWNER_DSN=postgres://postgres:$POSTGRES_PASSWORD@127.0.0.1:55439/$foreign?sslmode=require" \
 -e "CHARTER_DATABASE_URL=postgres://charter_ws:$wspw@127.0.0.1:55439/$db?sslmode=require" \
 -e "CHARTER_EVIDENCE_DATABASE_URL=postgres://charter_ev:$evpw@127.0.0.1:55439/$db?sslmode=require" \
 -e "CHARTER_BUDGET_DATABASE_URL=postgres://charter_budget:$bpw@127.0.0.1:55439/$db?sslmode=require" \
 -e "CHARTER_DRILL_FOREIGN_BUDGET_DSN=postgres://charter_budget:$bpw@127.0.0.1:55439/$foreign?sslmode=require" \
 -e "CHARTER_DRILL_FOREIGN_WORKSPACE_DSN=postgres://charter_ws:$wspw@127.0.0.1:55439/$foreign?sslmode=require" \
 -e "CHARTER_DRILL_FOREIGN_EVIDENCE_DSN=postgres://charter_ev:$evpw@127.0.0.1:55439/$foreign?sslmode=require" \
 -e C09_MODE="$mode" -e C09_REPO_HEAD="$repo_head" -e C09_RUN_UUID="$run" -e C09_DRILL_SUBTEST="${C09_DRILL_SUBTEST:-}" "$runnerimg" bash /mnt/rgw-payload/run.sh >"$out/guest-$run.log" 2>&1
rc=$?; set -e
# Docker shares the PostgreSQL container's UTS hostname in this network
# mode. Record the actual runner's restricted metadata, never its env.
inspect_rc=0
docker inspect --type container --format '{"container_id":{{json .Id}},"name":{{json .Name}},"hostname":{{json .Config.Hostname}},"image":{{json .Image}},"exit_code":{{json .State.ExitCode}}}' "$runner" >"$out/guest-identity-$run.json" 2>>"$out/events-$run.log" || inspect_rc=$?
if [[ $rc == 0 && $inspect_rc != 0 ]]; then rc=$inspect_rc; fi
# The runner writes its receipts as the container root under umask 077; some
# host-side copies of those receipts failed with "Permission denied" (race and
# workflow lane attempts on 2026-11-28). Make every receipt readable to the
# driver before anything is copied so a failed attempt never loses its
# disposition record. The scratch root stays 0700, so nothing becomes
# reachable to other host users.
docker run --rm --pull=never --network none -v "$root/results:/r" "$runnerimg" chmod -R a+rX /r >>"$out/events-$run.log" 2>&1 || echo 'receipt chmod failed' >>"$out/events-$run.log"
python3 - "$out/guest-$run.log" "$POSTGRES_PASSWORD" "$wspw" "$evpw" "$bpw" <<'PY'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text(errors='replace')
for x in sys.argv[2:]: s=s.replace(x,'[REDACTED]')
p.write_text(s)
PY
for f in "$root/results/run"/native-*.json "$root/results/run"/qualification-*.json "$root/results/run"/binary-binding.json; do [[ -f $f ]] && cp "$f" "$out/"; done
# A failed guest run keeps every receipt it managed to write (scenario
# dispositions for the lanes that completed and the partial state of the
# lane that failed); without this the scratch teardown erased them and the
# failed attempt had no disposition record beyond the guest log.
if [[ $rc != 0 ]]; then
  if [[ -n $(find "$root/results/run" -mindepth 1 -maxdepth 1 -print -quit 2>/dev/null) ]]; then
    cp -a -- "$root/results/run" "$out/failed-guest-receipts"
  fi
  printf 'guest_exit=%s\nintegrated_test=NOT_PASS\noffline=NOT_RUN\n' "$rc" >"$out/full-scope-status.txt"; exit "$rc"
fi
if [[ $mode == probe ]]; then echo 'probe-only completed; integrated C09 test/offline matrix not claimed' >"$out/status.txt"; exit 0; fi
if [[ $mode == disposal ]]; then
  fixture_dir="$root/results/run/c09-$runshort"
  [[ -s "$fixture_dir/c09-disposal.json" ]] || { echo 'missing disposal receipt' >&2; exit 2; }
  cp -- "$fixture_dir/c09-disposal.json" "$out/c09-disposal.json"
  printf 'Disposal drill only completed; NOT a C09 qualification run (no workflow, fault, race, history or offline lanes ran).\n' >"$out/status.txt"
  exit 0
fi
if [[ $mode == c08 ]]; then
  cp -a -- "$root/results/run/c08-$runshort" "$out/c08-regression"
  printf 'C08 native regressions complete; not a C09 qualification run\n' >"$out/status.txt"
  exit 0
fi
if [[ $mode == lane:* ]]; then
  cp -a -- "$root/results/run" "$out/lane-receipts"
  [[ -s "$out/lane-receipts/binary-binding.json" ]] || { echo 'missing binary binding receipt' >&2; exit 2; }
  printf 'Lane %s only completed; NOT a C09 qualification run (no full matrix, offline or independent gates ran).\n' "${mode#lane:}" >"$out/status.txt"
  exit 0
fi
fixture_dir="$root/results/run/c09-$runshort"
for f in c09-transport.json c09-anchor.txt c09-unsafe-manifest.json c09-unsafe-anchor.txt c09-workflow.json c09-hold-release.json c09-replacement.json c09-replacement-anchor.txt c08-history-transport.json c08-history-export.json c09-faults.json c09-restart.json c09-races.json c09-disposal.json; do
  [[ -s "$fixture_dir/$f" ]] || { printf 'missing required output: %s\n' "$f" >&2; exit 2; }
  cp -- "$fixture_dir/$f" "$out/$f"
done
python3 - "$out/c08-history-export.json" "$out/c09-historical-anchor.txt" <<'PYTHON'
import json,pathlib,re,sys
anchor=json.loads(pathlib.Path(sys.argv[1]).read_text())["trusted_manifest_digest"]
if not re.fullmatch(r"sha256:[0-9a-f]{64}", anchor): raise SystemExit("invalid historical anchor")
pathlib.Path(sys.argv[2]).write_text(anchor+"\n")
PYTHON
set +e
C09_GO="$go" C09_NATIVE_RUN_UUID="$run" "$repo/scripts/c09-offline.sh" "$out/c09-transport.json" "$out/c09-anchor.txt" "$out/offline-output" \
 --unsafe-path "$out/c09-unsafe-manifest.json" "$out/c09-unsafe-anchor.txt" \
 --replacement "$out/c09-replacement.json" "$out/c09-replacement-anchor.txt" \
 --historical "$out/c08-history-transport.json" "$out/c09-historical-anchor.txt"
offline_rc=$?
matrix_rc=0
python3 "$repo/scripts/c09-matrix-status.py" "$out" "$repo/docs/c09-qualification-matrix-v1.tsv" >"$out/matrix-status.txt" 2>"$out/matrix-status.err" || matrix_rc=$?
set -e
if [[ "$offline_rc" != 0 || "$matrix_rc" != 0 ]]; then
  printf 'offline_exit=%s\nmatrix_exit=%s\nfull_matrix=INCOMPLETE\n' "$offline_rc" "$matrix_rc" >"$out/full-scope-status.txt"
  [[ "$offline_rc" != 0 ]] && exit "$offline_rc"
  exit 2
fi
integrated_ready=1
echo 'C09 integrated matrix receipts complete for this run; independent reproduction, review and publication records remain separate acceptance gates.' >&2
exit 0
