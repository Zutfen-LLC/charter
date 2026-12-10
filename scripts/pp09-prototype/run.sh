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
pg_volume_created=no
pgpass=$(python3 -c 'import secrets; print(secrets.token_hex(24))')
cleanup() {
  rc=$?
  trap - EXIT
  set +e
  docker logs "$authd" > "$out/native/authorityd.log" 2>&1
  docker rm -f "$pg" >/dev/null 2>&1
  if [[ ${pg_volume_created:-no} == yes ]]; then
    docker volume rm "$pg_volume" >/dev/null 2>&1 || true
  fi
  docker rm -f "$authd" >/dev/null 2>&1
  docker network rm "$net" >/dev/null 2>&1
  # Remove the separated authority root: contents as root (the dedicated
  # identity's files), ownership back to the mounting user, then the
  # (empty) directory itself.
  docker run --rm --user 0 --entrypoint rm -v "$authroot:/a" "$pgimage" -rf /a >/dev/null 2>&1
  docker run --rm --user 0 --entrypoint chown -v "$authroot:/a" "$pgimage" "$(id -u):$(id -g)" /a >/dev/null 2>&1
  rmdir -- "$authroot" >/dev/null 2>&1
  pg_volume_absent=yes
  if [[ -n ${pg_volume:-} ]] && docker volume inspect "$pg_volume" >/dev/null 2>&1; then
    pg_volume_absent=no
  fi
  printf 'pg_container=%s network=%s authd_container=%s authroot_absent=%s pg_volume=%s pg_volume_absent=%s run_id=%s\n' \
    "$(docker ps -a --format '{{.ID}} {{.Names}}' | grep -c "$pg" || true)" \
    "$(docker network ls --format '{{.Name}}' | grep -c "^$net$" || true)" \
    "$(docker ps -a --format '{{.ID}} {{.Names}}' | grep -c "$authd" || true)" \
    "$(test ! -e "$authroot" && printf yes || printf no)" \
    "${pg_volume:-none}" "$pg_volume_absent" "${run_id:-}" > "$out/container-cleanup.txt"
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

docker network create "$net" >/dev/null
if docker volume inspect "$pg_volume" >/dev/null 2>&1; then
  echo "refusing to use pre-existing PostgreSQL volume '$pg_volume' (run_id=$run_id)" >&2
  exit 1
fi
# Record the identity before creation, including a potentially interrupted create.
printf 'run_id=%s\nvolume=%s\n' "$run_id" "$pg_volume" > "$out/pg-volume.txt"
docker volume create --label "run_id=$run_id" --label launcher=charter-pp09proto-run.sh "$pg_volume" >/dev/null
if ! pg_volume_run_id=$(docker volume inspect --format '{{index .Labels "run_id"}}' "$pg_volume") || [[ $pg_volume_run_id != "$run_id" ]]; then
  echo "refusing PostgreSQL volume '$pg_volume': could not verify run_id=$run_id" >&2
  exit 1
fi
pg_volume_created=yes
docker run -d --name "$pg" --network "$net" --network-alias "$pg" \
  --mount "type=volume,source=$pg_volume,target=/var/lib/postgresql/data" \
  -e POSTGRES_USER=pp09proto -e POSTGRES_PASSWORD="$pgpass" -e POSTGRES_DB=postgres \
  "$pgimage" -c fsync=on >/dev/null
for i in $(seq 1 60); do
  if docker exec "$pg" pg_isready -U pp09proto -d postgres >/dev/null 2>&1; then break; fi
  sleep 1
done
docker exec "$pg" pg_isready -U pp09proto -d postgres >/dev/null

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
docker run -d --name "$authd" --user "$authuid" \
  --tmpfs /var/lib/postgresql/data:size=16m \
  -v "$authroot:$authroot" \
  -v "$out/authorityd:$out/authorityd:ro" \
  --entrypoint "$out/authorityd" "$pgimage" -root "$authroot" >/dev/null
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
