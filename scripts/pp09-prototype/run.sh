#!/usr/bin/env bash
# PP09 bounded decision-scoped architecture prototype: host-side disposable
# runner. Starts a disposable pinned PostgreSQL container and executes the
# container-side runner (scripts/pp09-prototype/run-inner.sh) in the Go
# toolchain container with the repository, the pinned native binary and a
# private output directory mounted.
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

# Pinned PostgreSQL 16.16 Alpine image (repository pin, image ID prefix).
pgimage=$(docker images --format '{{.ID}} {{.Repository}}:{{.Tag}}' | awk '$2=="postgres:16-alpine"{print $1}' | head -1)
[[ $pgimage == a3c40a6a77a9* ]] || { echo "pinned postgres:16-alpine image not found (got '$pgimage')" >&2; exit 1; }

# Pinned Go toolchain image (local toolchain is newer than the go.mod pin;
# the hosted exact-head CI run is the authoritative toolchain result).
[[ -n $(docker images --format '{{.ID}}' golang:1.26-bookworm) ]] || docker pull golang:1.26-bookworm

mkdir -m700 "$out"
net=charter-pp09proto
pg=charter-pp09proto-pg
pgpass=$(python3 -c 'import secrets; print(secrets.token_hex(24))')
cleanup() {
  rc=$?
  trap - EXIT
  set +e
  docker rm -f "$pg" >/dev/null 2>&1
  docker network rm "$net" >/dev/null 2>&1
  printf 'pg_container=%s network=%s\n' "$(docker ps -a --format '{{.ID}} {{.Names}}' | grep -c "$pg" || true)" "$(docker network ls --format '{{.Name}}' | grep -c "^$net$" || true)" > "$out/container-cleanup.txt"
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

docker network create "$net" >/dev/null
docker run -d --name "$pg" --network "$net" --network-alias "$pg" \
  -e POSTGRES_USER=pp09proto -e POSTGRES_PASSWORD="$pgpass" -e POSTGRES_DB=postgres \
  "$pgimage" -c fsync=on >/dev/null
for i in $(seq 1 60); do
  if docker exec "$pg" pg_isready -U pp09proto -d postgres >/dev/null 2>&1; then break; fi
  sleep 1
done
docker exec "$pg" pg_isready -U pp09proto -d postgres >/dev/null

# The shared ports must be free inside the toolchain container's view.
docker run --rm --network "$net" --user "$(id -u):$(id -g)" \
  -v "$root:/src:ro" \
  -v "$weed:/opt/weed/weed:ro" \
  -v "$out:/out" \
  -v /home/zutfen/go/pkg/mod:/gomod:ro \
  -w /src \
  -e GOCACHE=/out/gocache -e GOMODCACHE=/gomod -e GOTMPDIR=/out/gotmp \
  -e GOPATH=/out/gopath -e HOME=/out/home \
  -e PP09_PROTO_PG_URL="postgres://pp09proto:$pgpass@$pg:5432/postgres?sslmode=disable" \
  -e PP09_PROTO_REPO_HEAD="$(git -C "$root" rev-parse HEAD)" \
  -e PP09_PROTO_TEST_FILTER="${PP09_PROTO_TEST_FILTER:-}" \
  -e PP09_DEBUG="${PP09_DEBUG:-}" \
  golang:1.26-bookworm bash scripts/pp09-prototype/run-inner.sh
rc=$?
{ go_pinned=$(grep '^go ' "$root/go.mod" | awk '{print $2}'); printf 'weed_sha256=%s\npg_image=%s\ngo_mod_pin=%s\nlocal_toolchain=golang:1.26-bookworm (hosted CI is authoritative)\n' "$want" "$pgimage" "$go_pinned"; } > "$out/pins.txt"
exit $rc
