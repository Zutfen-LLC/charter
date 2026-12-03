#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Disposable synthetic qualification only; never accepts a database endpoint.
# Requires a clean checkout (no tracked or untracked change); set PP10_EXPECT_HEAD
# to additionally bind the executed head to an exact commit.
set -euo pipefail
umask 077
repo=$(cd "$(dirname "$0")/../.." && pwd)
if (( $# < 1 )); then
  printf 'usage: [PP10_EXPECT_HEAD=<sha>] GO_TOOLCHAIN_DIR=... GO_MODULE_CACHE_DIR=... %s NEW_OUTPUT_DIR [command ...]\n' "$0" >&2
  exit 2
fi
out=$1
shift
[[ "$out" = /* && ! -e "$out" ]] || { printf 'output must be a new absolute path\n' >&2; exit 2; }
: "${GO_TOOLCHAIN_DIR:?set to an installed Go 1.27.4 directory}"
: "${GO_MODULE_CACHE_DIR:?set to a populated Go module cache}"
tool=$(cd "$GO_TOOLCHAIN_DIR" && pwd)
mod=$(cd "$GO_MODULE_CACHE_DIR" && pwd)
[[ -x "$tool/bin/go" ]] || exit 2
image='postgres@sha256:ce81150802644ddfac1db4da9e63be6f2a3818aa6ee98a7a28838aeea65dc37a'
mkdir -m 700 -p "$out"
cache=${GO_BUILD_CACHE_DIR:-$out/.build}
mkdir -m 700 -p "$cache"
[[ "$cache" = /* ]] || exit 2
cid=''
cleanup() {
  local status=$?
  trap - EXIT
  if [[ -n "$cid" ]]; then
    docker rm -fv "$cid" >>"$out/cleanup.log" 2>&1 || status=1
    if docker inspect "$cid" >/dev/null 2>&1; then status=1; fi
  fi
  # Receipts are written even when setup failed before a container existed.
  if [[ -n "$cid" ]] && docker inspect "$cid" >/dev/null 2>&1; then
    printf 'container_absent=false\n' >>"$out/cleanup.log"
  else
    printf 'container_absent=true\n' >>"$out/cleanup.log"
  fi
  if [[ -n "${vol:-}" ]] && docker volume inspect "$vol" >/dev/null 2>&1; then
    status=1
    printf 'volume_absent=false\n' >>"$out/cleanup.log"
  else
    printf 'volume_absent=true\n' >>"$out/cleanup.log"
  fi
  printf '%s\n' "$status" >"$out/exit-status"
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
# The executed tree must be the committed candidate: refuse any tracked or
# untracked change, and optionally bind an expected head.
git -C "$repo" rev-parse HEAD >"$out/source-head"
git -C "$repo" status --porcelain >"$out/source-status.txt"
if [[ -s "$out/source-status.txt" ]]; then
  printf 'worktree is not clean; run from a clean checkout\n' >&2
  exit 2
fi
git -C "$repo" diff --binary HEAD >"$out/source-diff.patch"
if [[ -n "${PP10_EXPECT_HEAD:-}" && "$PP10_EXPECT_HEAD" != "$(cat "$out/source-head")" ]]; then
  printf 'source head does not match PP10_EXPECT_HEAD\n' >&2
  exit 2
fi
(
  cd "$repo"
  for f in scripts/pp10-restore/run.sh internal/server/synthetic_restore*_test.go; do
    [[ ! -f "$f" ]] || sha256sum "$f"
  done
) >"$out/source-inputs.sha256"
printf '%q ' "$@" >"$out/command.txt"
printf '\n' >>"$out/command.txt"
# No external network, published port, Docker socket, production volume or DSN.
cid=$(docker run --pull=never --network none --shm-size=256m -d \
  -e POSTGRES_USER=charter -e POSTGRES_DB=charter -e POSTGRES_HOST_AUTH_METHOD=trust \
  -v "$repo":/src:ro -v "$tool":/toolchain:ro -v "$mod":/mod:ro \
  -v "$out":/output -v "$cache":/build "$image")
vol=$(docker inspect --format '{{range .Mounts}}{{if eq .Type "volume"}}{{.Name}}{{end}}{{end}}' "$cid")
docker inspect --format '{{.Id}} {{.Image}} {{.HostConfig.NetworkMode}}' "$cid" >"$out/environment.txt"
ready=0
for ((i=0; i<120; i++)); do
  if docker exec "$cid" pg_isready -q -h 127.0.0.1 -U charter -d charter; then ready=1; break; fi
  sleep .25
done
((ready == 1)) || { printf 'disposable PostgreSQL failed readiness\n' >&2; exit 1; }
docker exec "$cid" psql -XAt -h 127.0.0.1 -U charter -d charter -c 'show server_version' >>"$out/environment.txt"
docker exec "$cid" pg_dump --version >>"$out/environment.txt"
docker exec "$cid" pg_restore --version >>"$out/environment.txt"
exec_args=(docker exec --user "$(id -u):$(id -g)" -w /src
  -e PATH=/toolchain/bin:/usr/lib/postgresql/16/bin:/usr/local/bin:/usr/bin:/bin
  -e HOME=/output -e TMPDIR=/output -e GOENV=off -e GOTOOLCHAIN=local -e CGO_ENABLED=0
  -e GOMODCACHE=/mod -e GOCACHE=/build -e GOPROXY=off -e GOSUMDB=off
  -e CHARTER_TEST_DATABASE_URL=postgres://charter@127.0.0.1:5432/charter?sslmode=disable
  -e CHARTER_RESTORE_EVIDENCE_DIR=/output "$cid")
version=$("${exec_args[@]}" go version)
printf '%s\n' "$version" >>"$out/environment.txt"
[[ "$version" = 'go version go1.27.4 linux/amd64' ]] || { printf 'unexpected Go toolchain\n' >&2; exit 2; }
if (( $# == 0 )); then
  set -- go test -json -tags pp10restore -count=1 -timeout=180s -run '^TestSyntheticRestore' ./internal/server
fi
status=0
"${exec_args[@]}" "$@" >"$out/stdout.log" 2>"$out/stderr.log" || status=$?
printf 'command_exit=%s\n' "$status"
exit "$status"
