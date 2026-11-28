#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
usage(){ echo 'usage: c09-offline.sh <transport.json> <anchor.txt> <output-directory> [--replacement <transport> <anchor>] [--historical <transport> <anchor>]' >&2; exit 64; }
[[ $# -ge 3 ]] || usage
original_invocation=$(printf '%q ' "$0" "$@")
transport=$(realpath -- "$1"); anchor=$(realpath -- "$2"); out=$(realpath -m -- "$3"); shift 3
replacement=''; replacement_anchor=''; historical=''; historical_anchor=''
while (($#)); do
  case "$1" in
    --replacement) [[ $# -ge 3 && -z $replacement ]] || usage; replacement=$(realpath -- "$2"); replacement_anchor=$(realpath -- "$3"); shift 3;;
    --historical) [[ $# -ge 3 && -z $historical ]] || usage; historical=$(realpath -- "$2"); historical_anchor=$(realpath -- "$3"); shift 3;;
    *) usage;;
  esac
done
[[ -f $transport && -f $anchor && ! -e $out ]] || { echo 'invalid input or output path' >&2; exit 64; }
if [[ -n $replacement ]]; then [[ -f $replacement && -f $replacement_anchor ]] || { echo 'invalid replacement fixture pair' >&2; exit 64; }; fi
if [[ -n $historical ]]; then [[ -f $historical && -f $historical_anchor ]] || { echo 'invalid historical fixture pair' >&2; exit 64; }; fi
repo=$(git -C "$(dirname "${BASH_SOURCE[0]}")/.." rev-parse --show-toplevel)
source "$repo/scripts/c09-source-preflight.sh"
c09_require_source "$repo"
actual=$(git -C "$repo" rev-parse HEAD)
branch=$(git -C "$repo" branch --show-current)
script_sha=$(sha256sum "$(dirname "${BASH_SOURCE[0]}")/c09-offline.sh" | cut -d' ' -f1)
cases_sha=$(sha256sum "$(dirname "${BASH_SOURCE[0]}")/c09-offline-cases.py" | cut -d' ' -f1)
source_binding="head=$actual:tree=$(git -C "$repo" rev-parse HEAD^{tree}):branch=$branch:shell-sha256=$script_sha:cases-sha256=$cases_sha"
source_binding="clean:$source_binding"
scratch=${TMPDIR:-${XDG_CACHE_HOME:-$HOME/.cache}/tmp}
mkdir -p -m 700 "$scratch"
stage=$(mktemp -d "$scratch/c09-offline.XXXXXXXX")
name="charter-c09-offline-$(basename "$stage" | cut -d. -f2)"
mkdir -m 700 "$out"
cleanup(){ docker rm -f "$name" >/dev/null 2>&1 || true; rm -rf -- "$stage"; }
trap cleanup EXIT
go_bin=${C09_GO:-go}
export GOTOOLCHAIN=local CGO_ENABLED=0 GOPROXY=off GOSUMDB=off
(cd "$repo" && "$go_bin" build -o "$stage/unpack" ./cmd/charter-export-unpack && "$go_bin" build -o "$stage/verify" ./cmd/charter-verify)
cp "$(dirname "${BASH_SOURCE[0]}")/c09-offline-cases.py" "$stage/cases.py"
for d in "$stage" "$out"; do
  cp -- "$transport" "$d/transport.json"; cp -- "$anchor" "$d/anchor.txt"
  if [[ -n $replacement ]]; then cp -- "$replacement" "$d/replacement-transport.json"; cp -- "$replacement_anchor" "$d/replacement-anchor.txt"; fi
  if [[ -n $historical ]]; then cp -- "$historical" "$d/historical-transport.json"; cp -- "$historical_anchor" "$d/historical-anchor.txt"; fi
done
printf '%s\n' "$source_binding" > "$out/source-binding.txt"
printf '%s\n' "$original_invocation" > "$out/invocation.txt"
image=sha256:700238531223c52ae1d664d7568dd343614e8cc9752a11520123519c636f85a8
(cd "$stage"; find . -maxdepth 1 -type f -print0 | sort -z | xargs -0 sha256sum) > "$out/inputs.sha256"
printf 'candidate_head=%s\nbranch=%s\nimage=%s\n' "$actual" "$branch" "$image" > "$out/identity.txt"
rc=0
docker run --name "$name" --pull=never --network none --read-only --cap-drop ALL --security-opt no-new-privileges --user "$(id -u):$(id -g)" --tmpfs /tmp:rw,nosuid,nodev,noexec,size=128m,mode=1777 --mount "type=bind,src=$stage,dst=/input,readonly" --mount "type=bind,src=$out,dst=/result" "$image" /usr/bin/env -i PATH=/usr/bin:/bin /usr/bin/python3 /input/cases.py > "$out/run.log" 2>&1 || rc=$?
if ! (cd "$stage" && sha256sum -c --strict "$out/inputs.sha256") > "$out/input-readback.txt"; then rc=1; fi
printf '%s\n' "$rc" > "$out/exit"
if docker inspect "$name" >/dev/null 2>&1; then docker rm -f "$name" >/dev/null; fi
if docker ps -a --format '{{.Names}}' | grep -Fxq "$name"; then echo "container cleanup failed: $name" > "$out/cleanup.txt"; exit 1; fi
printf 'container absent: %s\n' "$name" > "$out/cleanup.txt"
exit "$rc"
