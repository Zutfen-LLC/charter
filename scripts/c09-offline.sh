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
if [[ -n $replacement && -z $historical || -z $replacement && -n $historical ]]; then echo 'V12 and V13 fixture pairs must be supplied together' >&2; exit 64; fi
repo=$(git -C "$(dirname "${BASH_SOURCE[0]}")/.." rev-parse --show-toplevel)
expected=07518e72cf8b439b9e6209e75d2b460e51ccdc84
actual=$(git -C "$repo" rev-parse HEAD)
branch=$(git -C "$repo" branch --show-current)
script_sha=$(sha256sum "$(dirname "${BASH_SOURCE[0]}")/c09-offline.sh" | cut -d' ' -f1)
cases_sha=$(sha256sum "$(dirname "${BASH_SOURCE[0]}")/c09-offline-cases.py" | cut -d' ' -f1)
source_binding="development-source:head=$actual:branch=$branch:shell-sha256=$script_sha:cases-sha256=$cases_sha"
scratch=/home/zutfen/.hermes/cache/scratch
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
cp "$transport" "$stage/transport.json"; cp "$anchor" "$stage/anchor.txt"
cp "$replacement" "$stage/replacement-transport.json"; cp "$replacement_anchor" "$stage/replacement-anchor.txt"
cp "$historical" "$stage/historical-transport.json"; cp "$historical_anchor" "$stage/historical-anchor.txt"
cp "$transport" "$out/transport.json"; cp "$anchor" "$out/anchor.txt"
cp "$replacement" "$out/replacement-transport.json"; cp "$replacement_anchor" "$out/replacement-anchor.txt"
cp "$historical" "$out/historical-transport.json"; cp "$historical_anchor" "$out/historical-anchor.txt"
printf '%s\n' "$source_binding" > "$out/source-binding.txt"
printf '%s\n' "$original_invocation" > "$out/invocation.txt"
image=sha256:700238531223c52ae1d664d7568dd343614e8cc9752a11520123519c636f85a8
sha256sum "$stage/unpack" "$stage/verify" "$stage/cases.py" "$stage/transport.json" "$stage/anchor.txt" "$stage/replacement-transport.json" "$stage/replacement-anchor.txt" "$stage/historical-transport.json" "$stage/historical-anchor.txt" > "$out/inputs.sha256"
printf 'candidate_head=%s\nbranch=%s\nimage=%s\n' "$actual" "$branch" "$image" > "$out/identity.txt"
rc=0
docker run --name "$name" --pull=never --network none --read-only --cap-drop ALL --security-opt no-new-privileges --user "$(id -u):$(id -g)" --tmpfs /tmp:rw,nosuid,nodev,noexec,size=128m,mode=1777 --mount "type=bind,src=$stage,dst=/input,readonly" --mount "type=bind,src=$out,dst=/result" "$image" /usr/bin/env -i PATH=/usr/bin:/bin /usr/bin/python3 /input/cases.py > "$out/run.log" 2>&1 || rc=$?
printf '%s\n' "$rc" > "$out/exit"
if docker inspect "$name" >/dev/null 2>&1; then docker rm -f "$name" >/dev/null; fi
if docker ps -a --format '{{.Names}}' | grep -Fxq "$name"; then echo "container cleanup failed: $name" > "$out/cleanup.txt"; exit 1; fi
printf 'container absent: %s\n' "$name" > "$out/cleanup.txt"
exit "$rc"
