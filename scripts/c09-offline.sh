#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
usage(){ echo 'usage: c09-offline.sh <transport.json> <anchor.txt> <output-directory> --unsafe-path <manifest.json> <anchor.txt> [--replacement <transport> <anchor>] [--historical <transport> <anchor>]' >&2; exit 64; }
[[ $# -ge 3 ]] || usage
original_invocation=$(printf '%q ' "$0" "$@")
transport=$(realpath -- "$1"); anchor=$(realpath -- "$2"); out=$(realpath -m -- "$3"); shift 3
replacement=''; replacement_anchor=''; historical=''; historical_anchor=''; unsafe_manifest=''; unsafe_anchor=''
while (($#)); do
  case "$1" in
    --replacement) [[ $# -ge 3 && -z $replacement ]] || usage; replacement=$(realpath -- "$2"); replacement_anchor=$(realpath -- "$3"); shift 3;;
    --unsafe-path) [[ $# -ge 3 && -z $unsafe_manifest ]] || usage; unsafe_manifest=$(realpath -- "$2"); unsafe_anchor=$(realpath -- "$3"); shift 3;;
    --historical) [[ $# -ge 3 && -z $historical ]] || usage; historical=$(realpath -- "$2"); historical_anchor=$(realpath -- "$3"); shift 3;;
    *) usage;;
  esac
done
[[ -f $transport && -f $anchor && -f $unsafe_manifest && -f $unsafe_anchor && ! -e $out ]] || { echo 'invalid input or output path' >&2; exit 64; }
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
srcdir=''
cleanup(){
  local saved=$? listing path
  docker rm -f "$name" >/dev/null 2>&1 || true
  if ! listing=$(docker container ls -a --format '{{.Names}}' 2>>"$out/cleanup.txt"); then
    printf 'UNKNOWN container %s: Docker inventory failed\n' "$name" >> "$out/cleanup.txt"; saved=1
  elif grep -Fxq "$name" <<< "$listing"; then
    printf 'PRESENT container %s\n' "$name" >> "$out/cleanup.txt"; saved=1
  else
    printf 'container absent: %s\n' "$name" >> "$out/cleanup.txt"
  fi
  for path in "$stage" "$srcdir"; do
    [[ -n $path ]] || continue
    if rm -rf -- "$path" && [[ ! -e $path && ! -L $path ]]; then
      printf 'absent scratch %s\n' "$path" >> "$out/cleanup.txt"
    else
      printf 'PRESENT scratch %s\n' "$path" >> "$out/cleanup.txt"; saved=1
    fi
  done
  printf '%s\n' "$saved" > "$out/exit"
  exit "$saved"
}
trap cleanup EXIT
go_bin=${C09_GO:-go}
export GOTOOLCHAIN=local CGO_ENABLED=0 GOPROXY=off GOSUMDB=off
# Build the verifier binaries and stage the case script from an immutable
# archive of the exact candidate commit, never the mutable checkout, so the
# recorded source snapshot is the actual build input (the same discipline as
# the native pilot's payload).
srcdir=$(mktemp -d "$scratch/c09-offline-src.XXXXXXXX")
git -C "$repo" archive "$actual" | tar -x -C "$srcdir"
(cd "$srcdir" && "$go_bin" build -o "$stage/unpack" ./cmd/charter-export-unpack && "$go_bin" build -o "$stage/verify" ./cmd/charter-verify)
cp "$srcdir/scripts/c09-offline-cases.py" "$stage/cases.py"
for d in "$stage" "$out"; do
  cp -- "$unsafe_manifest" "$d/unsafe-manifest.json"; cp -- "$unsafe_anchor" "$d/unsafe-anchor.txt"
  cp -- "$transport" "$d/transport.json"; cp -- "$anchor" "$d/anchor.txt"
  if [[ -n $replacement ]]; then cp -- "$replacement" "$d/replacement-transport.json"; cp -- "$replacement_anchor" "$d/replacement-anchor.txt"; fi
  if [[ -n $historical ]]; then cp -- "$historical" "$d/historical-transport.json"; cp -- "$historical_anchor" "$d/historical-anchor.txt"; fi
done
printf '%s\n' "$source_binding" > "$out/source-binding.txt"
printf '%s\n' "$original_invocation" > "$out/invocation.txt"
image=sha256:700238531223c52ae1d664d7568dd343614e8cc9752a11520123519c636f85a8
# The V09 semantic control is an independently supplied, pre-authenticated
# fixture pair. The verifier harness never derives or trusts its own anchor.
python3 - "$stage" <<'PYGEN'
import hashlib,pathlib,sys
stage=pathlib.Path(sys.argv[1]); manifest=(stage/'unsafe-manifest.json').read_bytes(); anchor=(stage/'unsafe-anchor.txt').read_text().strip()
if anchor != 'sha256:'+hashlib.sha256(manifest).hexdigest(): raise SystemExit('V09 trusted manifest/anchor pair mismatch')
PYGEN
(cd "$stage"; find . -maxdepth 1 -type f -print0 | sort -z | xargs -0 sha256sum) > "$out/inputs.sha256"
source_snapshot_sha256=$(git -C "$repo" archive "$actual" | sha256sum | cut -d' ' -f1)
manifest_sha256=$(sha256sum "$out/inputs.sha256" | cut -d' ' -f1)
python3 - "$repo" "$actual" "$source_snapshot_sha256" "$manifest_sha256" "$stage" "$out" "${C09_NATIVE_RUN_UUID:-}" <<'PYBIND'
import hashlib,json,pathlib,subprocess,sys
repo,head,snapshot,manifest,stage,out,native_run=sys.argv[1:]
stage=pathlib.Path(stage); out=pathlib.Path(out)
def sha(path):
 h=hashlib.sha256()
 with open(path,'rb') as f:
  for block in iter(lambda:f.read(1024*1024),b''): h.update(block)
 return h.hexdigest()
tree=subprocess.check_output(['git','-C',repo,'rev-parse',head+'^{tree}'],text=True).strip()
binding={'repo_head':head,'source_tree':tree,'payload_source':'git-archive:'+head,'source_snapshot_sha256':snapshot,'manifest_sha256':manifest,'unpack_sha256':sha(stage/'unpack'),'verify_sha256':sha(stage/'verify'),'cases_sha256':sha(stage/'cases.py')}
if native_run:
 binding['native_run_uuid']=native_run
encoded=json.dumps(binding,indent=2,sort_keys=True)+'\n'
(out/'candidate-binding.json').write_text(encoded)
(stage/'candidate-binding.json').write_text(encoded)
PYBIND
# The candidate binding is written after inputs.sha256 is recorded (it digests
# that manifest), so it gets its own digest record; the readback phase then
# verifies the staged binding the cases actually consumed matches it.
printf '%s  %s\n' "$(sha256sum "$stage/candidate-binding.json" | cut -d' ' -f1)" "candidate-binding.json" >"$out/binding.sha256"
printf 'candidate_head=%s\nbranch=%s\nimage=%s\n' "$actual" "$branch" "$image" > "$out/identity.txt"
rc=0
docker run --name "$name" --pull=never --network none --read-only --cap-drop ALL --security-opt no-new-privileges --user "$(id -u):$(id -g)" --tmpfs /tmp:rw,nosuid,nodev,noexec,size=128m,mode=1777 --mount "type=bind,src=$stage,dst=/input,readonly" --mount "type=bind,src=$out,dst=/result" "$image" /usr/bin/env -i PATH=/usr/bin:/bin /usr/bin/python3 /input/cases.py > "$out/run.log" 2>&1 || rc=$?
if ! (cd "$stage" && sha256sum -c --strict "$out/inputs.sha256") > "$out/input-readback.txt"; then rc=1; fi
if ! (cd "$stage" && sha256sum -c --strict "$out/binding.sha256") >> "$out/input-readback.txt"; then rc=1; fi
exit "$rc"
