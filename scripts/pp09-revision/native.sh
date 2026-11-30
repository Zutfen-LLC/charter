#!/usr/bin/env bash
# Synthetic local-only native probe. Keep private stderr outside the checkout.
set -Eeuo pipefail
umask 077
[[ $# == 2 && $2 = /* && ! -e $2 ]]
weed=$(realpath "$1"); out=$(realpath -m "$2")
root=$(git rev-parse --show-toplevel)
[[ $out != "$root"/* && $out != "$root" ]]
want=b0e48a0d0bd26d206cc4e96b3edcfebded8086b47d77f619b9a676f4f51abd36
[[ $(sha256sum "$weed" | cut -d' ' -f1) == "$want" ]]
mkdir -m700 "$out"
cd "$root"
# Compile before creating the native host state. Build with the repository Go pin.
go build -o "$out/provision" scripts/pp04/provision-bucket.go
go test -tags pp09revision -c -o "$out/native.test" ./internal/evidence/s3transport
[[ -z $(ss -H -ltn '( sport = :7481 or sport = :9333 or sport = :9340 or sport = :8888 or sport = :12535 or sport = :19333 or sport = :19340 or sport = :18888 or sport = :17481 or sport = :22535 )') ]]
scratch=$(mktemp -d)
pid=
finish() {
  rc=$?
  trap - EXIT
  set +e
  alive=0
  if [[ -n $pid ]]; then
    kill "$pid" 2>/dev/null
    for ((i=0;i<30;i++)); do kill -0 "$pid" 2>/dev/null || break; sleep .2; done
    if kill -0 "$pid" 2>/dev/null; then kill -KILL "$pid"; fi
    wait "$pid" 2>/dev/null
    if kill -0 "$pid" 2>/dev/null; then alive=1; fi
  fi
  rm -rf -- "$scratch"
  rm -f -- "$out/provision" "$out/native.test"
  listener=0
  [[ -z $(ss -H -ltn 'sport = :7481') ]] || listener=1
  printf 'process_alive=%s listener=%s scratch_absent=%s\n' "$alive" "$listener" "$(test ! -e "$scratch" && printf yes || printf no)" > "$out/cleanup.txt"
  (( alive == 0 && listener == 0 )) && [[ ! -e $scratch ]] || exit 1
  exit "$rc"
}
trap finish EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
mkdir "$scratch/data" "$scratch/sockets"
export PP04_S3_ENDPOINT=http://127.0.0.1:7481 PP04_S3_BUCKET=charter-pp09-protected
# Hex-only generated values; read with split, never eval or echo.
read -r PP04_S3_ADM_ACCESS PP04_S3_ADM_SECRET PP09_REVIS_RT_ACCESS PP09_REVIS_RT_SECRET < <(python3 - "$scratch/iam.json" <<'PY'
import json, secrets, sys
from pathlib import Path
bucket = 'arn:aws:s3:::charter-pp09-protected'
identities, values = [], []
for role in ('admin', 'runtime'):
    access, secret = role + secrets.token_hex(10), secrets.token_hex(32)
    values += [access, secret]
    identities.append(dict(name=role, credentials=[dict(accessKey=access, secretKey=secret)], actions=['Admin'] if role == 'admin' else [], policyNames=[] if role == 'admin' else ['RevisionRuntime']))
policy = {'Version':'2012-10-17','Statement':[
    {'Effect':'Allow','Action':['s3:GetBucketVersioning','s3:GetBucketObjectLockConfiguration','s3:ListBucketVersions'],'Resource':[bucket]},
    {'Effect':'Allow','Action':['s3:GetObjectVersion','s3:GetObjectRetention'],'Resource':[bucket+'/*']},
    {'Effect':'Allow','Action':['s3:PutObject'],'Resource':[bucket+'/charter/synthetic/*']}]}
Path(sys.argv[1]).write_text(json.dumps(dict(identities=identities,policies=[dict(name='RevisionRuntime',content=json.dumps(policy))])))
print(*values)
PY
)
export PP04_S3_ADM_ACCESS PP04_S3_ADM_SECRET PP09_REVIS_RT_ACCESS PP09_REVIS_RT_SECRET
"$weed" mini -dir="$scratch/data" -ip=127.0.0.1 -ip.bind=127.0.0.1 \
  -master.telemetry=false -webdav=false -vector=false -admin.port.legacy=0 \
  -grpc.localSocketDir="$scratch/sockets" -filer.localSocket="$scratch/filer.sock" -s3.localSocket="$scratch/s3.sock" \
  -s3.port=7481 -s3.port.iceberg=0 -s3.port.lance=0 -s3.iam.config="$scratch/iam.json" \
  -s3.iam.readOnly=true -s3.iam.selfServiceRequiresGrant=true > "$out/server.log" 2>&1 &
pid=$!
ready=0
for ((i=0;i<60;i++)); do
  kill -0 "$pid"
  if [[ $(curl --noproxy '*' --max-time 1 -so /dev/null -w '%{http_code}' "$PP04_S3_ENDPOINT/" || true) == 403 ]]; then ready=1; break; fi
  sleep .25
done
(( ready == 1 ))
"$out/provision" > "$out/provision.log" 2>&1
{ go version; printf 'weed_sha256=%s\n' "$want"; git rev-parse HEAD; } > "$out/pins.txt"
PP09_REVISION_NATIVE=disposable-loopback "$out/native.test" -test.run '^TestPP09RevisionNative$' -test.v -test.timeout=100s > "$out/native.log" 2>&1
