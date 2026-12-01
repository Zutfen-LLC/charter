#!/usr/bin/env bash
# PP09 bounded decision-scoped architecture prototype: container-side
# runner (executed inside the Go toolchain container by run.sh). Modes
# (round-3): "compile" vets and compiles the tagged test binary plus the
# separated-authority daemon; "run" starts the pinned native SeaweedFS
# instance on loopback, provisions the fresh v2 namespace, runs the tagged
# prototype test suite, and tears down with receipts. Private outputs stay
# under /out.
set -Eeuo pipefail
umask 077
cd /src
mkdir -p /out/native /out/gotmp /out/home
export PP09_PROTO_OUT=/out/proto
mkdir -m700 -p "$PP09_PROTO_OUT"

case "${1:-run}" in
compile)
  # Compile BEFORE creating native host state (also type-checks the
  # packages under their build tag). The separated-authority daemon is a
  # static binary (CGO_ENABLED=0) so the pinned-postgres helper container
  # can execute it as the dedicated synthetic identity (round-3 §6).
  go vet -tags pp09proto ./internal/pp09proto/ ./internal/pp09proto/authorityd/
  go test -tags pp09proto -c -o /out/prototype.test ./internal/pp09proto
  CGO_ENABLED=0 go build -tags pp09proto -o /out/authorityd ./internal/pp09proto/authorityd/
  # The daemon binary must be executable by the dedicated synthetic identity
  # (the build umask is 077).
  chmod 0755 /out/authorityd
  exit 0
  ;;
run)
  # The prebuilt test binary must exist from the compile phase.
  [[ -x /out/prototype.test ]] || { echo 'compiled test binary missing (run the compile phase first)' >&2; exit 1; }
  ;;
*)
  echo "unknown mode $1 (compile|run)" >&2
  exit 2
  ;;
esac

# Ports must be unoccupied.
for p in 7481 7491; do
  if (exec 3<>"/dev/tcp/127.0.0.1/$p") 2>/dev/null; then echo "port $p occupied" >&2; exit 1; fi
done

scratch=/out/native/scratch
mkdir -p "$scratch/data"
bucket=charter-pp09proto-v2
# Hex-only generated values; read with split, never eval or echo.
read -r PP09_PROTO_ADM_ACCESS PP09_PROTO_ADM_SECRET PP09_PROTO_RT_ACCESS PP09_PROTO_RT_SECRET PP09_PROTO_RC_ACCESS PP09_PROTO_RC_SECRET < <(python3 - "$scratch/iam.json" <<'PY'
import json, secrets, sys
from pathlib import Path
bucket = 'arn:aws:s3:::charter-pp09proto-v2'
identities, values = [], []
for role in ('admin', 'runtime', 'records'):
    access, secret = role[:3] + secrets.token_hex(10), secrets.token_hex(32)
    values += [access, secret]
    identities.append(dict(name=role, credentials=[dict(accessKey=access, secretKey=secret)],
                           actions=['Admin'] if role == 'admin' else [], policyNames=[] if role == 'admin' else ['ProtoRuntime' if role == 'runtime' else 'ProtoRecords']))
runtime = {'Version': '2012-10-17', 'Statement': [
    {'Effect': 'Allow', 'Action': ['s3:GetBucketVersioning', 's3:GetBucketObjectLockConfiguration', 's3:ListBucketVersions'], 'Resource': [bucket]},
    {'Effect': 'Allow', 'Action': ['s3:PutObject', 's3:GetObjectVersion', 's3:GetObjectRetention'], 'Resource': [bucket + '/*']}]}
records = {'Version': '2012-10-17', 'Statement': runtime['Statement'] + [
    {'Effect': 'Allow', 'Action': ['s3:DeleteObject', 's3:DeleteObjectVersion', 's3:PutObjectRetention', 's3:GetObjectLegalHold', 's3:PutObjectLegalHold'], 'Resource': [bucket + '/*']}]}
Path(sys.argv[1]).write_text(json.dumps(dict(identities=identities, policies=[
    dict(name='ProtoRuntime', content=json.dumps(runtime)),
    dict(name='ProtoRecords', content=json.dumps(records))])))
print(*values)
PY
)
export PP09_PROTO_RT_ACCESS PP09_PROTO_RT_SECRET PP09_PROTO_RC_ACCESS PP09_PROTO_RC_SECRET PP09_PROTO_ADM_ACCESS PP09_PROTO_ADM_SECRET
export PP09_PROTO_WEED_ENDPOINT=http://127.0.0.1:7481 PP09_PROTO_BUCKET="$bucket" PP09_PROTO_WEED_BIN=/opt/weed/weed
export PP09_PROTO=disposable-loopback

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
  rm -f -- /out/prototype.test /out/authorityd
  listener7481=0; listener7491=0
  (exec 3<>/dev/tcp/127.0.0.1/7481) 2>/dev/null && listener7481=1
  (exec 3<>/dev/tcp/127.0.0.1/7491) 2>/dev/null && listener7491=1
  printf 'process_alive=%s listener7481=%s listener7491=%s scratch_absent=%s\n' "$alive" "$listener7481" "$listener7491" "$(test ! -e $scratch && printf yes || printf no)" > /out/native/cleanup.txt
  (( alive == 0 && listener7481 == 0 && listener7491 == 0 )) && [[ ! -e $scratch ]] || exit 1
  exit "$rc"
}
trap finish EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

/opt/weed/weed mini -dir="$scratch/data" -ip=127.0.0.1 -ip.bind=127.0.0.1 \
  -master.telemetry=false -webdav=false -vector=false -admin.port.legacy=0 \
  -s3.port=7481 -s3.port.iceberg=0 -s3.port.lance=0 -s3.iam.config="$scratch/iam.json" \
  -s3.iam.readOnly=true -s3.iam.selfServiceRequiresGrant=true > /out/native/server.log 2>&1 &
pid=$!
# Wait for the full startup banner: the mini's filer becomes ready seconds
# AFTER the S3 TCP listener; bucket operations before that are refused.
ready=0
for ((i=0;i<240;i++)); do
  kill -0 "$pid" || break
  if grep -q "ready to use" /out/native/server.log 2>/dev/null; then ready=1; break; fi
  sleep .25
done
if (( ready == 0 )) && grep -q "ready to use" /out/native/server.log 2>/dev/null; then ready=1; fi
(( ready == 1 )) || { echo 'native instance not ready' >&2; exit 1; }

go run scripts/pp09-prototype/provision.go > /out/native/provision.log 2>&1
{ go version; printf 'repo_head=%s\n' "${PP09_PROTO_REPO_HEAD:-unknown}"; } > /out/native/pins-inner.txt 2>&1

PP09_PROTO=disposable-loopback /out/prototype.test -test.v -test.timeout=1500s ${PP09_PROTO_TEST_FILTER:+-test.run "$PP09_PROTO_TEST_FILTER"} > /out/prototype.log 2>&1
