#!/usr/bin/env bash
# Guest side of the C09 native fixture; invoked from the staged driver.
set -Eeuo pipefail
umask 077
P=/mnt/rgw-payload; E=/mnt/rgw-evidence; PRIVATE=/run/c05-private
cd "$P"
[[ $(find /sys/class/net -mindepth 1 -maxdepth 1 -printf '%f\n' | sort | tr '\n' ' ') == 'lo ' ]]
[[ $(wc -l </proc/net/route) == 1 ]]
[[ $(sha256sum weed | cut -d' ' -f1) == b0e48a0d0bd26d206cc4e96b3edcfebded8086b47d77f619b9a676f4f51abd36 ]]
# Every staged input is verified against the manifest hashed by the driver at
# staging time before anything from the payload is executed, and the candidate
# identity the driver passes is checked against the manifest-covered source
# record rather than trusted on its own.
sha256sum --quiet -c MANIFEST.sha256
source "$P/source.txt"
[[ ${C09_REPO_HEAD:?} == "$repo_head" && "$payload_source" == "git-archive:$repo_head" ]] || { echo 'candidate identity mismatch' >&2; exit 1; }
suffix=${C09_RUN_UUID//-/}
[[ ${C09_RUN_UUID:?} == "$run_uuid" && "$C04_RUN" == "${suffix:0:16}" && $(hostname) == "$guest_hostname" && "$guest_hostname" == "c09-run-$suffix" ]] || { echo 'guest run identity mismatch' >&2; exit 1; }
export C09_REPO_TREE=$repo_tree
./weed version
export C04_STORAGE=seaweed C04_BUCKET_DEFAULT_ONLY=1 C04_PRIVATE="$PRIVATE" C04_SERVING_FILES=/run/charter-c09-serving
mkdir -m 0711 "$C04_SERVING_FILES"; mkdir -m 0700 "$PRIVATE/data"
python3 - <<'PY'
import json,os,pathlib,secrets
p=pathlib.Path(os.environ['C04_PRIVATE']); b='charter-c04-protected-'+os.environ['C04_RUN']; identities=[]
for role in ('rgwq110-admin','rgwq110-runtime','c07-records'):
 a=('c07' if role=='c07-records' else 'c04')+secrets.token_hex(10); s=secrets.token_hex(32)
 (p/(role+'.json')).write_text(json.dumps({'user_id':role,'keys':[{'access_key':a,'secret_key':s}]}))
 policies=[] if role=='rgwq110-admin' else (['C07Records'] if role=='c07-records' else ['C04Runtime'])
 identities.append(dict(name=role,credentials=[dict(accessKey=a,secretKey=s)],actions=['Admin'] if role.endswith('admin') else [],policyNames=policies))
runtime={'Version':'2012-10-17','Statement':[{'Effect':'Allow','Action':['s3:GetBucketVersioning','s3:GetBucketObjectLockConfiguration','s3:ListBucketVersions'],'Resource':['arn:aws:s3:::'+b]},{'Effect':'Allow','Action':['s3:PutObject','s3:GetObjectVersion','s3:GetObjectRetention'],'Resource':['arn:aws:s3:::'+b+'/*']}]}
records={'Version':'2012-10-17','Statement':[{'Effect':'Allow','Action':['s3:GetBucketVersioning','s3:GetBucketObjectLockConfiguration','s3:ListBucketVersions'],'Resource':['arn:aws:s3:::'+b]},{'Effect':'Allow','Action':['s3:PutObject','s3:GetObjectVersion','s3:GetObjectRetention','s3:GetObjectLegalHold','s3:PutObjectLegalHold','s3:PutObjectRetention','s3:DeleteObject','s3:DeleteObjectVersion'],'Resource':['arn:aws:s3:::'+b+'/*']}]}
(p/'iam.json').write_text(json.dumps({'identities':identities,'policies':[{'name':'C04Runtime','content':json.dumps(runtime)},{'name':'C07Records','content':json.dumps(records)}]}))
PY
# Start with IAM loaded before readiness, matching accepted C08 startup order.
./weed mini -dir="$PRIVATE/data" -ip=127.0.0.1 -ip.bind=127.0.0.1 -s3.port=7481 -s3.iam.config="$PRIVATE/iam.json" -s3.iam.readOnly=true -s3.iam.selfServiceRequiresGrant=true >"$PRIVATE/private-server.log" 2>&1 &
pid=$!
trap 'kill -TERM "$pid" 2>/dev/null || true; wait "$pid" || true; chown -R "$(stat -c %u:%g "$E")" "$E/run"' EXIT
export CHARTER_DRILL_STORAGE_PID=$pid
# Bind the exact executables this guest runs (hashes of the verified payload)
# to the candidate identity into the evidence root before any lane starts.
python3 - "$E/run" <<'PY'
import hashlib,json,os,pathlib,socket,sys
out=pathlib.Path(sys.argv[1]); out.mkdir(parents=True,exist_ok=True)
P=pathlib.Path('/mnt/rgw-payload')
def sha(n): return hashlib.sha256((P/n).read_bytes()).hexdigest()
binding={'repo_head':os.environ['C09_REPO_HEAD'],'payload_source':'git-archive:'+os.environ['C09_REPO_HEAD'],
 'repo_tree':os.environ['C09_REPO_TREE'],'run_uuid':os.environ['C09_RUN_UUID'],'guest_hostname':socket.gethostname(),
 'manifest_sha256':sha('MANIFEST.sha256'),'weed_sha256':sha('weed'),'charter_sha256':sha('charter'),
 'c09_pilot_test_sha256':sha('c09-pilot.test') if (P/'c09-pilot.test').exists() else None,
 'native_probe_sha256':sha('native-probe.py'),'lab_qualification_sha256':sha('lab-qualification.py'),'guest_script_sha256':sha('run.sh')}
(out/'binary-binding.json').write_text(json.dumps(binding,indent=1,sort_keys=True)+'\n')
print('binary binding', json.dumps(binding,sort_keys=True))
PY
ready=0
for ((i=0;i<45;i++)); do
 code=$(curl --noproxy '*' -sS --max-time 1 -o /dev/null -w '%{http_code}' http://127.0.0.1:7481/ 2>/dev/null || true)
 [[ $code == 403 ]] && { ready=1; break; }
 kill -0 "$pid" || { echo 'SeaweedFS exited before readiness' >&2; exit 1; }; sleep 1
done
[[ $ready == 1 ]] || { echo 'SeaweedFS readiness failed' >&2; exit 1; }
python3 ./native-probe.py
python3 ./lab-qualification.py
[[ ${C09_MODE:?} == probe ]] && { echo 'native-probe and lab-qualification passed; probe-only does not claim C09'; exit 0; }
[[ -x ./c09-pilot.test ]] || { echo 'missing compiled retention_drill C09 test binary' >&2; exit 1; }
source "$PRIVATE/serving.env"
# The foreign pilot instance (C09 B03) is bound to its own coordination database and
# therefore to its own signed qualification statement, when one was issued.
[[ -f "$PRIVATE/serving-foreign.env" ]] && source "$PRIVATE/serving-foreign.env"
export CHARTER_EVIDENCE_BACKEND=s3-object-lock CHARTER_ADDR=127.0.0.1:25434 CHARTER_DRILL_BINARY="$P/charter"
if [[ $C09_MODE == c08 ]]; then
  export CHARTER_DRILL_OUTPUT="$E/run/c08-$C04_RUN"
  ./c09-pilot.test -test.v -test.run '^TestC08NativeExportDrill$' -test.timeout 5m
  ./c09-pilot.test -test.v -test.run '^TestC08Native(History|SharedDisposition|RecoveryMatrix|Concurrency)Drill$' -test.timeout 15m
  exit 0
fi
if [[ $C09_MODE == disposal ]]; then
  export CHARTER_DRILL_OUTPUT="$E/run/c09-$C04_RUN"
  ./c09-pilot.test -test.v -test.run '^TestC09NativeDisposalDrill$' -test.timeout 10m
  exit 0
fi
if [[ $C09_MODE == lane:* ]]; then
  # Development iteration on one lane. The lane's receipts land in the same
  # fixture layout, but nothing here is a C09 qualification claim.
  export CHARTER_DRILL_OUTPUT="$E/run/c09-$C04_RUN"
  case "${C09_MODE#lane:}" in
    workflow) ./c09-pilot.test -test.v -test.run '^TestC09IntegratedGovernancePilot$' -test.timeout 30m;;
    fault) ./c09-pilot.test -test.v -test.run '^TestC09NativeGovernanceFaultDrill$' -test.timeout 20m; ./c09-pilot.test -test.v -test.run '^TestC09NativeRestartDrill$' -test.timeout 15m; cp -- "$CHARTER_DRILL_OUTPUT/c09-restart.json" "$E/c09-restart.json";;
    race) ./c09-pilot.test -test.v -test.run '^TestC09NativeConcurrencyDrill$' -test.timeout 30m;;
    disposal) ./c09-pilot.test -test.v -test.run '^TestC09NativeDisposalDrill$' -test.timeout 10m;;
    history) ./c09-pilot.test -test.v -test.run '^TestC08NativeHistoryDrill$' -test.timeout 5m;;
  esac
  exit 0
fi
export CHARTER_DRILL_OUTPUT="$E/run/c09-$C04_RUN"
./c09-pilot.test -test.v -test.run '^TestC09IntegratedGovernancePilot$' -test.timeout 30m

# Integrated governance fault, concurrency-race and disposal lanes run on the
# same pinned candidate and disposable native stack; each writes its own
# scenario receipts under the same run root. A failure aborts the guest run.
./c09-pilot.test -test.v -test.run '^TestC09NativeGovernanceFaultDrill$' -test.timeout 15m
./c09-pilot.test -test.v -test.run '^TestC09NativeRestartDrill$' -test.timeout 15m
cp -- "$CHARTER_DRILL_OUTPUT/c09-restart.json" "$E/c09-restart.json"
./c09-pilot.test -test.v -test.run '^TestC09NativeConcurrencyDrill$' -test.timeout 25m
./c09-pilot.test -test.v -test.run '^TestC09NativeDisposalDrill$' -test.timeout 10m

# Generate an authentic historical-gap control on the same pinned candidate
# in a separate synthetic fixture. This cannot qualify ordinary C09 expiry.
./c09-pilot.test -test.v -test.run '^TestC08NativeHistoryDrill$' -test.timeout 5m
