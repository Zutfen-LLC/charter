#!/usr/bin/env bash
# PP09 feasibility: disposable loopback SeaweedFS (pinned 4.55) with the same
# restricted runtime/admin/records identities used by the C09 lab. Synthetic only.
# usage: start-seaweed.sh <weed-binary> <private-dir>
set -Eeuo pipefail
WEED=$1; PRIVATE=$2; umask 077
[[ $(sha256sum "$WEED" | cut -d' ' -f1) == b0e48a0d0bd26d206cc4e96b3edcfebded8086b47d77f619b9a676f4f51abd36 ]] || { echo 'weed hash mismatch' >&2; exit 1; }
mkdir -p "$PRIVATE/data"
python3 - "$PRIVATE" <<'PY'
import json,secrets,sys,pathlib
p=pathlib.Path(sys.argv[1]); b='charter-pp09-protected'; ids=[]
for role in ('admin','runtime','records'):
    a=role[:3]+secrets.token_hex(10); s=secrets.token_hex(32)
    (p/(role+'.json')).write_text(json.dumps({'access':a,'secret':s}))
    ids.append(dict(name=role,credentials=[dict(accessKey=a,secretKey=s)],actions=['Admin'] if role=='admin' else [],policyNames=[] if role=='admin' else (['Runtime'] if role=='runtime' else ['Records'])))
rt={'Version':'2012-10-17','Statement':[{'Effect':'Allow','Action':['s3:GetBucketVersioning','s3:GetBucketObjectLockConfiguration','s3:ListBucketVersions'],'Resource':['arn:aws:s3:::'+b]},{'Effect':'Allow','Action':['s3:PutObject','s3:GetObjectVersion','s3:GetObjectRetention'],'Resource':['arn:aws:s3:::'+b+'/*']}]}
rc={'Version':'2012-10-17','Statement':[{'Effect':'Allow','Action':rt['Statement'][0]['Action'],'Resource':['arn:aws:s3:::'+b]},{'Effect':'Allow','Action':['s3:PutObject','s3:GetObjectVersion','s3:GetObjectRetention','s3:GetObjectLegalHold','s3:PutObjectLegalHold','s3:PutObjectRetention','s3:DeleteObject','s3:DeleteObjectVersion'],'Resource':['arn:aws:s3:::'+b+'/*']}]}
(p/'iam.json').write_text(json.dumps({'identities':ids,'policies':[{'name':'Runtime','content':json.dumps(rt)},{'name':'Records','content':json.dumps(rc)}]}))
PY
nohup "$WEED" mini -dir="$PRIVATE/data" -ip=127.0.0.1 -ip.bind=127.0.0.1 -s3.port=7481 -s3.iam.config="$PRIVATE/iam.json" -s3.iam.readOnly=true -s3.iam.selfServiceRequiresGrant=true >"$PRIVATE/server.log" 2>&1 &
echo $! >"$PRIVATE/weed.pid"
for i in $(seq 1 60); do
  c=$(curl --noproxy '*' -s --max-time 1 -o /dev/null -w '%{http_code}' http://127.0.0.1:7481/ || true)
  [[ $c == 403 ]] && { echo ready; exit 0; }; sleep 1
done
echo 'readiness failed' >&2; exit 1
