#!/bin/bash
# Run from the source tree under the caller's provisioned, isolated environment.
# Usage: bash scripts/pp10-ci-mirror.sh NEW_EVIDENCE_DIR
set -u
if [ "$#" -ne 1 ] || [ -e "$1" ]; then echo 'supply a new evidence directory' >&2; exit 2; fi
E=$1
mkdir -p "$E" || exit 2
head_before=$(git rev-parse HEAD) || exit 2
[ -z "$(git status --porcelain)" ] || { echo 'source tree must be clean' >&2; exit 2; }
fail=0
gate() {
  local n=$1 command=$2 rc
  printf '=== G%s\n' "$n"
  { printf 'HEAD=%s\n' "$head_before"; sh -c "$command"; } >"$E/gate-$n.log" 2>&1
  rc=$?
  printf 'EXIT=%s\n' "$rc" >>"$E/gate-$n.log"
  if [ "$rc" -eq 0 ]; then printf 'G%s PASS\n' "$n"; else printf 'G%s FAIL\n' "$n"; fail=$((fail+1)); fi
}
gate 01 'out=$(gofmt -l .) || exit $?; [ -z "$out" ] || { printf "%s\n" "$out"; exit 1; }; echo G01_PASS'
gate 02 'go vet ./...'
gate 03 'go vet -tags retention_drill ./...'
gate 04 'go test -tags retention_drill -count=1 -run "^$" ./cmd/charter/'
gate 05 'go vet -tags pp10restore ./...'
gate 06 'go test -tags pp10restore -count=1 -run "^$" ./internal/server/'
gate 07 'go vet -tags pp10continuity ./...'
gate 08 'go test -tags pp10continuity -count=1 -run "^$" ./internal/server/'
gate 09 'go test -tags "pp10continuity pp10drill" -count=1 -run "^$" ./internal/server/'
gate 10 '"${PP10_STATICCHECK:-staticcheck}" -version && "${PP10_STATICCHECK:-staticcheck}" ./...'
gate 11 'work=$(mktemp -d) || exit 1; trap '\''rm -rf "$work"'\'' EXIT
list_status=0; go list ./... >"$work/packages" 2>"$work/list.stderr" || list_status=$?
go_status=0; go test -json -count=1 ./... >"$work/events" 2>"$work/test.stderr" || go_status=$?
report_status=0; python3 scripts/ci-go-report.py "$work/events" "$go_status" "$work/packages" || report_status=$?
cat "$work/list.stderr" "$work/test.stderr"
printf "LIST_EXIT=%s TEST_EXIT=%s REPORT_EXIT=%s\n" "$list_status" "$go_status" "$report_status"
[ "$list_status" -eq 0 ] && [ "$go_status" -eq 0 ] && [ "$report_status" -eq 0 ] || exit 1
echo G11_PASS'
gate 12 'PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests/contracts && echo G12_PASS'
head_after=$(git rev-parse HEAD) || exit 2
if [ "$head_before" != "$head_after" ] || [ -n "$(git status --porcelain)" ]; then echo 'source identity changed' >&2; fail=$((fail+1)); fi
printf 'FAILURES=%s\n' "$fail" | tee "$E/summary.txt"
[ "$fail" -eq 0 ]
