# Shared C09 source preflight. Source this from the native and verifier drivers.
c09_require_source() {
  local root=$1 expected=${CHARTER_C09_CANDIDATE:-} actual dirty
  if [[ ! $expected =~ ^[0-9a-f]{40}$ ]]; then
    echo 'set CHARTER_C09_CANDIDATE to the exact trusted 40-character commit SHA' >&2
    return 64
  fi
  actual=$(git -C "$root" rev-parse HEAD) || return 64
  dirty=$(git -C "$root" status --porcelain=v1 --untracked-files=all) || return 64
  if [[ $actual != "$expected" || -n $dirty ]]; then
    echo 'C09 requires a clean checkout at the exact candidate SHA' >&2
    return 64
  fi
}
