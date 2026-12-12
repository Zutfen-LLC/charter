#!/usr/bin/env bash
# One entry point for the disposable local stack.
#   scripts/dev.sh test       start DB, run all Go + contract tests, tear down
#   scripts/dev.sh up|down    start / destroy the DB only
# Prerequisites: Go >= 1.24, Docker with compose v2, Python 3 (contract tests).
# Set CHARTER_TEST_DATABASE_URL to use your own disposable Postgres instead of Docker.
#   scripts/dev.sh up also migrates (as the schema owner) and creates the
#   least-privilege serving logins, then prints the environment to serve with.
set -euo pipefail
cd "$(dirname "$0")/.."
URL_DEFAULT='postgres://charter:charter-dev-only@127.0.0.1:55432/charter?sslmode=disable'

case "${1:-}" in
  up)
    docker compose up -d --wait db
    # Bootstrap only: the owner credential is used here and never by `serve`.
    # The acknowledgement (UPGRADING.md) only matters when upgrading a kept
    # dev database; this script provisions every login right after migrating.
    CHARTER_MIGRATE_ACK=0024_records_credentials,0025_privileged_identity_guard,0026_inspection_grants \
      CHARTER_MIGRATE_DATABASE_URL="$URL_DEFAULT" go run ./cmd/charter migrate
    # Single source for each login's credentials: the provisioned password
    # and the printed URL are built from the same variables, so they cannot
    # drift apart (RC4-a correction: the records URL previously printed the
    # evidence password).
    ws_user=${WS_USER:-charter_ws}; ws_password=${WS_PASSWORD:-charter-ws-dev-only}
    ev_user=${EV_USER:-charter_ev}; ev_password=${EV_PASSWORD:-charter-ev-dev-only}
    rec_user=${REC_USER:-charter_rec}; rec_password=${REC_PASSWORD:-charter-rec-dev-only}
    docker compose exec -T db psql -q -U charter -d charter \
      -v ws_user="$ws_user" -v ws_password="$ws_password" \
      -v ev_user="$ev_user" -v ev_password="$ev_password" \
      -v rec_user="$rec_user" -v rec_password="$rec_password" \
      < scripts/provision-runtime-roles.sql
    export CHARTER_DATABASE_URL="postgres://$ws_user:$ws_password@127.0.0.1:55432/charter?sslmode=disable"
    export CHARTER_EVIDENCE_DATABASE_URL="postgres://$ev_user:$ev_password@127.0.0.1:55432/charter?sslmode=disable"
    export CHARTER_RECORDS_DATABASE_URL="postgres://$rec_user:$rec_password@127.0.0.1:55432/charter?sslmode=disable"
    # Prove every printed credential actually authenticates. The check runs
    # inside the db container against its eth0 address (not loopback, whose
    # trust rule would mask a wrong password) on the container port (5432);
    # the credentials themselves are exactly the printed ones.
    db_ip=$(docker compose exec -T db hostname -i | awk '{print $1}')
    [ -n "$db_ip" ] || { echo "cannot determine db container address for credential check" >&2; exit 1; }
    for v in CHARTER_DATABASE_URL CHARTER_EVIDENCE_DATABASE_URL CHARTER_RECORDS_DATABASE_URL; do
      check_url="${!v/127.0.0.1:55432/$db_ip:5432}"
      docker compose exec -T db psql -q -v ON_ERROR_STOP=1 -Atc "SELECT 1" "$check_url" >/dev/null \
        || { echo "dev credential for $v does not authenticate" >&2; exit 1; }
    done
    cat <<EOT
Serve with the restricted logins (never the owner):
  export CHARTER_DATABASE_URL='$CHARTER_DATABASE_URL'
  export CHARTER_EVIDENCE_DATABASE_URL='$CHARTER_EVIDENCE_DATABASE_URL'
  export CHARTER_RECORDS_DATABASE_URL='$CHARTER_RECORDS_DATABASE_URL'
  go run ./cmd/charter serve
EOT
    ;;
  down) docker compose down -v ;;
  test)
    if [ -z "${CHARTER_TEST_DATABASE_URL:-}" ]; then
      docker compose up -d --wait db
      trap 'docker compose down -v' EXIT
      export CHARTER_TEST_DATABASE_URL="$URL_DEFAULT"
    fi
    test -z "$(gofmt -l .)" || { echo "gofmt needed:"; gofmt -l .; exit 1; }
    go vet ./...
    go test -count=1 ./...
    python3 -m unittest discover -s tests/contracts
    ;;
  *) echo "usage: $0 test|up|down" >&2; exit 2 ;;
esac
