# Disposable PostgreSQL for external test fixtures

For any run that needs an external `CHARTER_TEST_DATABASE_URL` (for
example an ad-hoc qualification session, or `scripts/pp10-ci-mirror.sh`,
which does not create its own database), use the supported launcher:

- script: `scripts/disposable-postgres.sh`
- this document: `docs/disposable-postgres.md`

## The pattern being replaced

Do not improvise a throwaway database like this:

```bash
docker rm -f rc4a-<round>-pg 2>/dev/null || true
docker run -d --name rc4a-<round>-pg -e POSTGRES_USER=charter ... postgres:16
# ... later:
docker rm -f rc4a-<round>-pg
```

With no mount for `/var/lib/postgresql/data`, Docker creates an
**anonymous volume** for the PostgreSQL image's declared data volume.
Removing the container by name without `-v` strands that volume
(observed at roughly 1 GB per round). Checking only that no container or
network remains misses the leak entirely.

**Protection scope:** `scripts/disposable-postgres.sh` protects only
workloads that actually use this launcher. Arbitrary external docker
commands are NOT protected by repository code: a shell that runs its own
`docker run` / `docker rm` commands gets no named volume, no labels, no
state file and no receipt from this helper, however it is invoked
afterwards.

## Preferred usage: `run` (start, workload, teardown in one invocation)

```bash
state_dir="$(mktemp -d)"   # a fresh, dedicated directory for this run
scripts/disposable-postgres.sh run "$state_dir" -- go test ./...
```

`run` starts the database, reads the DSN back from the state file and
exports it as `CHARTER_TEST_DATABASE_URL` for the workload only, runs
the workload, then tears everything down — including on INT/TERM, which
are forwarded to the workload process group. The workload's exit status is
preserved (see "Exit status" in the script header for the signal and
cleanup-failure rules), and `<state_dir>/cleanup-receipt.txt` records
the outcome.

**SIGINT precondition (start and run modes):** the launcher-side
handling requires the launcher to start with SIGINT not ignored — for
example from an interactive shell, a job-control shell, or a supervisor
that resets the disposition. A launcher started as a background job
from a non-interactive shell without job control inherits SIGINT as
ignored, and bash cannot trap a signal ignored on entry, so the INT
trap silently never fires (in `run` mode the workload then runs to
natural completion). The workload side is handled by the launcher: it
enables monitor mode (`set -m`) around the workload spawn so the
workload starts with default SIGINT/SIGQUIT dispositions instead of
the ignored dispositions a plain async spawn would inherit, which is
what makes forwarding an INT to the launcher terminate a workload that
installs no handler of its own. SIGTERM handling is unaffected by this
precondition.

## Manual usage: `start` / `dsn` / `stop`

```bash
state_dir="$(mktemp -d)"
scripts/disposable-postgres.sh start "$state_dir"
export CHARTER_TEST_DATABASE_URL="$(scripts/disposable-postgres.sh dsn "$state_dir")"
# ... run tests against CHARTER_TEST_DATABASE_URL ...
scripts/disposable-postgres.sh stop "$state_dir"
```

Always call `stop` after a successful `start`, even when the workload
failed; use a shell `trap` in the calling fixture if the fixture itself
may exit early, so `stop` still runs. `stop` is idempotent-safe:
stopping an already-cleaned run succeeds if the objects are verifiably
absent.

The DSN is secret-bearing: it embeds the per-run PostgreSQL password.
Consume the `dsn` output directly into an environment variable. Do not
log it, echo it into evidence files, paste it into issues, or commit
it. `start` never prints the password or DSN; `dsn` prints the DSN to
stdout only, for the caller to capture.

## What the launcher creates

Per invocation, with a fresh `run_id` and a fresh non-overridable
`owner_token`:

- network `charter-dpg-<run_id>-net`
- named volume `charter-dpg-<run_id>-data`, mounted at
  `/var/lib/postgresql/data` (no anonymous volumes)
- container `charter-dpg-<run_id>-pg` (`postgres:16` by default, local
  image only — never pulled; override with
  `CHARTER_DISPOSABLE_PG_IMAGE`), publishing only an ephemeral loopback
  port (`127.0.0.1::5432`, read back from inspect for the DSN)

All three objects carry `run_id`, `launcher` and `owner_token` labels.
Any pre-existing object with a planned name makes `start`/`run` refuse
(fail closed) without adopting, mounting or removing it. The password
is generated per run and passed to the container by environment
passthrough only, never as an argument value.

## State file and cleanup receipt

`<state_dir>/state.txt` (mode `0600`) is written **before** any docker
create with the planned names, `run_id`, `owner_token`, launcher label
and password, then updated with exact container/network IDs, the volume
created flag, the assigned port, DSN and image. Teardown never deletes
it: it is the attribution receipt for a hard-killed run. Keep it until
the receipt shows `cleanup_status=ok`.

`<state_dir>/cleanup-receipt.txt` is written by every teardown with
exactly these fields:

- `run_id`
- `workload_exit` — workload status for `run`; the causing exit for a
  failed `start`; `none` for a standalone `stop`
- `cleanup_exit` — `0` iff cleanup fully verified, else `1`
- `container_absent`, `volume_absent`, `network_absent` —
  each `yes|no|unknown`
- `cleanup_status` — `ok|failed|unknown`

Teardown order is container (exact ID, label-verified), then volume
(exact name, only if the created flag is set in the state file and its
labels match — creating a volume by an existing name silently adopts
it, so the flag is set only after label verification at create time),
then network (exact ID/labels). There are no pattern, filter, listing
or bulk-removal steps.

When a foreign pre-existing object under a planned name is correctly
left untouched, the resulting receipt reports `cleanup_status=failed`
because the named object is still present; that is a truthful
fail-closed refusal, not a teardown malfunction. Signals
(INT/TERM/HUP/QUIT) received during teardown are ignored so teardown
completes and writes its receipt, and the state file is retained for a
later `stop` retry regardless. The receipt is written to a mktemp file
in the state dir, chmodded `0600`, and `mv`-replaced into place
(atomic, replacing rather than following a pre-planted receipt
symlink). If any receipt-write step (mktemp, chmod, write or mv)
fails, `cleanup_exit` is forced to `1` before the final receipt
content is written, the failure is printed to stderr and the exit
status is forced nonzero, since a missing receipt cannot be relied on
as the signal — and an installed receipt never claims
`cleanup_exit=0` after a failed receipt-write step.

## Daemon unavailable: uncertainty, never false absence

- At `start`/`run`: the launcher fails closed before creating anything
  if the daemon cannot be reached.
- At `stop` (or during `run` teardown): if the daemon cannot verify an
  object, the receipt records `*_absent=unknown` and
  `cleanup_status=unknown`, the exit is nonzero, and the state file is
  retained. `unknown` means "not verified", not "absent": retry `stop`
  once the daemon is back rather than assuming the objects are gone.

## Hard-kill residue: attribution and exact manual cleanup

If the launcher process is hard-killed (for example `kill -9`), no trap
runs and the run's objects may remain. Attribute and clean up using
**only** the state file:

1. Read `<state_dir>/state.txt`. It gives the exact planned names
   (`container_name`, `network_name`, `volume_name`), `run_id`,
   `owner_token`, `launcher`, any captured exact IDs, and whether
   `volume_created=yes`.
2. Inspect each exact object by its recorded name or ID and check that
   its `run_id`, `launcher` and `owner_token` labels are exactly the
   state-file values. If any label differs, or the daemon cannot
   answer, stop: that object is not proven to be this run's — do not
   remove it, and do not guess from a listing.
3. Remove the container by the exact inspected ID
   (`docker rm -f <container-id>`), not by a reconstructed name.
4. Remove the volume only when `volume_created=yes` in the state file
   **and** its labels verified in step 2, by its exact recorded name
   (`docker volume rm <volume_name>`). If `volume_created=no`, the
   automated path intentionally never touches the volume; treat a
   label-verified match there as an operator decision: re-verify the
   labels against the state file immediately before any removal, and
   record the attribution in your evidence. Never remove a volume
   whose labels were not verified.
5. Remove the network by its exact inspected ID
   (`docker network rm <network-id>`).
6. Re-inspect each exact object. A daemon error here is `unknown`, not
   absent; wait for the daemon and re-check before claiming cleanup.

Preferred order is container, then volume, then network, as above. Do
not use bulk removal, label/name filters over listings, or any sweep to
"clean up" residue: exact names and labels from the state file only.

Normally, simply calling `stop <state_dir>` performs steps 2–6
automatically (including label-verified name recovery when an ID was
never recorded); the manual procedure is for cases where even `stop`
cannot run or a hard kill left the state file mid-update.

## pp10-ci-mirror.sh

`scripts/pp10-ci-mirror.sh` does not create its own database. Provision
one with this launcher first, for example:

```bash
state_dir="$(mktemp -d)"
scripts/disposable-postgres.sh run "$state_dir" -- bash scripts/pp10-ci-mirror.sh <new-evidence-dir>
```

or with `start`/`dsn`/`stop` around the mirror invocation. Always stop
the database afterwards and keep the cleanup receipt with the evidence.

## Environment overrides

- `CHARTER_DISPOSABLE_PG_RUN_ID` — overrides `run_id` solely to force a
  planned-name collision during qualification. Charset-validated
  (letters, digits, `_`, `.`, `-`, starting alphanumeric). It is
  attribution only: a forced-same-`run_id` object from another
  invocation has a different `owner_token` and is refused, never
  adopted or removed.
- `CHARTER_DISPOSABLE_PG_IMAGE` — image to run (default `postgres:16`).
  The image must already exist locally; the launcher never pulls.

There is intentionally no override for `owner_token`, the password, or
the DSN.
