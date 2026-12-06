// SPDX-License-Identifier: Apache-2.0
package records

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// AcquireTenantBoundary serializes a control-owner FENCE transition (recovery
// admission or handoff lineage fence) with the ordinary tenant-locked
// authority windows: every authority-sensitive ordinary transaction (the
// resolver, fresh governing transitions and protected releases) holds the
// tenants row lock and then the tenant's recheck advisory lock across its
// in-transaction authority recheck and its Phase 1 / allow-audit commit, so a
// caller that holds this boundary cannot interleave a fence between them.
//
// The row lock is attempted with a bounded wait. A lock wait that times out
// is classified precisely: the current holder is identified through the
// row's xmax (the row-lock owner's transaction id, visible cross-role) and
// pg_locks (unmasked cross-role): a holder whose transactionid self-lock has
// a pid is a LIVE transaction — the boundary is genuinely held and the
// acquisition retries boundedly, then fails CLOSED. A holder whose self-lock
// has no pid is a PREPARED in-doubt transaction — the recovery contract
// (D-15) requires fencing an image that still contains unresolved prepared
// transactions (the drain refuses until the controller resolves them), so
// the fence proceeds without the row lock: the advisory lock held across
// the append linearizes every late ordinary window against it by
// construction (see below). Any other holder state (stale xmax, multixact
// id) is treated conservatively as a live holder.
//
// The returned release function must be called exactly once. It is a
// no-op only when the tenant row was absent (nothing was locked); when
// the boundary was bypassed it commits the advisory-lock transaction,
// releasing the tenant's recheck advisory lock the bypass held across
// the caller's append. The returned probe reports whether the boundary's
// lock-owning session is still alive: the pending-fence protocol calls it
// after committing its marker and before issuing the append, so a session
// lost in between aborts the append instead of letting a fence land inside
// an ordinary window whose marker-free recheck already passed.
func AcquireTenantBoundary(ctx context.Context, db *pgxpool.Pool, tenant string) (func(), func() error, error) {
	const attempts = 3
	for attempt := 0; ; attempt++ {
		tx, err := db.Begin(ctx)
		if err != nil {
			return nil, nil, err
		}
		var locked bool
		_, lockErr := tx.Exec(ctx, `SET LOCAL lock_timeout = '2s'`)
		if lockErr == nil {
			lockErr = tx.QueryRow(ctx, `SELECT true FROM tenants WHERE id=$1 FOR NO KEY UPDATE`, tenant).Scan(&locked)
		}
		if errors.Is(lockErr, pgx.ErrNoRows) {
			// No tenant row in this image: no lock target, no wait. The
			// caller proceeds without a boundary; nothing can race.
			if err := tx.Rollback(ctx); err != nil {
				return nil, nil, err
			}
			return func() {}, func() error { return nil }, nil
		}
		if lockErr != nil {
			// The wait timed out and aborted this transaction. Classify
			// the actual holder of the row.
			tx.Rollback(context.Background()) //nolint:errcheck
			prepared, cerr := rowLockHolderPrepared(ctx, db, tenant)
			if cerr != nil {
				return nil, nil, cerr
			}
			if !prepared {
				if attempt >= attempts-1 {
					return nil, nil, fmt.Errorf("tenant boundary is held by a live transaction or queued behind unresolved prepared state: %w", lockErr)
				}
				continue
			}
			// In-doubt prepared state holds the row until the controller
			// resolves it: fence without the row boundary (D-15), but
			// hold the tenant's recheck advisory lock across the caller's
			// authority append (released by the returned release). EVERY
			// authority-sensitive ordinary transaction — the resolver
			// (resolveIntent), fresh governing transitions (transition)
			// and protected releases (the gated read path) — acquires the
			// same advisory lock inside its row-locked transaction BEFORE
			// its authority recheck, so one of two orders always holds:
			// an ordinary window that already passed the advisory keeps it
			// to the end of its recheck-to-commit window — this fence then
			// waits and linearizes only after that commit, so the capture
			// and disposition observe its durable effects; an ordinary
			// window that reaches the advisory after this fence holds it
			// waits here until the append has landed, and its
			// in-transaction recheck then observes the active fence and
			// refuses. No Phase 1 or allow-audit commit can land under a
			// fence through this path, whatever the transport latency.
			atx, aerr := db.Begin(ctx)
			if aerr != nil {
				return nil, nil, aerr
			}
			if _, err := atx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 7264))`, tenant); err != nil {
				atx.Rollback(context.Background()) //nolint:errcheck
				return nil, nil, err
			}
			probe := boundaryProbe(atx, func() (string, []any) {
				return `SELECT pg_advisory_xact_lock(hashtextextended($1, 7264))`, []any{tenant}
			})
			return func() { _ = atx.Commit(context.Background()) }, probe, nil
		}
		probe := boundaryProbe(tx, func() (string, []any) {
			// The row-lock re-assert is a no-op for the transaction that
			// already holds the lock (same transaction, re-lock).
			return `SELECT true FROM tenants WHERE id=$1 FOR NO KEY UPDATE`, []any{tenant}
		})
		return func() {
			_ = tx.Commit(context.Background())
		}, probe, nil
	}
}

// boundaryProbe reports whether the boundary's lock-owning session is still
// usable: a lost session (crash, termination, connection drop) makes the
// probe error, which the pending-fence protocol treats as "the boundary no
// longer serializes this append". The probe deliberately does not inherit
// the acquisition context's lifetime and is bounded, so a cancelled or slow
// caller cannot make a live boundary look lost, and a dead one is detected
// promptly. It re-asserts the boundary's OWN lock — idempotent for the
// transaction already holding it, an error on a dead session — instead of
// executing an unrelated statement: an unrelated statement would replace
// the session's last query text in pg_stat_activity, which observational
// tooling (and the F02 park-detection census) uses to identify the
// boundary's lock-owning transaction by its lock acquisition.
func boundaryProbe(tx pgx.Tx, lock func() (string, []any)) func() error {
	return func() error {
		probeCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		sql, args := lock()
		_, err := tx.Exec(probeCtx, sql, args...)
		return err
	}
}

// rowLockHolderPrepared reports whether the tenants row's current row-lock
// holder is exclusively unresolved prepared (in-doubt) state. pg_locks is
// visible to every role; a PREPARED transaction's locks appear there with a
// NULL pid, while every live row-lock holder (row locks require a
// transaction id) carries its own pid on its transactionid self-lock. Any
// other xmax state (no holder, stale id, multixact id) reports false, which
// the caller treats as a live holder.
func rowLockHolderPrepared(ctx context.Context, db *pgxpool.Pool, tenant string) (bool, error) {
	var xmax string
	if err := db.QueryRow(ctx, `SELECT xmax::text FROM tenants WHERE id=$1`, tenant).Scan(&xmax); err != nil {
		return false, nil
	}
	if xmax == "0" {
		return false, nil
	}
	var live int
	if err := db.QueryRow(ctx, `SELECT count(*) FROM pg_locks WHERE locktype='transactionid' AND granted AND transactionid::text=$1 AND pid IS NOT NULL`, xmax).Scan(&live); err != nil {
		return false, err
	}
	if live > 0 {
		return false, nil
	}
	var prepared int
	if err := db.QueryRow(ctx, `SELECT count(*) FROM pg_prepared_xacts WHERE transaction::text=$1`, xmax).Scan(&prepared); err != nil {
		return false, err
	}
	if prepared != 1 {
		return false, nil
	}
	// Prepared state is necessary but not sufficient: a LIVE transaction
	// queued behind the in-doubt holder (an ungranted ShareLock waiter on
	// that transaction id — pg_locks is visible to every role and prepared
	// transactions never wait) would be granted the row as soon as the
	// holder resolves, and could enter its recheck-to-commit window while
	// the fence append is still in flight. Refuse: treat queued live work
	// exactly like a live holder (bounded retries, then fail closed until
	// the in-doubt state or the queued work clears). A transaction that
	// only arrives AFTER this classification must first acquire the row
	// (the holder's resolution) and then the tenant's recheck advisory
	// lock before its authority recheck; the bypass takes that advisory
	// and holds it across its append, so the late transaction either
	// finds it held — waits, and its recheck then observes the landed
	// fence and refuses — or acquired it first, and the bypass's own
	// advisory acquisition then waits for that window's commit and
	// linearizes after it (the two orders; either way no
	// recheck-to-commit window straddles the fence's append).
	// Row-lock queues in PostgreSQL have two
	// waiter representations: the first waiter blocks on the holder's
	// transaction id, every later waiter blocks on the tuple lock of the
	// tenants row. Count both.
	var waiters int
	if err := db.QueryRow(ctx, `SELECT count(*) FROM pg_locks WHERE pid IS NOT NULL AND granted=false AND ((locktype='transactionid' AND transactionid::text=$1) OR (locktype='tuple' AND relation='tenants'::regclass))`, xmax).Scan(&waiters); err != nil {
		return false, err
	}
	return waiters == 0, nil
}
