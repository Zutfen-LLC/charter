//go:build pp10continuity && pp10drill

// SPDX-License-Identifier: Apache-2.0
package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Zutfen-LLC/charter/internal/recovery"
)

func init() {
	pp10DrillExtensions = append(pp10DrillExtensions, struct {
		id string
		fn func(*testing.T, *drillRig) string
	}{"Q-27-POST-DRAIN-CENSUS", pp10Q27PostDrainCensus})
}

// This partial row deliberately cannot pass until a complete old-lineage
// credential/route census and same-transaction commit ledger are implemented.
func pp10Q27PostDrainCensus(t *testing.T, r *drillRig) string {
	fx := pp10SupplementFixture(t, r)
	surfaces := pp10AllSurfaces(t, fx)
	ctx, cancel := context.WithTimeout(fx.http.ctx, 90*time.Second)
	defer cancel()
	owner := fx.http.e.st.DB
	gid := "pp10-" + fx.http.e.tenant + "-q27-census"
	quoted := "'" + strings.ReplaceAll(gid, "'", "''") + "'"
	prepared, err := fx.http.records.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(prepared.Release)
	if _, err := prepared.Exec(ctx, `BEGIN`); err != nil {
		t.Fatal(err)
	}
	if _, err := prepared.Exec(ctx, `SELECT id FROM tenants WHERE id=$1 FOR NO KEY UPDATE`, fx.http.e.tenant); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		var present bool
		if owner.QueryRow(context.Background(), `SELECT EXISTS(SELECT 1 FROM pg_prepared_xacts WHERE gid=$1)`, gid).Scan(&present) == nil && present {
			_, _ = owner.Exec(context.Background(), "ROLLBACK PREPARED "+quoted)
		}
	})
	if _, err := prepared.Exec(ctx, "PREPARE TRANSACTION "+quoted); err != nil {
		t.Fatal(err)
	}
	var txn, preparedOwner string
	var preparedAt time.Time
	if err := owner.QueryRow(ctx, `SELECT transaction::text,owner::text,prepared FROM pg_prepared_xacts WHERE gid=$1 AND database=current_database()`, gid).Scan(&txn, &preparedOwner, &preparedAt); err != nil {
		t.Fatal(err)
	}
	if txn == "" || preparedOwner != fx.http.records.Config().ConnConfig.User {
		t.Fatal("prepared identity mismatch")
	}
	idle, err := fx.http.records.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(idle.Release)
	if _, err := idle.Exec(ctx, `BEGIN`); err != nil {
		t.Fatal(err)
	}
	var pid int32
	var started time.Time
	if err := idle.QueryRow(ctx, `SELECT pg_backend_pid(),backend_start FROM pg_stat_activity WHERE pid=pg_backend_pid()`).Scan(&pid, &started); err != nil {
		t.Fatal(err)
	}
	drillSignal(t, r, "partition", "")
	drillWait(t, r, "partition")
	// The marker acknowledges the controller's network disconnect; the
	// independent authenticated head read confirms AC reachability was lost.
	if _, err := fx.operator.Head(ctx, fx.http.e.tenant); err == nil {
		t.Fatal("AC still reachable after partition")
	}
	start := time.Now()
	for time.Since(start) <= 6*time.Second {
		for _, s := range surfaces {
			drillRequireClosedRelease(t, fx, s)
		}
		var currentTxn, currentOwner string
		var currentAt time.Time
		if err := owner.QueryRow(ctx, `SELECT transaction::text,owner::text,prepared FROM pg_prepared_xacts WHERE gid=$1 AND database=current_database()`, gid).Scan(&currentTxn, &currentOwner, &currentAt); err != nil {
			t.Fatalf("unknown prepared outcome lost during hold: %v", err)
		}
		if currentTxn != txn || currentOwner != preparedOwner || !currentAt.Equal(preparedAt) {
			t.Fatal("prepared identity changed during hold")
		}
		var still bool
		if err := owner.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE pid=$1 AND backend_start=$2 AND state='idle in transaction')`, pid, started).Scan(&still); err != nil || !still {
			t.Fatal("live transaction identity lost during hold")
		}
	}
	elapsed := time.Since(start)
	if elapsed <= 5*time.Second {
		t.Fatal("outstanding hold was not strictly greater than five seconds")
	}
	drillSignal(t, r, "reunite", "")
	drillWait(t, r, "reunite")
	svc, err := recovery.NewService(fx.operator, fx.guarded)
	if err != nil {
		t.Fatal(err)
	}
	id, generation, err := svc.Admission(ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	head, err := fx.operator.Head(ctx, fx.http.e.tenant)
	if err != nil || head.ControlSlot.Kind != "recovery" || head.ControlSlot.ID != id || head.ControlSlot.Generation != generation {
		t.Fatal("exact recovery admission absent")
	}
	var present bool
	if err := owner.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_prepared_xacts WHERE gid=$1 AND transaction::text=$2 AND owner::text=$3 AND prepared=$4)`, gid, txn, preparedOwner, preparedAt).Scan(&present); err != nil || !present {
		t.Fatal("in-doubt identity disappeared before terminal resolution")
	}
	if _, err := owner.Exec(ctx, "ROLLBACK PREPARED "+quoted); err != nil {
		t.Fatal(err)
	}
	if err := owner.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_prepared_xacts WHERE gid=$1)`, gid).Scan(&present); err != nil || present {
		t.Fatal("prepared rollback not read back")
	}
	barrier := pp10PositiveBarrier(t, fx, id, generation)
	accounted := false
	for _, b := range barrier.Backends {
		if b.PID == pid && b.Started.Equal(started) && b.Outcome != "" {
			accounted = true
		}
	}
	if !accounted || barrier.Lineage != fx.lineage.Digest() || barrier.ControlID != id || barrier.Generation != generation || barrier.PreparedRemaining != 0 || barrier.RemainingBackends != 0 || barrier.ReconnectSQLState != "28000" {
		t.Fatal("barrier identity or outcome mismatch")
	}
	proof := mustPP10JSON(t, map[string]any{"barrier": barrier, "prepared_gid": gid, "prepared_xid": txn, "prepared_owner": preparedOwner, "prepared_at": preparedAt, "prepared_outcome": "ROLLBACK PREPARED", "hold_ns": elapsed.Nanoseconds(), "live_pid": pid, "live_started": started})
	durable, err := svc.Drain(ctx, fx.http.e.tenant, id, recovery.DrainOptions{OldLineageDigest: fx.lineage.Digest(), AdmissionBarrierVerified: true, Evidence: proof})
	if err != nil {
		t.Fatal(err)
	}
	var storedID string
	var storedGeneration uint64
	var payload, digest []byte
	if err := owner.QueryRow(ctx, `SELECT recovery_id,generation,evidence_payload,detail_digest FROM synthetic_recovery_audit WHERE tenant_id=$1 AND recovery_id=$2 AND action='drain' AND outcome='allow' ORDER BY id DESC LIMIT 1`, fx.http.e.tenant, id).Scan(&storedID, &storedGeneration, &payload, &digest); err != nil {
		t.Fatal(err)
	}
	expected := sha256.Sum256(durable)
	if storedID != id || storedGeneration != generation || !bytes.Equal(payload, durable) || !bytes.Equal(digest, expected[:]) {
		t.Fatal("drain audit readback mismatch")
	}
	if _, err := idle.Exec(ctx, `COMMIT`); err == nil {
		t.Fatal("terminated backend committed")
	}
	if _, err := owner.Exec(ctx, "COMMIT PREPARED "+quoted); err == nil {
		t.Fatal("rolled-back prepared transaction committed")
	}
	// Never certify a universal census from a one-role barrier or from an
	// uninstrumented transaction. Both remaining controls are mandatory.
	t.Fatal("Q-27 incomplete: same-transaction lineage/database/generation commit census and exhaustive credential/route inventory not implemented")
	return fmt.Sprintf("unreachable %s", id)
}
