//go:build pp10continuity && pp10drill

// SPDX-License-Identifier: Apache-2.0
package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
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
	}{"D-15-POSITIVE-PREPARED-DRAIN", pp10PositivePreparedDrain})
}

func pp10PositivePreparedDrain(t *testing.T, r *drillRig) string {
	fx := pp10SupplementFixture(t, r)
	surfaces := pp10AllSurfaces(t, fx)
	ctx, cancel := context.WithTimeout(fx.http.ctx, 30*time.Second)
	defer cancel()
	owner := fx.http.e.st.DB
	var maximum int
	if err := owner.QueryRow(ctx, `SELECT current_setting('max_prepared_transactions')::integer`).Scan(&maximum); err != nil {
		t.Fatal(err)
	}
	if maximum < 1 {
		t.Fatal("positive prepared drain requires the accepted max_prepared_transactions>0 substrate")
	}
	gid := "pp10-" + fx.http.e.tenant + "-positive-drain"
	quoted := "'" + strings.ReplaceAll(gid, "'", "''") + "'"
	prepared, err := fx.http.records.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(prepared.Release)
	// This real old-serving transaction holds the tenant's actual authority
	// fence. It is a deliberate in-doubt witness, not a fabricated allow row.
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
	var preparedOwner, transaction string
	var preparedAt time.Time
	if err := owner.QueryRow(ctx, `SELECT owner::text,transaction::text,prepared FROM pg_prepared_xacts WHERE gid=$1 AND database=current_database()`, gid).Scan(&preparedOwner, &transaction, &preparedAt); err != nil {
		t.Fatal(err)
	}
	if preparedOwner != fx.http.records.Config().ConnConfig.User || transaction == "" {
		t.Fatal("prepared witness is not owned by the old serving credential")
	}
	idle, err := fx.http.records.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(idle.Release)
	if _, err := idle.Exec(ctx, `BEGIN`); err != nil {
		t.Fatal(err)
	}
	var idlePID int32
	var idleStarted time.Time
	if err := idle.QueryRow(ctx, `SELECT pg_backend_pid(),backend_start FROM pg_stat_activity WHERE pid=pg_backend_pid()`).Scan(&idlePID, &idleStarted); err != nil {
		t.Fatal(err)
	}
	svc, err := recovery.NewService(fx.operator, fx.guarded)
	if err != nil {
		t.Fatal(err)
	}
	id, generation, err := svc.Admission(ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	admitted, err := fx.operator.Head(ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	if admitted.ControlSlot.Kind != "recovery" || admitted.ControlSlot.ID != id || admitted.ControlSlot.Generation != generation {
		t.Fatal("drain witness has no exact active recovery owner")
	}
	var stillPrepared bool
	if err := owner.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_prepared_xacts WHERE gid=$1)`, gid).Scan(&stillPrepared); err != nil || !stillPrepared {
		t.Fatal("in-doubt transaction disappeared before explicit terminal resolution")
	}
	start := time.Now()
	if _, err := owner.Exec(ctx, "ROLLBACK PREPARED "+quoted); err != nil {
		t.Fatal(err)
	}
	if err := owner.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_prepared_xacts WHERE gid=$1)`, gid).Scan(&stillPrepared); err != nil || stillPrepared {
		t.Fatal("prepared rollback outcome was not durably observed")
	}
	barrier := pp10PositiveBarrier(t, fx, id, generation)
	if barrier.ControlID != id || barrier.Generation != generation || barrier.Lineage != fx.lineage.Digest() || barrier.PreparedRemaining != 0 || barrier.RemainingBackends != 0 || barrier.ReconnectSQLState != "28000" {
		t.Fatal("positive barrier identity or terminal outcome mismatch")
	}
	accounted := false
	for _, backend := range barrier.Backends {
		if backend.PID == idlePID && backend.Started.Equal(idleStarted) && backend.Outcome != "" {
			accounted = true
		}
	}
	if !accounted {
		t.Fatal("old admitted idle transaction missing from terminal backend inventory")
	}
	if _, err := idle.Exec(ctx, `COMMIT`); err == nil {
		t.Fatal("old terminated transaction could still commit")
	}
	proof := map[string]any{"barrier": barrier, "prepared": map[string]any{"gid": gid, "owner": preparedOwner, "transaction": transaction, "prepared_at": preparedAt, "terminal_outcome": "ROLLBACK PREPARED completed and absence observed"}, "idle_transaction": map[string]any{"pid": idlePID, "backend_start": idleStarted, "terminal_outcome": "backend terminated; original COMMIT refused"}}
	evidence := mustPP10JSON(t, proof)
	durable, err := svc.Drain(ctx, fx.http.e.tenant, id, recovery.DrainOptions{OldLineageDigest: fx.lineage.Digest(), AdmissionBarrierVerified: true, Evidence: evidence})
	if err != nil {
		t.Fatal(err)
	}
	var storedID string
	var storedGeneration uint64
	var storedEvidence, storedDigest []byte
	if err := owner.QueryRow(ctx, `SELECT recovery_id,generation,evidence_payload,detail_digest FROM synthetic_recovery_audit WHERE tenant_id=$1 AND recovery_id=$2 AND action='drain' AND outcome='allow' ORDER BY id DESC LIMIT 1`, fx.http.e.tenant, id).Scan(&storedID, &storedGeneration, &storedEvidence, &storedDigest); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(durable)
	if storedID != id || storedGeneration != generation || !bytes.Equal(storedEvidence, durable) || !bytes.Equal(storedDigest, digest[:]) {
		t.Fatal("positive drain committed evidence/owner/generation/digest readback mismatch")
	}
	latencyMS := float64(time.Since(start).Nanoseconds()) / 1e6
	capture, err := svc.CaptureAndFence(ctx, fx.http.e.tenant, id, generation)
	if err != nil {
		t.Fatal(err)
	}
	if capture == nil || capture.RecoveryID != id || capture.Generation != generation {
		t.Fatal("post-drain capture changed recovery identity")
	}
	if err := svc.Attest(ctx, fx.http.e.tenant, id, generation); err != nil {
		t.Fatal(err)
	}
	if err := svc.Complete(ctx, fx.http.e.tenant, id, generation); err != nil {
		t.Fatal(err)
	}
	completed, err := fx.operator.Head(ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	if completed.ControlSlot.Kind != "" || completed.RecoveryActive || completed.ActiveLineage != fx.lineage.Digest() {
		t.Fatal("exact completed recovery did not clear exclusive ownership")
	}
	pp10ReopenAfterQualification(t, fx, barrier)
	if _, err := idle.Exec(ctx, `COMMIT`); err == nil {
		t.Fatal("terminated old transaction resumed after guarded requalification")
	}
	for _, surface := range surfaces {
		pp10SurfaceRead(t, fx, surface, 200)
	}
	var preparedRemaining, oldBackendRemaining int
	if err := owner.QueryRow(ctx, `SELECT count(*) FROM pg_prepared_xacts WHERE gid=$1`, gid).Scan(&preparedRemaining); err != nil {
		t.Fatal(err)
	}
	if err := owner.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity WHERE pid=$1 AND backend_start=$2`, idlePID, idleStarted).Scan(&oldBackendRemaining); err != nil {
		t.Fatal(err)
	}
	if preparedRemaining != 0 || oldBackendRemaining != 0 {
		t.Fatal("old prepared/backend identity survived terminal recovery")
	}
	result := map[string]any{"positive_drain_latency_ms": latencyMS, "latency_boundary": "start explicit prepared rollback through authenticated positive barrier, persisted drain and exact readback; excludes subsequent capture/attestation/completion", "barrier_component_ms": barrier.DurationMS, "drain_proof": json.RawMessage(durable), "prepared_remaining": preparedRemaining, "old_backend_remaining": oldBackendRemaining, "owner_generation": generation, "completed_authority_head": completed.AuthorityHead, "completion_root": completed.CompletionRoot, "old_commit_refused_before_and_after_requalification": true}
	if r != nil {
		drillWriteDecisionReceipt(t, r, "D-15-POSITIVE-PREPARED-DRAIN", result)
	} else {
		t.Logf("PP10_PREPARED_POSITIVE_DRAIN %s", mustPP10JSON(t, result))
	}
	return fmt.Sprintf("positive drain %.3fms with actual prepared rollback, PID/start-bound transaction termination, NOLOGIN/reconnect exclusion, durable identity-bound proof and exact completed requalification; M/I/L/A retained projections served; no engine-termination claim", latencyMS)
}

func TestPP10PositivePreparedDrainLocal(t *testing.T) { pp10PositivePreparedDrain(t, nil) }
