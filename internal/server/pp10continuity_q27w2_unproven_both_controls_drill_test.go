//go:build pp10continuity && pp10drill

// SPDX-License-Identifier: Apache-2.0
package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Zutfen-LLC/charter/internal/authority"
	"github.com/Zutfen-LLC/charter/internal/handoff"
	"github.com/Zutfen-LLC/charter/internal/recovery"
)

func init() {
	pp10DrillExtensions = append(pp10DrillExtensions, struct {
		id string
		fn func(*testing.T, *drillRig) string
	}{"Q-27-UNPROVEN-BOTH-CONTROLS", pp10Q27W2UnprovenBothControls})
}

// q27w2FailTransport is the operator-unreachable control: every operator
// -client round trip fails at the transport, before any AC decision.
type q27w2FailTransport struct{}

func (q27w2FailTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("q27w2: operator transport unreachable (injected)")
}

// Q-27-UNPROVEN-BOTH-CONTROLS is the prospective test-only selector for the
// two PARTIAL ledger clauses Q-27.4.01 and Q-27.5.01
// (charter-74-postmerge-r3/reconciliation/revised-dispositions-r3.tsv).
//
// Q-27.4.01: historic Q-27 shows a nonzero-inventory refusal and one
// network-isolated-evidence refusal, not BOTH control kinds refused on ONLY
// that evidence in two independent admission cases. This row runs two
// independent cases on two independent fixtures/admissions:
//   - operator-unreachable: the guarded operator transport is cut
//     (injected failing RoundTripper) AND, with transport restored, a
//     Drain whose ONLY evidence is {"operator":"unreachable"};
//   - network-isolated: the AC host is network-partitioned by the
//     controller AND, after reunite, a Drain whose ONLY evidence is
//     {"network":"isolated"}.
//
// In neither case are EngineTerminated/TerminationVerified/
// AdmissionBarrierVerified set. Both must refuse with the exact
// positive-proof error (recovery.go Drain) and leave chain, PG markers,
// control-slot owner and the live grant untouched. A positive D-15(a)
// barrier drain is then proven as the control that the same admission
// CAN drain — the refusals are evidence-shaped, not ambient breakage.
//
// Q-27.5.01: every specified prohibited action is attempted and its
// invariant read back BEFORE any positive proof, in two windows, while a
// prepared/in-doubt transaction and an idle-in-transaction backend are
// outstanding for strictly more than five seconds:
//   - partition window: recovery Admission+Drain, handoff, baseline/gap
//     CaptureAndFence, new-lineage O1 (intent append from a never-granted
//     lineage), an ordinary revoke transition, and closed releases on
//     every surface M/I/L/A;
//   - post-reunite, pre-proof window: the only-evidence Drain refusals
//     above, handoff against the occupied shared slot, CaptureAndFence
//     (fence-locked, then fence-free but proof-free), new-lineage O1, an
//     ordinary revoke transition, and closed releases on every surface.
//
// Design basis: §13 row Q-27 ("no recovery replay/resolution, new-lineage
// O1 or baseline/gap capture until positive termination/isolation proof;
// unavailable proof remains HOLD CLOSED") and D-15 as accepted in §17
// ("Without proof HOLD CLOSED; no timeout, reachability or assertion
// substitute"). Barriers reuse pp10PositiveBarrier (the D-15(a) row
// pattern) exactly as in ../pp10continuity_q27_postdrain_census_drill_test.go
// and the Q-276 census row.
//
// Disclosed non-claims (omissions): this row is not Q-27.6 — no
// post-drain commit census is claimed. The engine-termination branch of
// D-15 is not exercised; only the admission-barrier branch is. Before
// positive proof the prepared outcome remains unknown and is never
// inferred terminated. The barrier leaves each fixture's serving login
// NOLOGIN; no guarded requalification or recovery completion is run in
// this row. Fence-blocked closed releases during the hold ledger zero
// refusal rows by product construction (the prepared witness holds the
// tenant fence; see q276RequireFenceClosedRelease) — zero allows is the
// invariant asserted there.
func pp10Q27W2UnprovenBothControls(t *testing.T, r *drillRig) string {
	var preparedGIDs []string
	// Custody-first: registered before any case setup so it runs last
	// (LIFO) after the per-case cleanups, rolls back any in-doubt
	// prepared transaction this row created, reads its absence back,
	// and writes the machine-readable custody contract.
	t.Cleanup(func() {
		conn := q276CleanupConn(t)
		defer conn.Close(context.Background())
		proven := true
		for _, gid := range preparedGIDs {
			quoted := "'" + strings.ReplaceAll(gid, "'", "''") + "'"
			_, _ = conn.Exec(context.Background(), "ROLLBACK PREPARED "+quoted)
			var present bool
			if err := conn.QueryRow(context.Background(), `SELECT EXISTS(SELECT 1 FROM pg_prepared_xacts WHERE gid=$1)`, gid).Scan(&present); err != nil || present {
				proven = false
			}
		}
		contract := map[string]any{
			"version":      "pp10-q27w2-custody-v1",
			"row_id":       "Q-27-UNPROVEN-BOTH-CONTROLS",
			"producer_sha": os.Getenv("PP10_PRODUCER_SHA"),
			"test_owned":   append([]string{"injected operator-unreachable transport (restored in-case)"}, preparedGIDs...),
			"controller_owned": []string{"containers", "network", "volumes",
				"barrier NOLOGIN residual on each case fixture's serving role (disposable schema; revert: ALTER ROLE <serving> LOGIN)",
				"drain deny/allow audit rows in disposable fixture schemas"},
			"cleanup_proven":         proven,
			"test_failed":            t.Failed(),
			"namespace":              "controller-must-bind",
			"controller_obligations": []string{"verify-each-runtime-absence", "preserve-and-hash-evidence", "fail-closed-on-unknown"},
		}
		raw, err := json.MarshalIndent(contract, "", "  ")
		if err == nil && r.results != "" {
			path := filepath.Join(filepath.Dir(r.results), "custody-q-27-unproven-both-controls.json")
			file, ferr := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
			if ferr == nil {
				_, err = file.Write(append(raw, '\n'))
				if cerr := file.Close(); err == nil {
					err = cerr
				}
			} else {
				err = ferr
			}
		}
		if err == nil {
			t.Logf("Q27W2_CLEANUP_CONTRACT %s", raw)
		} else {
			t.Errorf("q27w2 custody contract artifact: %v", err)
		}
	})

	operatorCase := pp10Q27W2Case(t, r, "operator-unreachable", `{"operator":"unreachable"}`, &preparedGIDs)
	networkCase := pp10Q27W2Case(t, r, "network-isolated", `{"network":"isolated"}`, &preparedGIDs)

	receipt := map[string]any{
		"row_id":       "Q-27-UNPROVEN-BOTH-CONTROLS",
		"producer_sha": os.Getenv("PP10_PRODUCER_SHA"),
		"clauses":      []string{"Q-27.4.01", "Q-27.5.01"},
		"cases":        map[string]any{"operator_unreachable": operatorCase, "network_isolated": networkCase},
	}
	t.Logf("Q27W2_RECEIPT %s", mustPP10JSON(t, receipt))
	return "Q-27.4+Q-27.5: two independent admission cases (operator-unreachable, network-isolated) each refused Drain on ONLY that evidence with the exact positive-proof error and unchanged chain/markers/owner/grant, then drained only under the D-15(a) admission barrier as positive control; Q-27.5: during >5s partition with prepared/in-doubt + idle-in-transaction outstanding and again pre-proof after reunite, recovery/handoff attempts, new-lineage O1, baseline/gap capture, ordinary revoke and all-surface closed releases were each attempted and left chain/markers/owner invariant. Omissions: no Q-27.6 post-drain census claim, no engine-termination branch, no requalification/completion (barrier NOLOGIN residual disclosed), pre-proof prepared outcome unknown not inferred terminated"
}

func pp10Q27W2Case(t *testing.T, r *drillRig, kind, onlyEvidence string, preparedGIDs *[]string) map[string]any {
	fx := pp10SupplementFixture(t, r)
	surfaces := pp10AllSurfaces(t, fx)
	member := pp10SurfaceByID(t, surfaces, "M")
	owner := fx.http.e.st.DB
	ctx, cancel := context.WithTimeout(fx.http.ctx, 180*time.Second)
	defer cancel()
	receipt := map[string]any{"kind": kind, "only_evidence": json.RawMessage(onlyEvidence), "attempts": map[string]any{}}

	q27w2Require := func(cond bool, format string, args ...any) {
		if !cond {
			t.Fatalf("q27w2/%s: %s", kind, fmt.Sprintf(format, args...))
		}
	}

	// Independent identities for the handoff target and the never-granted
	// new lineage whose O1 must refuse.
	nextKey, err := authority.GenerateLineageKey()
	if err != nil {
		t.Fatal(err)
	}
	ungrantedKey, err := authority.GenerateLineageKey()
	if err != nil {
		t.Fatal(err)
	}
	ungrantedServing := r.servingClient(ungrantedKey)
	svc, err := recovery.NewService(fx.operator, fx.guarded)
	if err != nil {
		t.Fatal(err)
	}
	shortCtx := func() (context.Context, context.CancelFunc) {
		return context.WithTimeout(ctx, 3*time.Second)
	}

	// Prepared/in-doubt witness holding the tenant fence (census pattern)
	// plus a live idle-in-transaction backend: both outstanding kinds.
	gid := "pp10-" + fx.http.e.tenant + "-q27w2-" + kind
	*preparedGIDs = append(*preparedGIDs, gid)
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

	chain0, err := fx.operator.Chain(ctx, fx.http.e.tenant, 0)
	if err != nil {
		t.Fatal(err)
	}
	head0, err := fx.operator.Head(ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	pos0, ack0 := drillMarkers(t, fx)
	receipt["prepared_gid"], receipt["prepared_xid"], receipt["live_pid"] = gid, txn, pid

	newLineageO1 := func(attemptCtx context.Context) error {
		intentID := "q27w2-o1-" + kind
		payload := mustPP10JSON(t, authority.IntentPayload{
			IntentID: intentID,
			Transition: authority.TransitionPayload{
				Kind: "revoke", GrantTable: "synthetic_membership_grants", GrantID: member.Grant,
				ActorID: fx.http.e.users["erin"], IntentID: intentID,
			},
		})
		head, herr := fx.operator.Head(attemptCtx, fx.http.e.tenant)
		if herr != nil {
			// Fall back to the pre-partition CAS view; the append itself
			// is the attempt under test and must still refuse.
			head = head0
		}
		_, _, aerr := ungrantedServing.Append(attemptCtx, &authority.AppendRequest{
			Kind: authority.KindIntent, TenantID: fx.http.e.tenant,
			ExpectedSlot: head.SlotHead + 1, ExpectedAuthorityHead: head.AuthorityHead, Payload: payload,
		})
		return aerr
	}
	recordAttempts := func(phase string, acts map[string]error) {
		recorded := map[string]any{}
		for name, aerr := range acts {
			if name == "ordinary_revoke" {
				// ordinaryRevoke already asserted the sanitized 503 via
				// fx.http.call and returns nil on correct refusal.
				recorded[name] = "refused: sanitized 503 (asserted)"
				continue
			}
			q27w2Require(aerr != nil, "%s %s was not refused", phase, name)
			recorded[name] = aerr.Error()
		}
		receipt["attempts"].(map[string]any)[phase] = recorded
	}
	ordinaryRevoke := func() error {
		body := fx.http.call(t, "erin", http.MethodPost, pp10SurfaceRevokePath(member), "", http.StatusServiceUnavailable)
		if body != "{\"error\":\"unavailable\"}\n" {
			t.Fatalf("q27w2/%s: ordinary revoke refusal body=%q", kind, body)
		}
		return nil
	}
	grantLive := func() bool {
		var revokedAt *time.Time
		if err := owner.QueryRow(ctx, `SELECT revoked_at FROM synthetic_membership_grants WHERE tenant_id=$1 AND id=$2`, fx.http.e.tenant, member.Grant).Scan(&revokedAt); err != nil {
			t.Fatal(err)
		}
		return revokedAt == nil
	}

	// ---- Partition window (Q-27.5): AC host network-partitioned. ----
	drillSignal(t, r, "partition", "")
	drillWait(t, r, "partition")
	if _, err := fx.operator.Head(ctx, fx.http.e.tenant); err == nil {
		t.Fatal("AC still reachable after partition")
	}
	{
		acts := map[string]error{}
		actx, stop := shortCtx()
		_, _, acts["recovery_admission"] = svc.Admission(actx, fx.http.e.tenant)
		stop()
		actx, stop = shortCtx()
		_, acts["recovery_drain"] = svc.Drain(actx, fx.http.e.tenant, "q27w2-no-admission", recovery.DrainOptions{
			OldLineageDigest: fx.lineage.Digest(), Evidence: json.RawMessage(onlyEvidence)})
		stop()
		actx, stop = shortCtx()
		acts["handoff"] = fx.handoff.Handoff(actx, fx.http.e.tenant, fx.lineage.Digest(), nextKey.Digest(), handoff.DrainEvidence{
			Evidence: json.RawMessage(onlyEvidence), OldLineageDigest: fx.lineage.Digest()})
		stop()
		actx, stop = shortCtx()
		_, acts["capture_fence"] = svc.CaptureAndFence(actx, fx.http.e.tenant, "q27w2-no-admission", 1)
		stop()
		actx, stop = shortCtx()
		acts["new_lineage_o1"] = newLineageO1(actx)
		stop()
		acts["ordinary_revoke"] = ordinaryRevoke()
		recordAttempts("partition", acts)
	}
	start := time.Now()
	for time.Since(start) <= 6*time.Second {
		for _, s := range surfaces {
			q276RequireFenceClosedRelease(t, fx, s)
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
	q27w2Require(elapsed > 5*time.Second, "outstanding hold was not strictly greater than five seconds: %v", elapsed)
	receipt["partition_hold_ns"] = elapsed.Nanoseconds()
	receipt["partition_outstanding_seconds"] = time.Since(preparedAt).Seconds()

	drillSignal(t, r, "reunite", "")
	drillWait(t, r, "reunite")

	// Invariant after every partition-window attempt.
	chainAfterPartition, err := fx.operator.Chain(ctx, fx.http.e.tenant, 0)
	if err != nil {
		t.Fatal(err)
	}
	q27w2Require(reflect.DeepEqual(chain0, chainAfterPartition), "partition attempts changed the authority chain")
	pos, ack := drillMarkers(t, fx)
	q27w2Require(pos == pos0 && ack == ack0, "partition attempts changed PG authority markers: (%d,%d) want (%d,%d)", pos, ack, pos0, ack0)
	q27w2Require(grantLive(), "partition ordinary-revoke attempt revoked the live grant")

	// ---- Independent admission for this case (Q-27.4). ----
	id, generation, err := svc.Admission(ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	receipt["recovery_id"], receipt["generation"] = id, generation
	head, err := fx.operator.Head(ctx, fx.http.e.tenant)
	q27w2Require(err == nil && head.ControlSlot.Kind == "recovery" && head.ControlSlot.ID == id && head.ControlSlot.Generation == generation, "exact recovery admission absent: %v %+v", err, head.ControlSlot)
	head1 := head
	chain1, err := fx.operator.Chain(ctx, fx.http.e.tenant, 0)
	if err != nil {
		t.Fatal(err)
	}
	pos1, ack1 := drillMarkers(t, fx)

	assertInvariant := func(phase string) {
		chainNow, cerr := fx.operator.Chain(ctx, fx.http.e.tenant, 0)
		q27w2Require(cerr == nil && reflect.DeepEqual(chain1, chainNow), "%s changed the authority chain: %v", phase, cerr)
		p, a := drillMarkers(t, fx)
		q27w2Require(p == pos1 && a == ack1, "%s changed PG authority markers", phase)
		headNow, herr := fx.operator.Head(ctx, fx.http.e.tenant)
		q27w2Require(herr == nil && headNow.ControlSlot.Kind == "recovery" && headNow.ControlSlot.ID == id && headNow.ControlSlot.Generation == generation && headNow.ActiveLineage == head1.ActiveLineage, "%s changed the control-slot owner/active lineage: %v %+v", phase, herr, headNow.ControlSlot)
		var drainAllows int
		if err := owner.QueryRow(ctx, `SELECT count(*) FROM synthetic_recovery_audit WHERE tenant_id=$1 AND recovery_id=$2 AND action='drain' AND outcome='allow'`, fx.http.e.tenant, id).Scan(&drainAllows); err != nil {
			t.Fatal(err)
		}
		q27w2Require(drainAllows == 0, "%s produced a drain allow before proof", phase)
		q27w2Require(grantLive(), "%s revoked the live grant", phase)
	}

	// Q-27.4 control kind, transport form (operator-unreachable case):
	// cut the operator transport itself; Drain must refuse closed and
	// leave the invariant intact once transport is restored.
	if kind == "operator-unreachable" {
		orig := fx.operatorTransport.delegate
		fx.operatorTransport.Use(q27w2FailTransport{})
		_, derr := svc.Drain(ctx, fx.http.e.tenant, id, recovery.DrainOptions{
			OldLineageDigest: fx.lineage.Digest(), Evidence: json.RawMessage(onlyEvidence)})
		fx.operatorTransport.Use(orig)
		q27w2Require(derr != nil, "operator-unreachable transport Drain was not refused")
		receipt["operator_transport_drain_error"] = derr.Error()
		assertInvariant("operator-unreachable transport attempt")
	}

	// Q-27.4 core: Drain on ONLY this kind's evidence. No termination,
	// no barrier flag — the evidence atom alone must refuse.
	_, derr := svc.Drain(ctx, fx.http.e.tenant, id, recovery.DrainOptions{
		OldLineageDigest: fx.lineage.Digest(), Evidence: json.RawMessage(onlyEvidence)})
	q27w2Require(derr != nil && derr.Error() == "positive drain proof unavailable; recovery remains closed",
		"only-%s-evidence Drain refusal mismatch: %v", kind, derr)
	receipt["only_evidence_drain_error"] = derr.Error()
	assertInvariant("only-evidence drain")

	// ---- Pre-proof window (Q-27.5): every prohibited action, again. ----
	{
		acts := map[string]error{}
		actx, stop := shortCtx()
		acts["handoff"] = fx.handoff.Handoff(actx, fx.http.e.tenant, fx.lineage.Digest(), nextKey.Digest(), handoff.DrainEvidence{
			Evidence: json.RawMessage(onlyEvidence), OldLineageDigest: fx.lineage.Digest(), SystemIdentifier: "q27w2-none"})
		stop()
		q27w2Require(acts["handoff"] != nil && strings.Contains(acts["handoff"].Error(), "shared control slot owned by recovery"),
			"pre-proof handoff error mismatch: %v", acts["handoff"])
		actx, stop = shortCtx()
		_, acts["capture_fence"] = svc.CaptureAndFence(actx, fx.http.e.tenant, id, generation)
		stop()
		actx, stop = shortCtx()
		acts["recovery_admission"] = func() error {
			_, _, aerr := svc.Admission(actx, fx.http.e.tenant)
			return aerr
		}()
		stop()
		acts["new_lineage_o1"] = newLineageO1(ctx)
		acts["ordinary_revoke"] = ordinaryRevoke()
		acts["recovery_drain"] = derr
		recordAttempts("preproof", acts)
		for _, s := range surfaces {
			q276RequireFenceClosedRelease(t, fx, s)
		}
		assertInvariant("pre-proof attempts")
	}

	// Resolve the in-doubt transaction explicitly, then attempt baseline/
	// gap capture with the fence free but STILL before any positive
	// proof: capture must refuse for absence of the drain proof itself.
	if _, err := owner.Exec(ctx, "ROLLBACK PREPARED "+quoted); err != nil {
		t.Fatal(err)
	}
	var present bool
	if err := owner.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_prepared_xacts WHERE gid=$1)`, gid).Scan(&present); err != nil || present {
		t.Fatal("prepared rollback not read back")
	}
	_, cerr := svc.CaptureAndFence(ctx, fx.http.e.tenant, id, generation)
	q27w2Require(cerr != nil && cerr.Error() == "recovery fence refused: successful drain proof is absent for this admission",
		"proof-free capture refusal mismatch: %v", cerr)
	receipt["capture_before_proof_error"] = cerr.Error()
	assertInvariant("proof-free capture")
	receipt["attempts"].(map[string]any)["preproof"].(map[string]any)["capture_fence"] = cerr.Error()

	// ---- Positive control: D-15(a) barrier drain on this admission. ----
	barrier := pp10PositiveBarrier(t, fx, id, generation)
	accounted := false
	for _, b := range barrier.Backends {
		if b.PID == pid && b.Started.Equal(started) && b.Outcome != "" {
			accounted = true
		}
	}
	q27w2Require(accounted && barrier.Lineage == fx.lineage.Digest() && barrier.ControlID == id && barrier.Generation == generation &&
		barrier.PreparedRemaining == 0 && barrier.RemainingBackends == 0 && barrier.ReconnectSQLState == "28000",
		"barrier identity or outcome mismatch")
	receipt["barrier_reconnect_sqlstate"] = barrier.ReconnectSQLState

	proof := mustPP10JSON(t, map[string]any{
		"barrier": barrier, "prepared_gid": gid, "prepared_xid": txn,
		"prepared_owner": preparedOwner, "prepared_at": preparedAt,
		"prepared_outcome": "ROLLBACK PREPARED", "hold_ns": elapsed.Nanoseconds(),
		"live_pid": pid, "live_started": started, "control_kind": kind,
	})
	durable, err := svc.Drain(ctx, fx.http.e.tenant, id, recovery.DrainOptions{
		OldLineageDigest: fx.lineage.Digest(), AdmissionBarrierVerified: true, Evidence: proof})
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
	q27w2Require(storedID == id && storedGeneration == generation && bytes.Equal(payload, durable) && bytes.Equal(digest, expected[:]),
		"drain audit readback mismatch")
	receipt["drain_allow_audit_readback"] = true
	if _, err := idle.Exec(ctx, `COMMIT`); err == nil {
		t.Fatal("terminated backend committed")
	}
	if _, err := owner.Exec(ctx, "COMMIT PREPARED "+quoted); err == nil {
		t.Fatal("rolled-back prepared transaction committed")
	}
	return receipt
}
