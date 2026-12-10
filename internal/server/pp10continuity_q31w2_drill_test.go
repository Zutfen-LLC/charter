//go:build pp10continuity && pp10drill

// SPDX-License-Identifier: Apache-2.0
package server

// Q-31 surviving-clause fixture (row Q-31W2). The existing Q-31 drill
// (replayDrillQ31) injects recovery.StepFault errors only BEFORE/AFTER the
// durable appends and PG commit, and its main boundary loop retries in
// place; replayEarlierCursorCases separately covers physical restore for a
// custom apply_narrowing step. This fixture adds the missing arms:
//
//  1. Interruption DURING the AC appendLine write/fsync (not before/after):
//     the tenant file is swapped to /dev/full (Write fails ENOSPC inside
//     appendLine) or /dev/null (Write succeeds, Sync fails EINVAL) while a
//     real recovery Step is appending replay_prepare / replay_progress.
//     These arms run only against the native in-process AC, whose store is
//     in the test process. In the physical drill the AC store is NOT
//     mounted into the test container and no controller marker can fail a
//     write/fsync, so a live mid-write kill is not constructible there
//     without a product seam (none exists in appendLine) — disclosed, not
//     simulated. The durable torn-write outcome (partial last line after a
//     crash during Write) is covered deterministically at the restart
//     boundary instead: a truncated final line must make NewServer refuse
//     boot, and the untouched prefix must then boot and resume exactly.
//  2. Post-fault PHYSICAL PG restore per StepFault boundary in the main
//     replayStepPlan (invalidate_stale) shape: q08 snapshot before the
//     faulted step, fault, identity at the fault boundary, then TWO
//     q08-rollback cycles restoring the earlier authenticated cursor with
//     the AC chain byte-identical, exact retry, no duplicate/widening
//     receipt or invalidation, chain growth exactly the missing progress
//     record (zero when progress was already durable), a between-steps
//     second step faulted at prepare-ACK, then attest/complete/reopen.
//  3. Genuinely unknown PG commit outcome: NOT deterministically
//     constructible with existing seams. StepBoundaryPGCommitAck fires
//     after tx.Commit has returned success (known-committed, caller-ACK
//     lost). A commit that errors ambiguously would require killing the
//     backend inside the commit RPC; that timing is racy and no
//     commit-interposition seam exists in recovery.Step. The arm is
//     therefore exercised as caller-unknown + physical rollback to the
//     pre-step image (boundary pg_commit_ack in loop 2): the caller saw an
//     error, the restored PG provably holds no receipt, and the exact
//     retry must still converge to exactly one receipt/progress pair.
//     A product defect that made Commit itself ambiguous is out of scope
//     for a test-only fixture and is recorded as an omission, not a pass.

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Zutfen-LLC/charter/internal/authority"
	"github.com/Zutfen-LLC/charter/internal/recovery"
)

func init() {
	pp10DrillExtensions = append(pp10DrillExtensions,
		struct {
			id string
			fn func(*testing.T, *drillRig) string
		}{"Q-31W2", replayDrillQ31W2},
	)
}

// q31w2RegisterCustody registers the custody contract FIRST (before any
// acquisition): cleanup_proven stays false (the controller owns removal of
// the disposable drill resources) and test_failed reflects the final state.
func q31w2RegisterCustody(t *testing.T, row string) {
	t.Helper()
	t.Cleanup(func() {
		contract := map[string]any{
			"version":         "pp10-q31w2-custody-v1",
			"row_id":          row,
			"producer_sha":    os.Getenv("PP10_PRODUCER_SHA"),
			"owned_resources": []string{"disposable-pgA-pgB-ac-containers-and-network (drill-controller-owned)", "q08-snapshot-data-directory (controller-owned)", "in-process-ac-store (native arms only)"},
			"controller_obligations": []string{
				"capture-exact-owned-acquisitions",
				"preserve-and-hash-evidence",
				"remove-only-exact-owned-resources",
				"verify-each-runtime-absence",
				"fail-closed-on-unknown",
			},
			"cleanup_proven": false,
			"test_failed":    t.Failed(),
		}
		data, err := json.MarshalIndent(contract, "", "  ")
		if err != nil {
			t.Errorf("Q31W2 custody contract encoding: %v", err)
			return
		}
		t.Logf("Q31W2_CUSTODY %s", data)
	})
}

func q31w2ChainSignature(t *testing.T, fx *pp10ContinuityFixture) string {
	t.Helper()
	chain, err := fx.operator.Chain(fx.http.ctx, fx.http.e.tenant, 0)
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for _, rec := range chain {
		fmt.Fprintf(&b, "%d:%s:%s;", rec.Slot, rec.Kind, hex.EncodeToString(rec.Digest[:]))
	}
	return b.String()
}

func q31w2Counts(t *testing.T, fx *pp10ContinuityFixture, rid string) (receipts, invalidations int) {
	t.Helper()
	if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT count(*) FROM synthetic_recovery_steps WHERE tenant_id=$1 AND recovery_id=$2`, fx.http.e.tenant, rid).Scan(&receipts); err != nil {
		t.Fatal(err)
	}
	if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT count(*) FROM synthetic_grant_invalidations WHERE tenant_id=$1 AND recovery_id=$2`, fx.http.e.tenant, rid).Scan(&invalidations); err != nil {
		t.Fatal(err)
	}
	return receipts, invalidations
}

// replayDrillQ31W2 is the drill row: per-boundary StepFault + physical PG
// restore (q08 markers) in the main invalidate_stale step shape. With
// r == nil (native entry) the restore cycles are skipped and recorded.
func replayDrillQ31W2(t *testing.T, r *drillRig) string {
	q31w2RegisterCustody(t, "Q-31W2")
	boundaries := []string{recovery.StepBoundaryPrepareAck, recovery.StepBoundaryPGPrecommit, recovery.StepBoundaryPGCommitAck, recovery.StepBoundaryProgressAppend, recovery.StepBoundaryProgressAck}
	observations := make([]map[string]any, 0, len(boundaries))
	previousFault := recovery.StepFault
	defer func() { recovery.StepFault = previousFault }()
	restoreCycles := 0
	if r != nil {
		restoreCycles = 2
	}
	for n, boundary := range boundaries {
		boundary := boundary
		n := n
		t.Run(boundary, func(t *testing.T) {
			fx := pp10SupplementFixture(t, r)
			ctx := fx.http.ctx
			surfaces := pp10AllSurfaces(t, fx)
			svc := replayRecovery(t, fx)
			rid, generation, cap, barrierReceipt := replayBarrierStart(t, r, fx, svc, surfaces)
			var grantID string
			if err := fx.http.e.st.DB.QueryRow(ctx, `SELECT id::text FROM synthetic_membership_grants WHERE tenant_id=$1 ORDER BY id LIMIT 1`, fx.http.e.tenant).Scan(&grantID); err != nil {
				t.Fatal(err)
			}
			step := replayStepPlan(t, fx, rid, fmt.Sprintf("q31w2-step-%02d", n), grantID, uint64(n))
			// Exact pre-step cursor: the authenticated captured image.
			var pre replayCursorExpectation
			if err := fx.http.e.st.DB.QueryRow(ctx, `SELECT position,acked_position,acked_digest FROM synthetic_authority_position WHERE tenant_id=$1`, fx.http.e.tenant).Scan(&pre.position, &pre.acked, &pre.ackDigest); err != nil {
				t.Fatal(err)
			}
			if pre.position != cap.ImagePosition || pre.acked != cap.ImagePosition {
				t.Fatalf("pre-step cursor is not the captured image: cursor=%d/%d image=%d", pre.position, pre.acked, cap.ImagePosition)
			}
			// Physical PG snapshot BEFORE the faulted step (earlier cursor).
			if r != nil {
				drillSignal(t, r, "q08-snapshot", "")
				drillWait(t, r, "q08-snapshot")
			}
			injected := 0
			recovery.StepFault = func(at string) bool {
				if at == boundary {
					injected++
					return true
				}
				return false
			}
			if err := svc.Step(ctx, fx.http.e.tenant, rid, cap.FenceID, step); err == nil || injected != 1 {
				t.Fatalf("expected exact injected boundary %s once, observed %d: %v", boundary, injected, err)
			}
			recovery.StepFault = nil
			committedAtFault := boundary == recovery.StepBoundaryPGCommitAck || boundary == recovery.StepBoundaryProgressAppend || boundary == recovery.StepBoundaryProgressAck
			progressedAtFault := boundary == recovery.StepBoundaryProgressAck
			replayIdentityCursor(t, fx, svc, rid, generation, cap.FenceID, step, committedAtFault, progressedAtFault, &pre)
			chainAtFault := q31w2ChainSignature(t, fx)
			// expectedChain tracks the AC chain the product may legitimately
			// hold after each retry: cycle 1's retry appends the missing
			// progress record, so cycle 2's restore must preserve THAT
			// chain, not the fault-time chain.
			expectedChain := chainAtFault
			// progressedSoFar: once an exact retry has appended progress,
			// later restore cycles legitimately observe durable AC progress
			// with the PG receipt rolled back.
			progressedSoFar := progressedAtFault
			// Physical restore cycles: PG returns to the pre-step image
			// while the AC chain (prepare, and progress when durable)
			// stays byte-identical. Repeat restore at the same earlier
			// cursor must converge identically.
			for cycle := 0; cycle < restoreCycles; cycle++ {
				drillSignal(t, r, "q08-rollback", "")
				drillWait(t, r, "q08-rollback")
				if got := q31w2ChainSignature(t, fx); got != expectedChain {
					t.Fatalf("AC chain changed across physical PG restore (boundary %s cycle %d)", boundary, cycle+1)
				}
				// Receipt is gone in the restored image; progress, if it
				// was durable before the fault, remains authenticated.
				replayIdentityCursor(t, fx, replayRecovery(t, fx), rid, generation, cap.FenceID, step, false, progressedSoFar, &pre)
				svc = replayRecovery(t, fx)
				if err := svc.Step(ctx, fx.http.e.tenant, rid, cap.FenceID, step); err != nil {
					t.Fatalf("exact retry after physical restore %s cycle %d: %v", boundary, cycle+1, err)
				}
				replayIdentityCursor(t, fx, svc, rid, generation, cap.FenceID, step, true, true, &pre)
				if receipts, invalidations := q31w2Counts(t, fx, rid); receipts != 1 || invalidations != 1 {
					t.Fatalf("restore retry duplicate/widening at %s cycle %d: receipts=%d invalidations=%d", boundary, cycle+1, receipts, invalidations)
				}
				// Retry may append ONLY the missing progress record, and
				// only when progress was not already durable this cycle.
				got := q31w2ChainSignature(t, fx)
				if progressedSoFar {
					if got != expectedChain {
						t.Fatalf("exact retry rewrote already-progressed AC chain at %s cycle %d", boundary, cycle+1)
					}
				} else if !strings.HasPrefix(got, expectedChain) || strings.Count(got, ";") != strings.Count(expectedChain, ";")+1 {
					t.Fatalf("retry chain growth is not exactly one progress record at %s cycle %d", boundary, cycle+1)
				}
				expectedChain = got
				progressedSoFar = true
				replayClosedSurfaces(t, fx, surfaces)
			}
			if restoreCycles == 0 {
				if err := svc.Step(ctx, fx.http.e.tenant, rid, cap.FenceID, step); err != nil {
					t.Fatalf("native exact retry after %s: %v", boundary, err)
				}
				replayIdentityCursor(t, fx, svc, rid, generation, cap.FenceID, step, true, true, &pre)
			}
			// Between-steps interruption: fault the SECOND step at its
			// prepare ACK after the first step fully progressed.
			second := replayStepPlan(t, fx, rid, fmt.Sprintf("q31w2-between-%02d", n), grantID, uint64(n)+1)
			second.Predecessor = step.ID
			betweenInjected := 0
			recovery.StepFault = func(at string) bool {
				if at == recovery.StepBoundaryPrepareAck {
					betweenInjected++
					return true
				}
				return false
			}
			if err := svc.Step(ctx, fx.http.e.tenant, rid, cap.FenceID, second); err == nil || betweenInjected != 1 {
				t.Fatalf("between-steps prepare fault at %s injected=%d: %v", boundary, betweenInjected, err)
			}
			recovery.StepFault = nil
			replayIdentityCursor(t, fx, svc, rid, generation, cap.FenceID, second, false, false, &pre)
			if err := svc.Step(ctx, fx.http.e.tenant, rid, cap.FenceID, second); err != nil {
				t.Fatalf("between-steps exact retry at %s: %v", boundary, err)
			}
			replayIdentityCursor(t, fx, svc, rid, generation, cap.FenceID, second, true, true, &pre)
			replayGateClosed(t, fx)
			if err := svc.Attest(ctx, fx.http.e.tenant, rid, generation); err != nil {
				t.Fatalf("attest after %s: %v", boundary, err)
			}
			if err := svc.Complete(ctx, fx.http.e.tenant, rid, generation); err != nil {
				t.Fatalf("complete after %s: %v", boundary, err)
			}
			pp10ReopenAfterQualification(t, fx, barrierReceipt)
			sameShape := replaySamePositionIntent(t, r, fx, surfaces, fmt.Sprintf("q31w2-%02d", n))
			observations = append(observations, map[string]any{
				"boundary": boundary, "physical_restore_cycles": restoreCycles,
				"recovery_id": rid, "generation": generation, "step_id": step.ID,
				"prepare_digest":     hex.EncodeToString(mustPrepareDigest(t, fx, rid, step.ID)),
				"committed_at_fault": committedAtFault, "progressed_at_fault": progressedAtFault,
				"receipts_final": 2, "between_steps_step_id": second.ID,
				"surfaces": len(surfaces), "barrier": barrierReceipt,
				"same_position_and_between_steps": sameShape,
			})
		})
	}
	if len(observations) != len(boundaries) {
		t.Fatalf("Q-31W2 boundary population incomplete: observed=%d wanted=%d", len(observations), len(boundaries))
	}
	return replayRowNote(t, r, "Q-31W2", map[string]any{
		"boundaries":          observations,
		"physical_restore":    "q08-snapshot before faulted step; q08-rollback cycles after fault (drill); native entry skips physical cycles",
		"unknown_commit":      "not deterministically constructible (no commit-interposition seam; PGCommitAck is post-commit); exercised as caller-unknown + physical rollback to pre-step image",
		"during_append_fsync": "native TestPP10Q31W2DuringAppendLocal (in-process AC store); not constructible in drill topology (store not mounted, no marker)",
	})
}

// TestPP10Q31W2Local is the native (rig=nil) entry for the drill row shape:
// boundary faults + in-place retry (physical cycles are drill-only).
func TestPP10Q31W2Local(t *testing.T) { replayDrillQ31W2(t, nil) }

// --- Native DURING-append/fsync arms (in-process AC store only) ---

func q31w2StoreDir(t *testing.T, fx *pp10ContinuityFixture) string {
	t.Helper()
	if fx.listener == nil {
		t.Fatal("native fixture has no AC listener")
	}
	return filepath.Dir(fx.listener.Addr().String())
}

func q31w2StopAC(t *testing.T, fx *pp10ContinuityFixture) {
	t.Helper()
	if fx.acServer != nil {
		_ = fx.acServer.Close()
	}
	if fx.ac != nil {
		_ = fx.ac.Close()
	}
	if fx.listener != nil {
		_ = fx.listener.Close()
	}
}

func q31w2StartAC(t *testing.T, fx *pp10ContinuityFixture) {
	t.Helper()
	dir := q31w2StoreDir(t, fx)
	sock := fx.listener.Addr().String()
	_ = os.Remove(sock)
	srv, err := authority.NewServer(dir)
	if err != nil {
		t.Fatalf("restart AC on verified store: %v", err)
	}
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("restart AC listener: %v", err)
	}
	server := &http.Server{Handler: srv.Handler()}
	go func() { _ = server.Serve(ln) }()
	fx.ac, fx.acServer, fx.listener = srv, server, ln
	t.Cleanup(func() { _ = server.Close(); _ = ln.Close(); _ = srv.Close() })
}

func q31w2RestartAC(t *testing.T, fx *pp10ContinuityFixture) {
	t.Helper()
	q31w2StopAC(t, fx)
	q31w2StartAC(t, fx)
}

// q31w2ProbeTarget proves the swap target actually fails at the intended
// appendLine stage (Write for /dev/full, Sync for /dev/null), mirroring the
// persistence_failure_test.go probe discipline.
func q31w2ProbeTarget(t *testing.T, target, arm string) {
	t.Helper()
	probe, err := os.OpenFile(target, os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer probe.Close()
	n, writeErr := probe.Write([]byte("q31w2-control\n"))
	syncErr := probe.Sync()
	switch arm {
	case "write_failure":
		if writeErr == nil || n == len("q31w2-control\n") {
			t.Fatalf("fixture did not reach during-Write failure on %s: n=%d err=%v", target, n, writeErr)
		}
	case "fsync_failure":
		if writeErr != nil || n != len("q31w2-control\n") || syncErr == nil {
			t.Fatalf("fixture did not reach during-Sync failure on %s: n=%d writeErr=%v syncErr=%v", target, n, writeErr, syncErr)
		}
	default:
		t.Fatalf("unknown arm %q", arm)
	}
}

func q31w2SwapTenantFile(t *testing.T, path, target string) (backup string, prefix []byte) {
	t.Helper()
	prefix, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	backup = path + ".q31w2bak"
	if err := os.Rename(path, backup); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	return backup, prefix
}

func q31w2RestoreTenantFile(t *testing.T, path, backup string, prefix []byte) {
	t.Helper()
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(backup, path); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil || string(got) != string(prefix) {
		t.Fatal("failed DURING append changed the durable tenant prefix")
	}
}

func q31w2AssertACUnavailable(t *testing.T, fx *pp10ContinuityFixture) {
	t.Helper()
	var api *authority.APIError
	if _, err := fx.operator.Head(fx.http.ctx, fx.http.e.tenant); !errors.As(err, &api) || api.Code != "unavailable" {
		t.Fatalf("poisoned AC Head is not unavailable: %v", err)
	}
	if _, err := fx.operator.Chain(fx.http.ctx, fx.http.e.tenant, 0); !errors.As(err, &api) || api.Code != "unavailable" {
		t.Fatalf("poisoned AC Chain is not unavailable: %v", err)
	}
}

func q31w2ReceiptExists(t *testing.T, fx *pp10ContinuityFixture, rid, stepID string) bool {
	t.Helper()
	var n int
	if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT count(*) FROM synthetic_recovery_steps WHERE tenant_id=$1 AND recovery_id=$2 AND step_id=$3`, fx.http.e.tenant, rid, stepID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n == 1
}

// TestPP10Q31W2DuringAppendLocal exercises interruption DURING appendLine:
// Write failure (/dev/full) and Sync failure (/dev/null) on the prepare and
// progress appends of a real recovery Step, sticky persistenceFailed, AC
// restart on the untouched durable prefix, exact retry; plus the torn-write
// durable outcome (truncated last line refuses boot).
func TestPP10Q31W2DuringAppendLocal(t *testing.T) {
	q31w2RegisterCustody(t, "Q-31W2-DURING")
	previousFault := recovery.StepFault
	defer func() { recovery.StepFault = previousFault }()
	arms := []struct{ name, target string }{
		{"write_failure", "/dev/full"},
		{"fsync_failure", "/dev/null"},
	}
	for _, kind := range []string{"prepare", "progress"} {
		for _, arm := range arms {
			kind, arm := kind, arm
			t.Run(kind+"/"+arm.name, func(t *testing.T) {
				fx := pp10SupplementFixture(t, nil)
				ctx := fx.http.ctx
				surfaces := pp10AllSurfaces(t, fx)
				svc := replayRecovery(t, fx)
				rid, generation, cap, barrierReceipt := replayBarrierStart(t, nil, fx, svc, surfaces)
				var grantID string
				if err := fx.http.e.st.DB.QueryRow(ctx, `SELECT id::text FROM synthetic_membership_grants WHERE tenant_id=$1 ORDER BY id LIMIT 1`, fx.http.e.tenant).Scan(&grantID); err != nil {
					t.Fatal(err)
				}
				step := replayStepPlan(t, fx, rid, "q31w2-during-"+kind+"-"+arm.name, grantID, 0)
				tenantPath := filepath.Join(q31w2StoreDir(t, fx), "tenants", fx.http.e.tenant+".jsonl")
				if kind == "progress" {
					// Land prepare + PG receipt first (fault before the
					// progress append), so the DURING failure hits the
					// progress appendLine specifically.
					recovery.StepFault = func(at string) bool { return at == recovery.StepBoundaryProgressAppend }
					if err := svc.Step(ctx, fx.http.e.tenant, rid, cap.FenceID, step); err == nil {
						t.Fatal("progress pre-fault did not inject")
					}
					recovery.StepFault = nil
					if !q31w2ReceiptExists(t, fx, rid, step.ID) {
						t.Fatal("progress arm setup: receipt missing after PG commit")
					}
				}
				q31w2ProbeTarget(t, arm.target, arm.name)
				backup, prefix := q31w2SwapTenantFile(t, tenantPath, arm.target)
				stepErr := svc.Step(ctx, fx.http.e.tenant, rid, cap.FenceID, step)
				if stepErr == nil {
					t.Fatal("DURING append/fsync failure did not fail the Step")
				}
				var api *authority.APIError
				if !errors.As(stepErr, &api) || api.Code != "unavailable" {
					t.Fatalf("DURING failure Step error is not AC unavailable: %v", stepErr)
				}
				if !authority.IsAmbiguousAppendError(stepErr) {
					t.Fatal("DURING append failure must classify ambiguous (unknown durable outcome)")
				}
				q31w2AssertACUnavailable(t, fx)
				if kind == "prepare" && q31w2ReceiptExists(t, fx, rid, step.ID) {
					t.Fatal("prepare DURING failure committed a PG receipt")
				}
				if kind == "progress" && !q31w2ReceiptExists(t, fx, rid, step.ID) {
					t.Fatal("progress DURING failure lost the committed PG receipt")
				}
				q31w2RestoreTenantFile(t, tenantPath, backup, prefix)
				// Sticky poison: writable storage alone must not legalize
				// the in-memory phantom ingest; only a verified restart may.
				q31w2AssertACUnavailable(t, fx)
				q31w2RestartAC(t, fx)
				// Restarted chain is exactly the durable prefix: prepare
				// DURING failure left no prepare record; progress DURING
				// failure left the prepare but no progress.
				chain, err := fx.operator.Chain(ctx, fx.http.e.tenant, 0)
				if err != nil {
					t.Fatal(err)
				}
				var sawPrepare, sawProgress bool
				for _, rec := range chain {
					if rec.Kind == authority.KindReplayPrepare {
						var p authority.ReplayPreparePayload
						if json.Unmarshal(rec.Payload, &p) == nil && p.RecoveryID == rid && p.StepID == step.ID {
							sawPrepare = true
						}
					}
					if rec.Kind == authority.KindReplayProgress {
						var p authority.ReplayProgressPayload
						if json.Unmarshal(rec.Payload, &p) == nil && p.RecoveryID == rid && p.StepID == step.ID {
							sawProgress = true
						}
					}
				}
				if sawPrepare != (kind == "progress") || sawProgress {
					t.Fatalf("restarted chain wrong for %s/%s: prepare=%v progress=%v", kind, arm.name, sawPrepare, sawProgress)
				}
				// Exact retry converges to one receipt + one progress.
				svc = replayRecovery(t, fx)
				if err := svc.Step(ctx, fx.http.e.tenant, rid, cap.FenceID, step); err != nil {
					t.Fatalf("exact retry after DURING %s failure: %v", arm.name, err)
				}
				replayIdentity(t, fx, svc, rid, generation, cap.FenceID, step, true, true)
				if receipts, invalidations := q31w2Counts(t, fx, rid); receipts != 1 || invalidations != 1 {
					t.Fatalf("DURING retry duplicate/widening: receipts=%d invalidations=%d", receipts, invalidations)
				}
				replayGateClosed(t, fx)
				if err := svc.Attest(ctx, fx.http.e.tenant, rid, generation); err != nil {
					t.Fatalf("attest: %v", err)
				}
				if err := svc.Complete(ctx, fx.http.e.tenant, rid, generation); err != nil {
					t.Fatalf("complete: %v", err)
				}
				pp10ReopenAfterQualification(t, fx, barrierReceipt)
			})
		}
	}
	// Torn-write durable outcome: a crash DURING Write can leave a partial
	// final line. Boot must refuse (never silently truncate/skip), and the
	// untouched prefix must boot and resume the next step exactly.
	t.Run("torn_write_boot_refusal", func(t *testing.T) {
		fx := pp10SupplementFixture(t, nil)
		ctx := fx.http.ctx
		surfaces := pp10AllSurfaces(t, fx)
		svc := replayRecovery(t, fx)
		rid, generation, cap, barrierReceipt := replayBarrierStart(t, nil, fx, svc, surfaces)
		var grantID string
		if err := fx.http.e.st.DB.QueryRow(ctx, `SELECT id::text FROM synthetic_membership_grants WHERE tenant_id=$1 ORDER BY id LIMIT 1`, fx.http.e.tenant).Scan(&grantID); err != nil {
			t.Fatal(err)
		}
		first := replayStepPlan(t, fx, rid, "q31w2-torn-first", grantID, 0)
		if err := svc.Step(ctx, fx.http.e.tenant, rid, cap.FenceID, first); err != nil {
			t.Fatal(err)
		}
		tenantPath := filepath.Join(q31w2StoreDir(t, fx), "tenants", fx.http.e.tenant+".jsonl")
		prefix, err := os.ReadFile(tenantPath)
		if err != nil {
			t.Fatal(err)
		}
		q31w2StopAC(t, fx)
		// Partial next line, no terminator: exactly what a crash inside
		// appendLine's Write can leave durable.
		f, err := os.OpenFile(tenantPath, os.O_WRONLY|os.O_APPEND, 0600)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.WriteString(`{"slot":999,"kind":"replay_prep`); err != nil {
			t.Fatal(err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
		if _, err := authority.NewServer(q31w2StoreDir(t, fx)); err == nil || !strings.Contains(err.Error(), "unreadable") {
			t.Fatalf("torn durable line did not refuse boot fail-closed: %v", err)
		}
		if err := os.WriteFile(tenantPath, prefix, 0600); err != nil {
			t.Fatal(err)
		}
		q31w2StartAC(t, fx)
		svc = replayRecovery(t, fx)
		replayIdentity(t, fx, svc, rid, generation, cap.FenceID, first, true, true)
		second := replayStepPlan(t, fx, rid, "q31w2-torn-second", grantID, 1)
		second.Predecessor = first.ID
		if err := svc.Step(ctx, fx.http.e.tenant, rid, cap.FenceID, second); err != nil {
			t.Fatalf("resume after torn-write boot refusal: %v", err)
		}
		replayIdentity(t, fx, svc, rid, generation, cap.FenceID, second, true, true)
		if err := svc.Attest(ctx, fx.http.e.tenant, rid, generation); err != nil {
			t.Fatalf("attest: %v", err)
		}
		if err := svc.Complete(ctx, fx.http.e.tenant, rid, generation); err != nil {
			t.Fatalf("complete: %v", err)
		}
		pp10ReopenAfterQualification(t, fx, barrierReceipt)
	})
}
