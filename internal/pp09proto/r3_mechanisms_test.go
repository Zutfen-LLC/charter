//go:build pp09proto

// Round-3 correction coverage beyond the RED regressions: the independent
// current-frontier mechanism and its state taxonomy (charter §3), the
// pending-intent authority controls (§4), the unified effect-authorization
// contract (§5) and the separated administrative authority (§6). These are
// new mechanisms (missing proof at the reviewed head), so they are
// GREEN-only regressions — the RED drivers for the behavioral defects are
// in r3_regression_test.go (executed RED at the unchanged reviewed head
// 9b5299e; see the round-3 evidence root).

package pp09proto

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestPP09R3ContinuityStateClassification exercises the minimum bounded
// continuity mechanism's full state taxonomy (round-3 §3, criteria C2.2):
// unbound, current (including ahead-of-binding), stale prefix, missing
// state, unavailable, unverified, and authority identity mismatch. Each
// state is classified explicitly and refuses ordinary operation.
func TestPP09R3ContinuityStateClassification(t *testing.T) {
	t.Run("current", func(t *testing.T) {
		l := newLab(t)
		ctx := mustCtx(t)
		l.admitOK(t, req("t1", "turn-001", "a1", "req-r3-st-a", 1))
		a, err := assessContinuity(ctx, l.ledger, l.journal)
		if err != nil {
			t.Fatalf("assessment: %v", err)
		}
		if a.State != ContinuityCurrent {
			t.Fatalf("state %s (%s), want current", a.State, a.Detail)
		}
		if a.Frontier.Seq == 0 || a.BoundFrontier == 0 || a.Frontier.Seq < a.BoundFrontier {
			t.Fatalf("frontier below bound: %+v", a)
		}
	})

	t.Run("unbound-refuses", func(t *testing.T) {
		l := newLab(t)
		ctx := mustCtx(t)
		// Strip the binding (ordinary-domain tamper): the deployment
		// refuses to operate unbound — fresh initialization is explicit.
		if _, err := l.ledger.pool.Exec(ctx, `UPDATE v2.ledger_meta SET continuity_pub='', continuity_frontier=0, continuity_chain='' WHERE deployment=$1`, l.deployment); err != nil {
			t.Fatalf("fixture: %v", err)
		}
		a, err := assessContinuity(ctx, l.ledger, l.journal)
		if err != nil {
			t.Fatalf("assessment: %v", err)
		}
		if a.State != ContinuityUnbound {
			t.Fatalf("state %s (%s), want unbound", a.State, a.Detail)
		}
		if _, err := l.service.Admit(ctx, req("t1", "turn-001", "a1", "req-r3-st-b", 1)); err == nil {
			t.Fatal("ordinary operation must refuse on an unbound deployment (explicit initialization required)")
		}
	})

	t.Run("explicit-initialization-proceeds", func(t *testing.T) {
		l := newLab(t)
		ctx := mustCtx(t)
		// Reset to a fresh pre-initialization world: empty authority
		// chain, no binding.
		if _, err := l.ledger.pool.Exec(ctx, `UPDATE v2.ledger_meta SET continuity_pub='', continuity_frontier=0, continuity_chain='' WHERE deployment=$1`, l.deployment); err != nil {
			t.Fatalf("fixture: %v", err)
		}
		if err := os.WriteFile(l.journal.Path(), nil, 0o600); err != nil {
			t.Fatalf("fixture: %v", err)
		}
		if _, err := l.service.Admit(ctx, req("t1", "turn-001", "a1", "req-r3-st-c", 1)); err == nil {
			t.Fatal("ordinary operation must refuse before initialization")
		}
		if err := l.service.InitializeContinuity(ctx); err != nil {
			t.Fatalf("explicit initialization: %v", err)
		}
		// Initialization is once-only.
		if err := l.service.InitializeContinuity(ctx); err == nil {
			t.Fatal("re-initialization of a bound deployment must refuse")
		}
		l.admitOK(t, req("t1", "turn-001", "a1", "req-r3-st-c", 1))
	})

	t.Run("stale-prefix", func(t *testing.T) {
		l := newLab(t)
		ctx := mustCtx(t)
		l.admitOK(t, req("t1", "turn-001", "a1", "req-r3-st-d", 1))
		prefix, err := os.ReadFile(l.journal.Path())
		if err != nil {
			t.Fatalf("fixture: %v", err)
		}
		l.admitOK(t, req("t1", "turn-001", "a2", "req-r3-st-e", 2))
		if err := os.WriteFile(l.journal.Path(), prefix, 0o600); err != nil {
			t.Fatalf("fixture: %v", err)
		}
		a, err := assessContinuity(ctx, l.ledger, l.journal)
		if err != nil {
			t.Fatalf("assessment: %v", err)
		}
		if a.State != ContinuityStalePrefix {
			t.Fatalf("state %s (%s), want stale-prefix", a.State, a.Detail)
		}
		if _, err := l.service.Admit(ctx, req("t1", "turn-001", "a3", "req-r3-st-f", 3)); err == nil {
			t.Fatal("ordinary operation must refuse against an authenticated but stale prefix")
		}
	})

	t.Run("missing-state", func(t *testing.T) {
		l := newLab(t)
		ctx := mustCtx(t)
		l.admitOK(t, req("t1", "turn-001", "a1", "req-r3-st-g", 1))
		if err := os.Remove(l.journal.Path()); err != nil {
			t.Fatalf("fixture: %v", err)
		}
		a, err := assessContinuity(ctx, l.ledger, l.journal)
		if err != nil {
			t.Fatalf("assessment: %v", err)
		}
		if a.State != ContinuityMissing {
			t.Fatalf("state %s (%s), want missing-state", a.State, a.Detail)
		}
		if _, err := l.service.Admit(ctx, req("t1", "turn-001", "a2", "req-r3-st-h", 2)); err == nil {
			t.Fatal("ordinary operation must refuse while authority state is missing for a bound deployment")
		}
	})

	t.Run("unavailable", func(t *testing.T) {
		l := newLab(t)
		ctx := mustCtx(t)
		l.admitOK(t, req("t1", "turn-001", "a1", "req-r3-st-i", 1))
		if err := l.journal.Unavailable(); err != nil {
			t.Fatalf("fixture: %v", err)
		}
		t.Cleanup(func() { _ = l.journal.Restore() })
		a, err := assessContinuity(ctx, l.ledger, l.journal)
		if err != nil {
			t.Fatalf("assessment: %v", err)
		}
		if a.State != ContinuityUnavailable {
			t.Fatalf("state %s (%s), want unavailable", a.State, a.Detail)
		}
	})

	t.Run("unverified-tampered-record", func(t *testing.T) {
		l := newLab(t)
		ctx := mustCtx(t)
		l.admitOK(t, req("t1", "turn-001", "a1", "req-r3-st-j", 1))
		raw, err := os.ReadFile(l.journal.Path())
		if err != nil {
			t.Fatal(err)
		}
		tampered := strings.Replace(string(raw), `"kind":"commit"`, `"kind":"commix"`, 1)
		if tampered == string(raw) {
			t.Fatal("fixture: tamper target not found")
		}
		if err := os.WriteFile(l.journal.Path(), []byte(tampered), 0o600); err != nil {
			t.Fatal(err)
		}
		a, err := assessContinuity(ctx, l.ledger, l.journal)
		if err != nil {
			t.Fatalf("assessment: %v", err)
		}
		if a.State != ContinuityUnverified {
			t.Fatalf("state %s (%s), want unverified", a.State, a.Detail)
		}
	})

	t.Run("authority-identity-mismatch", func(t *testing.T) {
		l := newLab(t)
		ctx := mustCtx(t)
		l.admitOK(t, req("t1", "turn-001", "a1", "req-r3-st-k", 1))
		// Substitute a DIFFERENT authority (its own credential and chain,
		// correctly signed and deployment-stamped) for the bound one: the
		// deployment's bound identity no longer matches.
		foreign, err := NewJournal(filepath.Join(l.dir, "journal-foreign"), l.deployment, l.metrics)
		if err != nil {
			t.Fatalf("foreign authority: %v", err)
		}
		t.Cleanup(func() { _ = foreign.Close() })
		if _, err := foreign.Append(JournalRecord{Kind: "init", Init: &InitData{Deployment: l.deployment, AuthorityPub: foreign.AuthorityPubHex()}}); err != nil {
			t.Fatalf("foreign genesis: %v", err)
		}
		a, err := assessContinuity(ctx, l.ledger, foreign)
		if err != nil {
			t.Fatalf("assessment: %v", err)
		}
		if a.State != ContinuityIdentityMismatch {
			t.Fatalf("state %s (%s), want identity-mismatch", a.State, a.Detail)
		}
		if a.State == ContinuityIdentityMismatch && !strings.Contains(a.Detail, "identity") {
			t.Fatalf("detail must name the identity mismatch: %s", a.Detail)
		}
		// Ordinary operation through the foreign authority refuses.
		svc := NewService(l.ledger, l.native, foreign, l.receiver, l.metrics)
		if err := svc.InitializeContinuity(ctx); err == nil {
			t.Fatal("initialization must refuse to rebind a deployment to a different authority identity")
		}
		if _, err := svc.Admit(ctx, req("t1", "turn-001", "a2", "req-r3-st-l", 2)); err == nil {
			t.Fatal("ordinary operation must refuse through a foreign authority identity")
		}
	})
}

// TestPP09R3RestartReopenCurrentAuthority: ordinary reopening of an
// existing, current authority proceeds (round-3 §3, criteria C2.2b/C2.7) —
// the frontier and binding agree across restart.
func TestPP09R3RestartReopenCurrentAuthority(t *testing.T) {
	l := newLab(t)
	ctx := mustCtx(t)
	l.admitOK(t, req("t1", "turn-001", "a1", "req-r3-restart", 1))
	if err := l.journal.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	j2, err := NewJournal(filepath.Dir(l.journal.Path()), l.deployment, l.metrics)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	t.Cleanup(func() { _ = j2.Close() })
	svc := NewService(l.ledger, l.native, j2, l.receiver, l.metrics)
	rec := NewReconciler(l.ledger, l.native, l.metrics)
	rec.SetContinuity(j2)
	rec.QuarantineCheck = l.reconciler.QuarantineCheck
	svc.Integrity = rec
	l.receiver.SetAuthority(j2)
	l.service = svc
	l.journal = j2
	l.reconciler = rec
	a, err := assessContinuity(ctx, l.ledger, j2)
	if err != nil {
		t.Fatalf("assessment: %v", err)
	}
	if a.State != ContinuityCurrent {
		t.Fatalf("state %s (%s), want current after ordinary reopen", a.State, a.Detail)
	}
	l.admitOK(t, req("t1", "turn-001", "a2", "req-r3-restart-2", 2))
	if n, _ := l.receiver.EffectCount(); n != 2 {
		t.Fatalf("effects %d, want 2 after reopen", n)
	}
}

// TestPP09R3RecoveryRefusesEffectsFromStaleAuthority: a historical
// verified commitment is not, by itself, current authorization for an
// effect. After the authority is rolled back below the acknowledged
// frontier, RECOVERY ITSELF must refuse to authorize the undelivered
// effect (round-3 §§3/§5, criteria C2.4) — the ledger-ahead repair path
// may not silently re-append over acknowledged state loss.
func TestPP09R3RecoveryRefusesEffectsFromStaleAuthority(t *testing.T) {
	l := newLab(t)
	ctx := mustCtx(t)
	l.admitOK(t, req("t1", "turn-001", "a1", "req-r3-stale-1", 1))
	prefix, err := os.ReadFile(l.journal.Path())
	if err != nil {
		t.Fatalf("fixture: %v", err)
	}
	// op2: committed and journaled, interrupted before dispatch.
	l.service.ArmCrash("after_journal")
	if _, err := l.service.Admit(ctx, req("t1", "turn-001", "a2", "req-r3-stale-2", 2)); !IsCrash(err) {
		t.Fatalf("fixture: expected interruption, got %v", err)
	}
	// The authority is rolled back to the prefix below the acknowledged
	// frontier (authority-side state loss).
	if err := os.WriteFile(l.journal.Path(), prefix, 0o600); err != nil {
		t.Fatalf("fixture: %v", err)
	}
	svc := NewService(l.ledger, l.native, l.journal, l.receiver, l.metrics)
	report, err := svc.Recover(ctx)
	if err != nil {
		t.Fatalf("recover: %v", err)
	}
	joined := strings.Join(report.Errors, "; ") + ";" + strings.Join(report.UnjournaledCommits, "; ")
	if !strings.Contains(joined, "stale") && !strings.Contains(joined, "continuity") && !strings.Contains(joined, "frontier") {
		t.Fatalf("recovery did not refuse to authorize effects from the stale authority: %+v", report)
	}
	if n, _ := l.receiver.EffectCount(); n != 1 {
		t.Fatalf("effects %d, want 1 (no effect authorized from a regressed authority frontier)", n)
	}
}

// TestPP09R3PhysicalAttemptEnvelope: durable enforcement of the bounded
// physical-attempt envelope (round-3 §4, criteria C3.5). Repeated genuinely
// ambiguous creates (the relay drops the PUT REQUEST before storage, so
// the write does not land) consume the intent's MaxPhysicalWrites budget —
// recorded independently in the authority domain — and further staging
// refuses. The bound holds across retries and across ledger loss (the
// count never resets).
func TestPP09R3PhysicalAttemptEnvelope(t *testing.T) {
	l := newLab(t)
	ctx := mustCtx(t)
	r := req("t1", "turn-001", "a1", "req-r3-envelope", 1)
	key := Key(l.deployment, "t1", "turn-001", "a1")
	l.native.relay.DropPutRequests(key, 2)
	// First attempt: two genuinely ambiguous creates (request dropped,
	// write does not land) exhaust the one-create-plus-one-retry budget.
	if _, err := l.service.Admit(ctx, r); err == nil {
		t.Fatal("admission unexpectedly succeeded under dropped PUT requests")
	}
	attempts, err := l.journal.Attempts(opOf(t, l, "req-r3-envelope"))
	if err != nil {
		t.Fatalf("attempts: %v", err)
	}
	if attempts != 2 {
		t.Fatalf("independently recorded attempts %d, want 2 (one create + one bounded lost-ACK retry)", attempts)
	}
	if refs, verr := l.native.rt.Versions(ctx, key); verr != nil || len(refs) != 0 {
		t.Fatalf("native write landed despite dropped requests: %v %d", verr, len(refs))
	}
	// Retry by stable identity: the envelope is exhausted — staging refuses.
	_, err = l.service.Admit(ctx, r)
	if err == nil || !strings.Contains(err.Error(), "physical-attempt envelope") {
		t.Fatalf("retry must refuse at the exhausted envelope, got: %v", err)
	}
	if attempts, _ = l.journal.Attempts(opOf(t, l, "req-r3-envelope")); attempts != 2 {
		t.Fatalf("attempt count changed on refusal: %d", attempts)
	}
	// Ledger loss does not reset the count: roll the reservation back and
	// re-establish it through recovery — the independent count still
	// refuses.
	snap, err := l.ledger.Snapshot(ctx)
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	if err := l.ledger.Restore(ctx, snap); err != nil {
		t.Fatalf("restore: %v", err)
	}
	svc := NewService(l.ledger, l.native, l.journal, l.receiver, l.metrics)
	if _, err := svc.Recover(ctx); err != nil {
		t.Fatalf("recover: %v", err)
	}
	if _, err := l.service.Admit(ctx, r); err == nil || !strings.Contains(err.Error(), "physical-attempt envelope") {
		t.Fatalf("post-recovery retry must still refuse at the exhausted envelope, got: %v", err)
	}
	if n, _ := l.receiver.EffectCount(); n != 0 {
		t.Fatalf("effects %d, want 0 (no effect under the envelope refusal)", n)
	}
}

// TestPP09R3PendingIntentPostReconciliationControl: the positive control
// for pending-intent authority (round-3 §4, criteria C3.2/C3.4). After the
// pre-reconciliation refusal (R3-E), recovery re-establishes the pending
// obligation and capacity accounting conservatively, and new admissions
// proceed; the interrupted operation then completes by stable identity.
func TestPP09R3PendingIntentPostReconciliationControl(t *testing.T) {
	l := newLab(t)
	ctx := mustCtx(t)
	snap, err := l.ledger.Snapshot(ctx)
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	l.service.ArmCrash("after_intent")
	r := req("t1", "turn-002", "p1", "req-r3-post", 2)
	if _, err := l.service.Admit(ctx, r); !IsCrash(err) {
		t.Fatalf("fixture: expected interruption, got %v", err)
	}
	if err := l.ledger.Restore(ctx, snap); err != nil {
		t.Fatalf("restore: %v", err)
	}
	// Pre-reconciliation refusal (R3-E proves it RED at the reviewed head).
	if _, err := l.service.Admit(ctx, req("t1", "turn-001", "a1", "req-r3-post-other", 1)); err == nil {
		t.Fatal("new admission must refuse while the pending intent is unaccounted")
	}
	svc := NewService(l.ledger, l.native, l.journal, l.receiver, l.metrics)
	report, err := svc.Recover(ctx)
	if err != nil {
		t.Fatalf("recover: %v", err)
	}
	if len(report.ReestablishedFromIntent) != 1 {
		t.Fatalf("pending obligation not re-established: %+v", report)
	}
	// Conservative accounting: the pending bytes remain charged.
	used, pending, _ := l.ledger.Capacity(ctx, "t1")
	if used != 0 || pending != 1 {
		t.Fatalf("post-recovery accounting used=%d pending=%d, want 0/1", used, pending)
	}
	// Post-reconciliation positive control: new work proceeds.
	l.admitOK(t, req("t1", "turn-001", "a1", "req-r3-post-other", 1))
	// The interrupted operation completes by stable identity.
	l.admitOK(t, r)
	if n, _ := l.receiver.EffectCount(); n != 2 {
		t.Fatalf("effects %d, want 2", n)
	}
}

// TestPP09R3ExportOutstandingObligationsGapState: lifecycle proof
// boundaries account for unresolved obligations as explicit gap states —
// an export with outstanding pending obligations is recorded
// incomplete-pending-obligations, never silently complete (round-3 §5,
// criteria C4.3).
func TestPP09R3ExportOutstandingObligationsGapState(t *testing.T) {
	l := newLab(t)
	ctx := mustCtx(t)
	l.admitOK(t, req("t1", "turn-001", "a1", "req-r3-exp", 1))
	// A pending reservation is expected inventory with an outstanding
	// obligation (interrupted after reserve).
	l.service.ArmCrash("after_reserve")
	if _, err := l.service.Admit(ctx, req("t1", "turn-001", "a2", "req-r3-exp-2", 2)); !IsCrash(err) {
		t.Fatalf("fixture: expected interruption, got %v", err)
	}
	state, reports, err := l.reconciler.CaptureExport(ctx, "t1", "turn-001", "snap-r3-outstanding")
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	if state != "incomplete-pending-obligations" {
		t.Fatalf("export state %q, want incomplete-pending-obligations (outstanding obligations are explicit gap states)", state)
	}
	foundPending := false
	for _, rep := range reports {
		if rep.State == StatePending {
			foundPending = true
		}
	}
	if !foundPending {
		t.Fatalf("pending inventory missing from the export manifest: %+v", reports)
	}
	// Once the pending operation completes, the export is complete again.
	l.admitOK(t, req("t1", "turn-001", "a2", "req-r3-exp-2", 2))
	state, _, err = l.reconciler.CaptureExport(ctx, "t1", "turn-001", "snap-r3-resolved")
	if err != nil {
		t.Fatalf("export 2: %v", err)
	}
	if state != "complete" {
		t.Fatalf("resolved export state %q, want complete", state)
	}
}

// TestPP09R3DisagreementControlsAcrossPaths: deterministic disagreement
// controls across the relevant synthetic decision paths (round-3 §2,
// criteria C1.6): one committed-state disagreement axis (the subject
// identity axis) refuses at the admission gate, the effect boundary
// (integrity), the export boundary and the disposition boundary, while the
// disagreement is confined to the affected deployment (single lab).
func TestPP09R3DisagreementControlsAcrossPaths(t *testing.T) {
	l := newLab(t)
	l.seedCorpus(t)
	ctx := mustCtx(t)
	if _, err := l.ledger.pool.Exec(ctx, `UPDATE v2.admissions SET subject_digest='tampered-subject' WHERE tenant=$1 AND turn=$2 AND slot=$3`, "t1", "turn-001", "a1"); err != nil {
		t.Fatalf("fixture: %v", err)
	}
	// (1) Admission gate.
	if _, err := l.service.Admit(ctx, req("t1", "turn-003", "z1", "req-r3-cross-1", 30)); err == nil {
		t.Fatal("admission succeeded under a committed-state disagreement")
	}
	// (2) Effect boundary (decision-scoped integrity).
	integrity, err := l.reconciler.DecisionScopedIntegrity(ctx, "t1", "turn-001")
	if err != nil {
		t.Fatalf("integrity: %v", err)
	}
	if integrity.Allowed {
		t.Fatal("effect authorized under a committed-state disagreement")
	}
	named := false
	for _, refusal := range integrity.Refusals {
		if strings.Contains(refusal, "committed-state disagreement") && strings.Contains(refusal, "subject") {
			named = true
		}
	}
	if !named {
		t.Fatalf("refusals did not name the disagreement axis: %+v", integrity.Refusals)
	}
	// (3) Export boundary.
	state, _, err := l.reconciler.CaptureExport(ctx, "t1", "turn-001", "snap-r3-disagree")
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	if state == "complete" {
		t.Fatal("export certified complete under a committed-state disagreement")
	}
	// (4) Disposition boundary: a plan-backed shared version whose
	// referencing turns are jointly plan-backed still refuses the
	// irreversible deletion under the committed-state disagreement.
	a1 := mustAdmission(t, l, "t1", "turn-001", "a1")
	a2 := mustAdmission(t, l, "t1", "turn-001", "a2")
	b1 := mustAdmission(t, l, "t1", "turn-002", "b1")
	for _, m := range []AdmissionRow{a1, a2, b1} {
		if err := l.ledger.AddPlan(ctx, "t1", m.Key, m.VersionID, "operator-1"); err != nil {
			t.Fatalf("plan: %v", err)
		}
	}
	if err := l.reconciler.DisposeShared(ctx, "t1", a1.Key, a1.VersionID); err == nil {
		t.Fatal("irreversible deletion executed under a committed-state disagreement")
	}
	// The version survives every refusal.
	if _, rerr := l.native.rt.Read(ctx, a1.Key, a1.VersionID); rerr != nil {
		t.Fatalf("evidence lost despite refusals: %v", rerr)
	}
}

func opOf(t *testing.T, l *lab, requestID string) string {
	t.Helper()
	res, err := l.ledger.ReservationByOpID(mustCtx(t), opIDByRequest(t, l, requestID))
	if err != nil || res == nil {
		t.Fatalf("reservation for %s: %v %+v", requestID, err, res)
	}
	return res.OpID
}

func opIDByRequest(t *testing.T, l *lab, requestID string) string {
	t.Helper()
	var opID string
	if err := l.ledger.pool.QueryRow(mustCtx(t), `SELECT op_id FROM v2.reservations WHERE request_id=$1`, requestID).Scan(&opID); err != nil {
		t.Fatalf("reservation lookup for %s: %v", requestID, err)
	}
	return opID
}

func mustAdmission(t *testing.T, l *lab, tenant, turn, slot string) AdmissionRow {
	t.Helper()
	adm, err := l.ledger.Admission(mustCtx(t), tenant, turn, slot)
	if err != nil || adm == nil {
		t.Fatalf("admission %s/%s/%s: %v %+v", tenant, turn, slot, err, adm)
	}
	return *adm
}

// TestPP09R3SeparatedAuthorityEndToEnd: the full protocol operates through
// the SEPARATED authority (round-3 §6): a dedicated synthetic OS identity
// administers the authority daemon, the ordinary-domain process reaches it
// only through the narrow service API, and the enforced file boundary is
// demonstrated with permission-denied probes. Skips when the runners did
// not provision the separated authority.
func TestPP09R3SeparatedAuthorityEndToEnd(t *testing.T) {
	root := AuthdRoot()
	if root == "" {
		t.Skip("separated authority daemon not provisioned (PP09_PROTO_AUTHD_ROOT unset); run through scripts/pp09-prototype/run.sh or run-pinned.sh")
	}
	l := newLab(t) // shared pinned native instance + fresh env
	ctx := mustCtx(t)
	e := l.env
	deployment := "dep-" + sanitizeName(t.Name())
	authorityName := sanitizeName(t.Name())
	remote, err := OpenRemoteAuthority(filepath.Join(root, "control.sock"), authorityName, deployment)
	if err != nil {
		t.Fatalf("open remote authority: %v", err)
	}
	ledger, err := NewLedger(ctx, e.PGAdminURL, deployment, l.metrics)
	if err != nil {
		t.Fatalf("ledger: %v", err)
	}
	t.Cleanup(func() {
		cctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_ = ledger.Close(cctx)
	})
	receiver, err := NewReceiver(filepath.Join(l.dir, "receiver-sep"), 1, l.metrics)
	if err != nil {
		t.Fatalf("receiver: %v", err)
	}
	t.Cleanup(func() { _ = receiver.Close() })
	receiver.SetAuthority(remote)
	svc := NewService(ledger, l.native, remote, receiver, l.metrics)
	if err := svc.InitializeContinuity(ctx); err != nil {
		t.Fatalf("initialize through the separated authority: %v", err)
	}
	// Full protocol end-to-end through the separated authority.
	res, err := svc.Admit(ctx, req("t1", "turn-001", "a1", "req-r3-sep-1", 1))
	if err != nil {
		t.Fatalf("admit through the separated authority: %v", err)
	}
	if res.Effect != "delivered" {
		t.Fatalf("effect state %q, want delivered", res.Effect)
	}
	commits, err := remote.Commits()
	if err != nil || len(commits) != 1 {
		t.Fatalf("remote commits: %v %d", err, len(commits))
	}
	binding, err := ledger.ContinuityBinding(ctx)
	if err != nil || !binding.Bound || binding.Pub != remote.AuthorityPubHex() {
		t.Fatalf("binding through the separated authority: %+v %v", binding, err)
	}
	if remote.Deployment() != deployment {
		t.Fatalf("remote deployment %q, want %q", remote.Deployment(), deployment)
	}
	if n, _ := receiver.EffectCount(); n != 1 {
		t.Fatalf("effects %d, want 1", n)
	}

	t.Run("enforced-access-boundary", func(t *testing.T) {
		dir := filepath.Join(root, authorityName)
		for _, probe := range []struct {
			name string
			fn   func() error
		}{
			{"read authority key", func() error { _, err := os.ReadFile(filepath.Join(dir, "authority.key")); return err }},
			{"read journal file", func() error { _, err := os.ReadFile(filepath.Join(dir, "journal.jsonl")); return err }},
			{"write journal file", func() error { return os.WriteFile(filepath.Join(dir, "journal.jsonl"), []byte("tampered"), 0o600) }},
			{"remove journal file", func() error { return os.Remove(filepath.Join(dir, "journal.jsonl")) }},
			{"list authority directory", func() error { _, err := os.ReadDir(dir); return err }},
		} {
			if err := probe.fn(); err == nil {
				t.Fatalf("%s: the ordinary-domain identity could access the authority's files (boundary not enforced)", probe.name)
			}
		}
		// The socket itself remains connectable (the API is the boundary).
		if _, err := remote.Verify(); err != nil {
			t.Fatalf("authority service API unreachable after boundary probes: %v", err)
		}
	})

	t.Run("no-restore-or-file-api", func(t *testing.T) {
		for _, op := range []string{"restore", "write_file", "replace", "reinit", "truncate"} {
			if _, err := authorityRPC(remote.socket, authorityRequest{Op: op}); err == nil {
				t.Fatalf("authority service API accepted a %q operation (no file-level or restore operation may exist)", op)
			}
		}
	})

	t.Run("reopen-through-the-authority", func(t *testing.T) {
		reopened, err := ReopenRemoteAuthority(filepath.Join(root, "control.sock"), authorityName)
		if err != nil {
			t.Fatalf("reopen: %v", err)
		}
		commits, err := reopened.Commits()
		if err != nil || len(commits) != 1 {
			t.Fatalf("reopened authority commits: %v %d", err, len(commits))
		}
		if _, err := reopened.Verify(); err != nil {
			t.Fatalf("reopened authority verify: %v", err)
		}
	})
}

// TestPP09R3UnrelatedOperationsNotBlocked: genuine operation-specific
// distinctions are preserved (round-3 §5, criteria C4.6): accounted pending
// obligations and closure-scoped native damage do not block independently
// proved unrelated operations (paired-worlds discipline, EQ-01). The
// committed-state disagreement class remains deployment-wide by design
// (the ordinary domain's committed-state trust is broken; the round-2
// missing-membership check already used deployment-wide scoping and the
// controlling charter C3.1 requires no new admission while a pending
// intent is unaccounted).
func TestPP09R3UnrelatedOperationsNotBlocked(t *testing.T) {
	l := newLab(t)
	l.seedCorpus(t)
	ctx := mustCtx(t)

	// (1) An ACCOUNTED pending obligation (intent with an exact-agreeing
	// reservation) is expected inventory: unrelated tenants proceed.
	l.service.ArmCrash("after_intent")
	if _, err := l.service.Admit(ctx, req("t1", "turn-003", "p1", "req-r3-unrel-p", 30)); !IsCrash(err) {
		t.Fatalf("fixture: expected interruption, got %v", err)
	}
	l.admitOK(t, req("t2", "turn-002", "d1", "req-r3-unrel-1", 31))
	integrity, err := l.reconciler.DecisionScopedIntegrity(ctx, "t2", "turn-002")
	if err != nil || !integrity.Allowed {
		t.Fatalf("unrelated tenant refused under an accounted pending obligation: %v %+v", err, integrity)
	}

	// (2) Closure-scoped native damage: the damaged scope refuses; the
	// unrelated tenant's operations proceed (E1/E6 discipline under the
	// round-3 contract).
	members := map[string]AdmissionRow{}
	for _, a := range mustAdmissions(t, l, "t1") {
		members[a.Slot] = a
	}
	l.native.relay.FailRead(members["a1"].Key, members["a1"].VersionID, -1)
	if integrity, err := l.reconciler.DecisionScopedIntegrity(ctx, "t1", "turn-001"); err != nil || integrity.Allowed {
		t.Fatalf("damaged scope allowed: %v %+v", err, integrity)
	}
	l.admitOK(t, req("t2", "turn-002", "d2", "req-r3-unrel-2", 32))
	if integrity, err := l.reconciler.DecisionScopedIntegrity(ctx, "t2", "turn-002"); err != nil || !integrity.Allowed {
		t.Fatalf("unrelated tenant refused under closure-scoped damage: %v %+v", err, integrity)
	}
	// Effects: 6 seeded + d1 + d2 = 8; the interrupted p1 never dispatched.
	if n, _ := l.receiver.EffectCount(); n != 8 {
		t.Fatalf("effects %d, want 8", n)
	}
}
