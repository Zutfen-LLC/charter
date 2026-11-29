package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Zutfen-LLC/charter/internal/evidence"
	"github.com/Zutfen-LLC/charter/internal/routing"
)

// PP03: the budget reservation identity is the admitted turn, not the
// caller-supplied key alone. Two authorized custodians in one project may use
// the same Idempotency-Key and must each complete an independent turn.
func TestPP03SharedProjectCustodiansSameKeyIndependentTurns(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	var calls atomic.Int32
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		calls.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{"output": "ok", "usage": map[string]int{"input_bytes": len(b), "output_bytes": 2}})
	}))
	defer receiver.Close()
	b := evidence.PG{DB: e.st.DB}
	if err := b.SetPolicy(ctx, evidence.BudgetPolicy{TenantID: e.tenant, ProjectID: e.p1, LocalOnly: true, AllowedModels: []string{"local-http"}, ProjectCap: 10000000}); err != nil {
		t.Fatal(err)
	}
	// carol is a second ordinary member of the same project; dave is not a member.
	if err := e.st.SeedMember(ctx, e.tenant, e.p1, e.users["carol"]); err != nil {
		t.Fatal(err)
	}
	cfg := routing.DefaultConfig()
	cfg.Endpoint = receiver.URL
	e.auth.Evidence = &evidence.Recorder{Backend: b, Governance: routing.Governance(cfg, b, false, nil), Accounting: b.ReconcileBudget}
	e.auth.Budget = b.Summary
	e.h = New(e.st.DB, PostgresEvidenceBackend(), WithAuth(e.auth))
	post := func(user, key, body string, want int) string {
		t.Helper()
		status, out, _ := e.post(user, e.p1, body, "Idempotency-Key", key)
		if status != want {
			t.Fatalf("%s/%s got %d, want %d: %s", user, key, status, want, out)
		}
		return out
	}
	req := `{"input":"synthetic","model_id":"local-http"}`
	post("alice", "shared-key", req, 200)
	// Same key, different authenticated custodian: an independent turn.
	post("carol", "shared-key", req, 200)
	if got := calls.Load(); got != 2 {
		t.Fatalf("provider dispatches = %d, want 2", got)
	}
	count := func(q string, args ...any) int {
		var n int
		if err := e.st.DB.QueryRow(ctx, q, args...).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := count(`SELECT count(*) FROM evidence_budget_reservations WHERE project_id=$1 AND idempotency_key='shared-key' AND status='settled'`, e.p1); n != 2 {
		t.Fatalf("settled reservations = %d, want 2", n)
	}
	if n := count(`SELECT count(DISTINCT turn_id) FROM evidence_budget_reservations WHERE project_id=$1`, e.p1); n != 2 {
		t.Fatalf("distinct reserved turns = %d, want 2", n)
	}
	// Each custodian's identical retry is a delivery-only replay: no new charge or dispatch.
	for _, u := range []string{"alice", "carol"} {
		if out := post(u, "shared-key", req, 200); !strings.Contains(out, `"replayed":true`) {
			t.Fatalf("%s retry was not a replay: %s", u, out)
		}
	}
	// Conflicting reuse inside one admission identity is still refused.
	post("alice", "shared-key", `{"input":"synthetic","model_id":"det-a"}`, 422)
	if calls.Load() != 2 || count(`SELECT count(*) FROM evidence_budget_reservations WHERE project_id=$1`, e.p1) != 2 {
		t.Fatal("replay or conflict dispatched or reserved again")
	}
	// A non-member cannot inherit either custodian's turn or reservation.
	if status, _, _ := e.post("dave", e.p1, req, "Idempotency-Key", "shared-key"); status == 200 {
		t.Fatal("non-member admitted")
	}
	// Concurrent identical retries by both custodians do not duplicate dispatch or charge.
	var wg sync.WaitGroup
	for _, u := range []string{"alice", "carol", "alice", "carol"} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			e.post(u, e.p1, req, "Idempotency-Key", "shared-key")
		}()
	}
	wg.Wait()
	if calls.Load() != 2 || count(`SELECT count(*) FROM evidence_budget_reservations WHERE project_id=$1`, e.p1) != 2 {
		t.Fatalf("concurrent retries duplicated work: calls=%d", calls.Load())
	}
}

// Restart at each stage with two custodians sharing a key: recovery binds each
// reservation to its own admitted turn, never dispatches, and charges once.
func TestPP03RecoveryBindsEachCustodiansAdmittedTurn(t *testing.T) {
	for _, event := range []string{"disclosure_intent", "turn_completed", "provider_accepted"} {
		t.Run(event, func(t *testing.T) {
			f := newEnv(t)
			ctx := context.Background()
			b := evidence.PG{DB: f.st.DB}
			if err := b.SetPolicy(ctx, evidence.BudgetPolicy{TenantID: f.tenant, ProjectID: f.p1, ProjectCap: 2000000, LocalOnly: true, AllowedModels: []string{"det-a"}}); err != nil {
				t.Fatal(err)
			}
			if err := f.st.SeedMember(ctx, f.tenant, f.p1, f.users["carol"]); err != nil {
				t.Fatal(err)
			}
			var calls atomic.Int32
			policy := routing.Governance(routing.DefaultConfig(), b, true, func() { calls.Add(1) })
			auth := *f.auth
			auth.routes = nil
			auth.Evidence = &evidence.Recorder{Backend: c05EvidenceFailure{Backend: b, event: event}, Governance: policy, Accounting: b.ReconcileBudget}
			f.h = New(f.st.DB, PostgresEvidenceBackend(), WithAuth(&auth))
			const request = `{"input":"recovery synthetic","model_id":"det-a"}`
			r := &evidence.Recorder{Backend: b, Governance: policy, Accounting: b.ReconcileBudget}
			reconcile := func() {
				t.Helper()
				for range 2 {
					if _, err := r.Recover(ctx, time.Time{}); err != nil {
						t.Fatal(err)
					}
					if err := b.RecoverBudget(ctx, b); err != nil {
						t.Fatal(err)
					}
				}
			}
			// An armed, unconfirmed turn holds the project until reconciled
			// (existing conservative behavior), so reconcile between custodians.
			// An unquantifiable accepted turn freezes the project until an operator
			// acts; the second custodian is then refused (no reservation, no dispatch).
			wantTurns := 2
			for _, u := range []string{"alice", "carol"} {
				want := 503
				if event == "provider_accepted" && u == "carol" {
					want, wantTurns = 403, 1
				}
				if code, _, _ := f.post(u, f.p1, request, "Idempotency-Key", "stable"); code != want {
					t.Fatalf("%s got %d, want %d", u, code, want)
				}
				reconcile()
			}
			dispatched := calls.Load()
			var reserved int
			if err := f.st.DB.QueryRow(ctx, `SELECT count(DISTINCT turn_id) FROM evidence_budget_reservations WHERE project_id=$1 AND idempotency_key='stable'`, f.p1).Scan(&reserved); err != nil || reserved != wantTurns {
				t.Fatalf("each custodian turn needs its own reservation, got %d (%v)", reserved, err)
			}
			reconcile()
			if calls.Load() != dispatched {
				t.Fatal("recovery invoked the provider")
			}
			var open, charged, total int64
			if err := f.st.DB.QueryRow(ctx, `SELECT count(*) FILTER (WHERE status='open'), COALESCE(sum(actual_amount),0), count(*) FROM evidence_budget_reservations WHERE project_id=$1`, f.p1).Scan(&open, &charged, &total); err != nil || open != 0 || total != int64(wantTurns) {
				t.Fatalf("open=%d total=%d err=%v", open, total, err)
			}
			if event == "disclosure_intent" && charged != 0 {
				t.Fatalf("unarmed reservations were charged: %d", charged)
			}
			if event != "disclosure_intent" && charged <= 0 {
				t.Fatal("armed obligations were silently cleared")
			}
		})
	}
}
