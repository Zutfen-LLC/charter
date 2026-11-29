package migrate_test

import (
	"context"
	"regexp"
	"testing"

	"github.com/Zutfen-LLC/charter/internal/evidence"
	"github.com/Zutfen-LLC/charter/internal/migrate"
	"github.com/Zutfen-LLC/charter/internal/store"
	"github.com/Zutfen-LLC/charter/internal/testdb"
	"github.com/Zutfen-LLC/charter/migrations"
)

// PP03: upgrade from the exact 0012 predecessor with historical open, armed and
// settled reservations. Ownership, amounts, status, markers, accounting totals
// and evidence bytes must be unchanged; only the narrower key uniqueness goes.
func TestPP03MigrationPreservesHistoricalReservations(t *testing.T) {
	const migration = "0013_reservation_turn_identity.sql"
	pool := testdb.New(t)
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	// Rewind only the PP03 change: restore the 0006 reserve function and the
	// (tenant,project,key) uniqueness, and drop the ledger row. No CASCADE.
	old, err := migrations.FS.ReadFile("0006_governed_budget.sql")
	must(err)
	fn := regexp.MustCompile(`(?s)CREATE FUNCTION evidence_budget_reserve\(.*?END \$\$;`).Find(old)
	if fn == nil {
		t.Fatal("0006 reserve function not found")
	}
	_, err = pool.Exec(ctx, `DROP INDEX evidence_budget_caller_key_idx; DROP FUNCTION evidence_budget_reserve(uuid,uuid,uuid,text,text,text,text,text,bigint,bigint)`)
	must(err)
	_, err = pool.Exec(ctx, string(fn))
	must(err)
	_, err = pool.Exec(ctx, `ALTER TABLE evidence_budget_reservations ADD CONSTRAINT legacy_key_unique UNIQUE(tenant_id,project_id,idempotency_key);
		DELETE FROM schema_migrations WHERE version='`+migration+`'`)
	must(err)

	st := store.Store{DB: pool}
	ledger := evidence.PG{DB: pool}
	tenant, err := st.CreateTenant(ctx, "https://synthetic.invalid", "pp03", "pp03")
	must(err)
	project, err := st.CreateProject(ctx, tenant, "pp03")
	must(err)
	must(ledger.SetPolicy(ctx, evidence.BudgetPolicy{TenantID: tenant, ProjectID: project, LocalOnly: true, AllowedModels: []string{"det-a"}, ProjectCap: 1000}))
	dest := evidence.Destination{Provider: "synthetic", EndpointID: "local", ModelID: "a"}
	reserve := func(key string, amt int64) (evidence.BudgetReservation, evidence.BudgetReceipt) {
		r := evidence.BudgetReservation{TenantID: tenant, ProjectID: project, TurnID: evidence.NewUUID(), IdempotencyKey: key, ModelID: "det-a", Destination: dest, Amount: amt}
		rc, err := ledger.Reserve(ctx, r)
		must(err)
		return r, rc
	}
	openR, _ := reserve("open", 10)
	armedR, armed := reserve("armed", 20)
	must(ledger.MarkDispatchPossible(ctx, armed.ID))
	_, settled := reserve("settled", 30)
	must(ledger.MarkDispatchPossible(ctx, settled.ID))
	actual := int64(25)
	must(ledger.Settle(ctx, settled.ID, &actual))
	// Historical admitted turns and their evidence, including a turn admitted
	// under a colliding key that never obtained a reservation (the PP03 defect).
	custodianA, custodianB := evidence.NewUUID(), evidence.NewUUID()
	strandedTurn := evidence.NewUUID()
	_, err = pool.Exec(ctx, `INSERT INTO evidence_turns(turn_id,tenant_id,project_id,matter_id,custodian_id,idempotency_key,input_sha256)
		VALUES($1,$2,$3,gen_random_uuid(),$4,'open','sha256:0000000000000000000000000000000000000000000000000000000000000000'),
		      ($5,$2,$3,gen_random_uuid(),$6,'open','sha256:0000000000000000000000000000000000000000000000000000000000000000')`,
		openR.TurnID, tenant, project, custodianA, strandedTurn, custodianB)
	must(err)
	_, err = pool.Exec(ctx, `INSERT INTO evidence_events(turn_id,tenant_id,seq,type,prev_hash,event_hash,body)
		VALUES($1,$2,0,'turn_received',NULL,'sha256:1111111111111111111111111111111111111111111111111111111111111111','{"synthetic":"historical bytes"}')`, openR.TurnID, tenant)
	must(err)

	snap := func(q string) string {
		var s string
		must(pool.QueryRow(ctx, q).Scan(&s))
		return s
	}
	const reservations = `SELECT COALESCE(string_agg(row_to_json(r)::text,'|' ORDER BY reservation_id),'') FROM evidence_budget_reservations r`
	const evidenceBytes = `SELECT (SELECT COALESCE(string_agg(row_to_json(t)::text,'|' ORDER BY turn_id),'') FROM evidence_turns t)||(SELECT COALESCE(string_agg(row_to_json(e)::text,'|' ORDER BY turn_id,seq),'') FROM evidence_events e)||(SELECT COALESCE(string_agg(row_to_json(o)::text,'|' ORDER BY sha256),'') FROM evidence_objects o)`
	beforeRes, beforeEv := snap(reservations), snap(evidenceBytes)
	beforeSum, err := ledger.Summary(ctx, tenant, project)
	must(err)

	pending, err := migrate.Pending(ctx, pool)
	must(err)
	if len(pending) != 1 || pending[0] != migration {
		t.Fatalf("expected exact 0012 predecessor shape, pending=%v", pending)
	}
	applied, err := migrate.Up(ctx, pool)
	must(err)
	if len(applied) != 1 || applied[0] != migration {
		t.Fatalf("applied=%v", applied)
	}
	if again, err := migrate.Up(ctx, pool); err != nil || len(again) != 0 {
		t.Fatalf("upgrade not repeatable: %v %v", again, err)
	}
	if snap(reservations) != beforeRes {
		t.Fatal("historical reservation rows changed")
	}
	if snap(evidenceBytes) != beforeEv {
		t.Fatal("historical evidence bytes changed")
	}
	afterSum, err := ledger.Summary(ctx, tenant, project)
	must(err)
	if afterSum.Outstanding != beforeSum.Outstanding || afterSum.Settled != beforeSum.Settled || afterSum.Unknown != beforeSum.Unknown || afterSum.Remaining != beforeSum.Remaining || beforeSum.Outstanding != 30 || beforeSum.Settled != 25 {
		t.Fatalf("accounting changed: before=%+v after=%+v", beforeSum, afterSum)
	}
	var open, armedN int
	must(pool.QueryRow(ctx, `SELECT count(*) FILTER (WHERE status='open' AND NOT dispatch_possible), count(*) FILTER (WHERE status='open' AND dispatch_possible) FROM evidence_budget_reservations`).Scan(&open, &armedN))
	if open != 1 || armedN != 1 {
		t.Fatalf("open=%d armed=%d", open, armedN)
	}
	// Constraints: turn identity unique, legacy key no longer an identity.
	var keyUnique, turnUnique bool
	must(pool.QueryRow(ctx, `SELECT
		EXISTS(SELECT 1 FROM pg_constraint WHERE conrelid='evidence_budget_reservations'::regclass AND contype='u' AND conname='legacy_key_unique'),
		EXISTS(SELECT 1 FROM pg_constraint c WHERE conrelid='evidence_budget_reservations'::regclass AND contype='u' AND (SELECT array_agg(a.attname::text ORDER BY a.attname) FROM pg_attribute a WHERE a.attrelid=c.conrelid AND a.attnum=ANY(c.conkey))=ARRAY['tenant_id','turn_id'])`).Scan(&keyUnique, &turnUnique))
	if keyUnique || !turnUnique {
		t.Fatalf("keyUnique=%v turnUnique=%v", keyUnique, turnUnique)
	}
	// A retry of a historical reservation replays it (no duplicate, same owner).
	rc, err := ledger.Reserve(ctx, armedR)
	if err != nil || !rc.Replayed || rc.ID != armed.ID {
		t.Fatalf("historical replay: %+v %v", rc, err)
	}
	// The stranded turn under the colliding key never inherits the historical
	// reservation: reserving it is a new, distinct reservation by its own turn.
	strandedR := armedR
	strandedR.TurnID, strandedR.IdempotencyKey = strandedTurn, "open"
	strandedR.Amount = 10
	sr, err := ledger.Reserve(ctx, strandedR)
	if err != nil || sr.Replayed || sr.ID == armed.ID {
		t.Fatalf("stranded turn: %+v %v", sr, err)
	}
	// Rebinding an existing turn to another project/key/amount is refused.
	conflict := openR
	conflict.IdempotencyKey = "other"
	if _, err := ledger.Reserve(ctx, conflict); err == nil {
		t.Fatal("rebinding an existing turn's key was accepted")
	}
	var n int
	must(pool.QueryRow(ctx, `SELECT count(*) FROM evidence_budget_reservations`).Scan(&n))
	if n != 4 {
		t.Fatalf("reservations=%d", n)
	}
}
