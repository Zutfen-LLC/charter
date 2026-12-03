package records_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Zutfen-LLC/charter/internal/records"
)

func awaitSyntheticTenantLock(t *testing.T, ctx context.Context, f *inspectionFixture, cleanup func()) {
	t.Helper()
	awaitSyntheticWait(t, ctx, f, "Lock", "%FOR NO KEY UPDATE%", cleanup)
}

func awaitSyntheticWait(t *testing.T, ctx context.Context, f *inspectionFixture, kind, query string, cleanup func()) {
	t.Helper()
	for {
		var waiting bool
		err := f.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity
			WHERE application_name=$1 AND wait_event_type=$2 AND query LIKE $3
			AND pid<>pg_backend_pid())`, f.pool.Config().ConnConfig.RuntimeParams["application_name"], kind, query).Scan(&waiting)
		if err != nil {
			cleanup()
			t.Fatalf("expected transaction wait at %s: %v", kind, err)
		}
		if waiting {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestSyntheticInspectionRevocationBeforeRelease(t *testing.T) {
	f := newInspection(t)
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	g := f.approve(f.request())
	reviewer, approver := f.principal("alice"), f.principal("erin")
	f.exec(`CREATE FUNCTION fixture_hold_revocation() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN PERFORM pg_advisory_xact_lock(71433,hashtext(current_schema()));RETURN NEW;END $$;
		CREATE TRIGGER fixture_hold_revocation BEFORE INSERT ON synthetic_inspection_audit
		FOR EACH ROW WHEN (NEW.action='revoke') EXECUTE FUNCTION fixture_hold_revocation()`)
	tx, err := f.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background()) //nolint:errcheck
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(71433, hashtext(current_schema()))`); err != nil {
		t.Fatal(err)
	}
	revoked := make(chan error, 1)
	go func() { revoked <- f.api.Revoke(ctx, approver, g.ID) }()
	awaitSyntheticWait(t, ctx, f, "Lock", "INSERT INTO synthetic_inspection_audit%", func() { _ = tx.Rollback(context.Background()); <-revoked })
	type answer struct {
		data []byte
		err  error
	}
	read := make(chan answer, 1)
	go func() { b, err := f.api.Inspect(ctx, reviewer, g.ID); read <- answer{b, err} }()
	awaitSyntheticTenantLock(t, ctx, f, func() { _ = tx.Rollback(context.Background()); <-revoked; <-read })
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-revoked; err != nil {
		t.Fatal(err)
	}
	got := <-read
	if !errors.Is(got.err, records.ErrNotFound) || len(got.data) != 0 {
		t.Fatalf("read after winning revoke: %v, %d bytes", got.err, len(got.data))
	}
	var order string
	if err := f.pool.QueryRow(ctx, `SELECT string_agg(action || ':' || outcome || coalesce(':' || reason_class,''),',' ORDER BY audit_id)
		FROM synthetic_inspection_audit WHERE grant_id=$1`, g.ID).Scan(&order); err != nil || order != "approve:allow,revoke:allow,use:deny:grant_revoked" {
		t.Fatalf("decision audit order: %q %v", order, err)
	}
}

func TestSyntheticInspectionNeedsCurrentExactCoverage(t *testing.T) {
	f := newInspection(t)
	g := f.approve(f.request())
	reviewer := f.principal("alice")
	f.inspect(reviewer, g.ID, true)
	f.exec(`UPDATE holds SET state='pending' WHERE id=$1`, f.in.Hold)
	f.inspect(reviewer, g.ID, false)
	f.exec(`UPDATE holds SET state='failed' WHERE id=$1`, f.in.Hold)
	f.inspect(reviewer, g.ID, false)
	f.exec(`UPDATE holds SET state='effective' WHERE id=$1`, f.in.Hold)
	f.inspect(reviewer, g.ID, true)
	f.exec(`UPDATE hold_version_claims SET state='pending' WHERE hold_id=$1`, f.in.Hold)
	f.inspect(reviewer, g.ID, false)
	f.exec(`UPDATE hold_version_claims SET state='protected' WHERE hold_id=$1`, f.in.Hold)
	f.exec(`UPDATE retention_items SET state='disposed' WHERE turn_id=$1`, f.in.Turn)
	f.inspect(reviewer, g.ID, false)
	// Give a valid scoped sponsor a wrong project for the same approved
	// matter, and then the right project with a different matter's turn.
	wrong := f.in
	wrong.Project = f.p2
	if r, err := f.api.Request(context.Background(), f.principal("carol"), wrong); err == nil || r.ID != "" {
		t.Fatal("wrong project opened a request")
	}
	wrong = f.in
	wrong.Turn = f.seedTurn("outside-grant", f.p2, f.m2, f.u["bob"])
	if r, err := f.api.Request(context.Background(), f.principal("carol"), wrong); err == nil || r.ID != "" {
		t.Fatal("wrong matter's turn opened a request")
	}
}

func TestSyntheticInspectionInvalidPolicyDoesNotBlockPreservation(t *testing.T) {
	f := newInspection(t)
	g := f.approve(f.request())
	f.exec(`INSERT INTO synthetic_inspection_policy_revisions
		(tenant_id,matter_id,project_id,revision,prior_revision,editor_id,approvers,reviewers,max_lifetime_seconds,escalation)
		SELECT tenant_id,matter_id,project_id,2,1,editor_id,approvers || ARRAY[$3::uuid],reviewers,max_lifetime_seconds,escalation
		FROM synthetic_inspection_policy_revisions WHERE tenant_id=$1 AND matter_id=$2 AND revision=1`, f.tenant, f.m1, f.u["zed"])
	f.inspect(f.principal("alice"), g.ID, false)
	r, err := f.api.Request(context.Background(), f.principal("carol"), f.in)
	if err == nil || r.ID != "" || r.Escalation != "" {
		t.Fatal("invalid inspection policy was treated as valid or as an eligible escalation source")
	}
	h, err := f.svc.PlaceSynthetic(context.Background(), f.principal("carol"), records.Scope{MatterID: f.m1}, "independent preservation", "invalid-policy-preserve")
	if err != nil || h == nil || h.State != records.HoldEffective {
		t.Fatalf("inspection policy blocked independent preservation: %v", err)
	}
}
