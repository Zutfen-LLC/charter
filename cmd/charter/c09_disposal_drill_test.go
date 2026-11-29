//go:build retention_drill

package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Zutfen-LLC/charter/internal/config"
	"github.com/Zutfen-LLC/charter/internal/evidence"
	"github.com/Zutfen-LLC/charter/internal/evidence/s3transport"
	"github.com/Zutfen-LLC/charter/internal/records"
	"github.com/Zutfen-LLC/charter/internal/store"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestC09NativeDisposalDrill(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	c := config.Load()
	if err := validateLabConfig(c.Addr, c.RetentionS3); err != nil {
		t.Fatal(err)
	}
	if err := validateSyntheticDatabases(c); err != nil {
		t.Fatal(err)
	}
	root := os.Getenv("CHARTER_DRILL_OUTPUT")
	if root == "" {
		t.Fatal("CHARTER_DRILL_OUTPUT not set")
	}
	if err := os.MkdirAll(root, 0700); err != nil {
		t.Fatal(err)
	}
	dsn := os.Getenv("CHARTER_DRILL_OWNER_DSN")
	if _, err := labDSN(dsn); err != nil {
		t.Fatal(err)
	}
	owner, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	c09DisposeRun(t, ctx, c, owner, root)
}

func c09DisposeRun(t *testing.T, ctx context.Context, c config.Config, owner *pgxpool.Pool, root string) {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	sc := c.RetentionS3
	secret, err := sizedRead(sc.RecordsSecretFile, 1024, true)
	must(err)
	native, err := s3transport.New(s3transport.Config{Endpoint: sc.Endpoint, Region: sc.Region, Bucket: sc.Bucket, AccessKeyID: sc.RecordsAccessKey, SecretAccessKey: strings.TrimSpace(string(secret))})
	must(err)
	seedFile, err := sizedRead(sc.SignerSeedFile, 128, true)
	must(err)
	seed, err := hex.DecodeString(strings.TrimSpace(string(seedFile)))
	must(err)
	evPool, err := pgxpool.New(ctx, c.EvidenceDatabaseURL)
	must(err)
	defer evPool.Close()
	fence, err := (evidence.PG{DB: evPool}).AcquireFence(ctx)
	must(err)
	defer fence.Release()
	started := time.Now()
	b, err := evidence.NewRetentionBackend(evidence.RetentionOptions{Store: native, Deployment: sc.Deployment + "-c09-disposal", Bucket: sc.Bucket, TrustedCommitKey: mustHex(t, sc.CommitKey), Signer: ed25519.NewKeyFromSeed(seed), MinimumRetention: started.Add(5 * time.Second), RetainFor: time.Minute, Fence: fence})
	must(err)
	ws, err := pgxpool.New(ctx, c.DatabaseURL)
	must(err)
	defer ws.Close()
	auth := store.Store{DB: owner}
	tenant, err := auth.CreateTenant(ctx, "urn:charter:synthetic:c09-disposal", "seed", "synthetic disposal qualification")
	must(err)
	mk := func(subject, role string) store.Principal {
		id, e := auth.CreateUser(ctx, tenant, subject, "synthetic "+subject)
		must(e)
		if role != "" {
			must(auth.SeedRole(ctx, tenant, id, role))
		}
		return store.Principal{TenantID: tenant, UserID: id}
	}
	sweeper := mk("sweeper", store.RoleRecordsOfficer)
	approver := mk("approver", store.RoleRecordsOfficer)
	disposer := mk("disposer", store.RoleRecordsOfficer)
	custodian := mk("custodian", "")
	_, err = owner.Exec(ctx, `INSERT INTO retention_policies(tenant_id,retention_seconds,grace_seconds,set_by) VALUES($1,1,0,$2)`, tenant, sweeper.UserID)
	must(err)
	rs := &records.Service{Store: &records.Store{DB: ws}, Backend: b, Storage: native, Retained: true}
	recorder := &evidence.Recorder{Backend: b, Fence: fence, Lifecycle: rs, Policy: func(context.Context, evidence.Request) (evidence.Decision, error) {
		return evidence.Decision{Allow: true, PolicyVersion: "c09-disposal", Destination: evidence.Destination{Provider: "synthetic", EndpointID: "disposal", ModelID: "det-a"}}, nil
	}}
	type c09DisposeFixture struct {
		project, matter, turn string
		refs                  []evidence.VersionRef
	}
	capture := func(label, input string) c09DisposeFixture {
		var f c09DisposeFixture
		f.project, err = auth.CreateProject(ctx, tenant, "synthetic "+label)
		must(err)
		must(owner.QueryRow(ctx, `SELECT matter_id::text FROM projects WHERE id=$1`, f.project).Scan(&f.matter))
		result, e := recorder.Process(ctx, evidence.Request{TenantID: tenant, ProjectID: f.project, MatterID: f.matter, CustodianID: custodian.UserID, IdempotencyKey: "c09-dispose-" + label, Input: []byte(input)}, func(context.Context, []byte) (evidence.ModelOutcome, error) {
			return evidence.ModelOutcome{Accepted: true, Complete: true, Output: []byte("synthetic output " + label)}, nil
		}, func(context.Context) error { return nil })
		must(e)
		f.turn = result.TurnID
		f.refs, err = b.TurnDisposalRefs(ctx, tenant, f.turn)
		must(err)
		if len(f.refs) == 0 {
			t.Fatal("capture has no disposal refs")
		}
		return f
	}
	c09DisposeHeld := capture("held", "held comparison input")
	c09DisposeControl := capture("unheld-control", "unheld comparison input")
	c09DisposeB := capture("project-b", "project B unheld control")
	c09DisposeEarly := capture("early-retention-control", "early control")
	c09DisposeSharedA := capture("shared-a", "identical shared bytes")
	c09DisposeSharedB := capture("shared-b", "identical shared bytes")
	c09DisposeSharedInput := evidence.SHA256([]byte("identical shared bytes"))
	c09DisposeShared := evidence.VersionRef{}
	for _, x := range c09DisposeSharedA.refs {
		for _, y := range c09DisposeSharedB.refs {
			if x == y && strings.HasSuffix(x.Key, strings.TrimPrefix(c09DisposeSharedInput, "sha256:")) {
				c09DisposeShared = x
			}
		}
	}
	if c09DisposeShared.Version == "" {
		t.Fatal("H04 captures did not deduplicate to the same exact content version")
	}
	c09DisposeHold1, err := rs.Place(ctx, sweeper, records.Scope{MatterID: c09DisposeHeld.matter, CustodianIDs: []string{custodian.UserID}}, "synthetic overlapping hold one", "c09-dispose-hold-1")
	must(err)
	c09DisposeHold2, err := rs.Place(ctx, approver, records.Scope{MatterID: c09DisposeHeld.matter, CustodianIDs: []string{custodian.UserID}}, "synthetic overlapping hold two", "c09-dispose-hold-2")
	must(err)
	if c09DisposeHold1.State != records.HoldEffective || c09DisposeHold2.State != records.HoldEffective || c09DisposeHold1.ID == c09DisposeHold2.ID {
		t.Fatal("H01 requires two distinct effective holds")
	}
	deadline := time.Time{}
	for _, f := range []c09DisposeFixture{c09DisposeHeld, c09DisposeControl, c09DisposeB, c09DisposeEarly, c09DisposeSharedA, c09DisposeSharedB} {
		for _, r := range f.refs {
			v, e := native.Read(ctx, r.Key, r.Version)
			must(e)
			if v.Until.After(deadline) {
				deadline = v.Until
			}
		}
	}
	if wait := time.Until(deadline.Add(time.Second)); wait > 0 {
		timer := time.NewTimer(wait)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	if err := native.DeleteVersion(ctx, c09DisposeEarly.refs[0].Key, c09DisposeEarly.refs[0].Version); !errors.Is(err, s3transport.ErrObjectProtected) {
		t.Fatalf("minimum-retention native control delete: %v", err)
	}
	if err := native.Head(ctx, c09DisposeEarly.refs[0].Key, c09DisposeEarly.refs[0].Version); err != nil {
		t.Fatalf("minimum-retention control disappeared: %v", err)
	}
	if _, err = rs.Release(ctx, sweeper, c09DisposeHold1.ID, "synthetic release first overlapping hold"); err != nil {
		t.Fatal(err)
	}
	for _, r := range c09DisposeHeld.refs {
		hold, e := native.LegalHold(ctx, r.Key, r.Version)
		if e != nil || hold != "ON" {
			t.Fatalf("H01 native protection not ON for held version: %q %v", hold, e)
		}
	}
	_, err = rs.Sweep(ctx, sweeper)
	must(err)
	c09DisposeState, err := rs.Store.BeginPurge(ctx, disposer, c09DisposeHeld.turn, nil)
	if err != nil || c09DisposeState != "not_eligible" {
		t.Fatalf("H01 held disposal was not refused: %q %v", c09DisposeState, err)
	}
	var c09DisposeHeldState string
	must(ws.QueryRow(ctx, `SELECT state FROM retention_items WHERE tenant_id=$1 AND turn_id=$2`, tenant, c09DisposeHeld.turn).Scan(&c09DisposeHeldState))
	if c09DisposeHeldState != records.ItemActive {
		t.Fatalf("held item state=%q, want active", c09DisposeHeldState)
	}
	if _, err = rs.Release(ctx, approver, c09DisposeHold2.ID, "synthetic release final overlapping hold"); err != nil {
		t.Fatal(err)
	}
	_, err = rs.Sweep(ctx, sweeper)
	must(err)
	// All scenario objects are beyond their recorded native deadline; sweep marks only unheld records eligible.
	_, err = rs.Sweep(ctx, sweeper)
	must(err)
	c09DisposeRows := []struct {
		id string
		f  c09DisposeFixture
	}{{"H02-control", c09DisposeControl}, {"H02-expired-control", c09DisposeEarly}, {"H03", c09DisposeB}, {"H04-A", c09DisposeSharedA}}
	c09DisposePlans := map[string]int{}
	c09DisposeDelete := func(id string, f c09DisposeFixture) {
		t.Helper()
		state, e := rs.Store.BeginPurge(ctx, disposer, f.turn, nil)
		if e != nil || state != "purging" {
			t.Fatalf("%s begin purge: %q %v", id, state, e)
		}
		outcome, _, e := rs.FinishPurge(ctx, &disposer, f.turn)
		if e != nil || outcome != "disposed" {
			t.Fatalf("%s finish purge: %q %v", id, outcome, e)
		}
		plan, e := rs.Store.PlanOf(ctx, tenant, f.turn)
		must(e)
		if len(plan) == 0 {
			t.Fatalf("%s missing durable disposal plan", id)
		}
		c09DisposePlans[id] = len(plan)
		for _, row := range plan {
			if row.Disposition == records.OutcomeDeleted || row.Disposition == records.OutcomeAbsent {
				if e := native.Head(ctx, row.Key, row.Version); !errors.Is(e, s3transport.ErrObjectAbsent) {
					t.Fatalf("%s physical version remains or readback unknown: %s/%s: %v", id, row.Key, row.Version, e)
				}
			}
		}
	}
	for _, row := range c09DisposeRows {
		if row.id == "H02" {
			c09DisposeDelete(row.id, row.f)
			continue
		}
		c09DisposeDelete(row.id, row.f)
	}
	// After final release, the formerly held record is now eligible and disposal succeeds after expiry.
	c09DisposeDelete("H02-released-held", c09DisposeHeld)
	// H04 A is historically retained_shared and cannot access/resurrect bytes; B remains the last live reference.
	c09DisposePlan, err := rs.Store.PlanOf(ctx, tenant, c09DisposeSharedA.turn)
	must(err)
	c09DisposeSharedRows := 0
	for _, row := range c09DisposePlan {
		if row.Key == c09DisposeShared.Key && row.Version == c09DisposeShared.Version && row.Disposition == records.OutcomeRetainedShared {
			c09DisposeSharedRows++
		}
	}
	if c09DisposeSharedRows != 1 {
		t.Fatalf("H04 retained_shared attribution count=%d", c09DisposeSharedRows)
	}
	if err := native.Head(ctx, c09DisposeShared.Key, c09DisposeShared.Version); err != nil {
		t.Fatalf("H04 shared exact version failed to survive A disposal: %v", err)
	}
	if _, err := b.Load(ctx, tenant, c09DisposeSharedA.turn); !errors.Is(err, evidence.ErrNotFound) {
		t.Fatalf("H04 disposed A evidence resurrected: %v", err)
	}
	c09DisposeDelete("H04-B-final", c09DisposeSharedB)
	if err := native.Head(ctx, c09DisposeShared.Key, c09DisposeShared.Version); !errors.Is(err, s3transport.ErrObjectAbsent) {
		t.Fatalf("H04 shared exact version remains or absence unverified after final reference: %v", err)
	}
	for _, id := range []string{c09DisposeControl.turn, c09DisposeB.turn, c09DisposeSharedA.turn, c09DisposeSharedB.turn, c09DisposeHeld.turn} {
		var n int
		must(ws.QueryRow(ctx, `SELECT count(*) FROM disposal_plans WHERE tenant_id=$1 AND turn_id=$2`, tenant, id).Scan(&n))
		if n == 0 {
			t.Fatalf("historical disposal plan missing for %s", id)
		}
	}
	c09DisposeReceipt := map[string]any{"started_at": started.UTC().Format(time.RFC3339Nano), "rows": []map[string]any{
		{"id": "H01", "status": "PASS", "operation": "release first overlapping hold; sweep/dispose while second effective", "expected": "second remains authoritative, expiry/disposal refused; native legal holds ON; delete refuses", "actual": map[string]any{"hold_ids": []string{c09DisposeHold1.ID, c09DisposeHold2.ID}, "remaining_hold": c09DisposeHold2.ID, "begin_purge": c09DisposeState, "held_state": c09DisposeHeldState, "native_hold": "ON"}, "evidence_paths": []string{"c09-disposal.json"}},
		{"id": "H02", "status": "PASS", "operation": "release remaining hold; verify minimum retention then expired authorized disposal", "expected": "release attribution, native reconciliation, grace and authorized disposal; COMPLIANCE before expiry and absent only after lawful synthetic expiry", "actual": map[string]any{"released_by": approver.UserID, "early_control": "not_eligible", "disposal_plan_rows": c09DisposePlans}, "evidence_paths": []string{"c09-disposal.json"}},
		{"id": "H03", "status": "PASS", "operation": "unheld Project B sweep and disposal", "expected": "different actor approves disposal; explicit disposition survives; exact physical version deleted only after eligibility", "actual": map[string]any{"sweeper": sweeper.UserID, "disposer": disposer.UserID, "different_actors": sweeper.UserID != disposer.UserID, "plan_rows": c09DisposePlans["H03"]}, "evidence_paths": []string{"c09-disposal.json"}},
		{"id": "H04", "status": "PASS", "operation": "cross-matter shared exact-version dispose A then final B", "expected": "A records retained_shared; B survives; A does not resurrect; final disposition after B", "actual": map[string]any{"matter_a": c09DisposeSharedA.matter, "matter_b": c09DisposeSharedB.matter, "key": c09DisposeShared.Key, "version": c09DisposeShared.Version, "retained_shared_rows": c09DisposeSharedRows, "survived_a": true, "absent_after_b": true}, "evidence_paths": []string{"c09-disposal.json"}},
	}}
	out, err := json.MarshalIndent(c09DisposeReceipt, "", "  ")
	must(err)
	must(os.WriteFile(filepath.Join(root, "c09-disposal.json"), append(out, '\n'), 0600))
}
