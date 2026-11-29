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
	"github.com/Zutfen-LLC/charter/internal/exportbundle"
	"github.com/Zutfen-LLC/charter/internal/records"
	"github.com/Zutfen-LLC/charter/internal/server"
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
	recordRefusal := func(id string, ref evidence.VersionRef, protected s3transport.Version, refusal error) map[string]any {
		t.Helper()
		if !errors.Is(refusal, s3transport.ErrObjectProtected) {
			t.Fatalf("%s exact-version delete was not refused as protected: %v", id, refusal)
		}
		status, code, ok := s3transport.RefusalDetail(refusal)
		if !ok || status != 403 || code == "" {
			t.Fatalf("%s refusal detail=(%d, %q, %t), want raw 403 and non-empty service code", id, status, code, ok)
		}
		readback, err := native.Read(ctx, ref.Key, ref.Version)
		must(err)
		if readback.ID != ref.Version || readback.Mode != protected.Mode || !readback.Until.Equal(protected.Until) || evidence.SHA256(readback.Data) != evidence.SHA256(protected.Data) {
			t.Fatalf("%s protected exact-version readback changed: id=%q mode=%q until=%s digest=%s", id, readback.ID, readback.Mode, readback.Until, evidence.SHA256(readback.Data))
		}

		// A short-lived, otherwise identical object supplies an eligible exact-
		// version control using this same native client and credential.
		controlKey := "c09-disposal-controls/" + id + ".bin"
		controlData := []byte("eligible delete control " + id)
		controlUntil := time.Now().Add(3 * time.Second)
		controlVersion, err := native.Create(ctx, controlKey, controlData, controlUntil)
		must(err)
		control, err := native.Read(ctx, controlKey, controlVersion)
		must(err)
		if control.ID != controlVersion || control.Mode != "COMPLIANCE" || !control.Until.After(time.Now()) {
			t.Fatalf("%s differential control is not a retained exact version before expiry: %+v", id, control)
		}
		if wait := time.Until(control.Until.Add(100 * time.Millisecond)); wait > 0 {
			timer := time.NewTimer(wait)
			defer timer.Stop()
			select {
			case <-timer.C:
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
		}
		if err := native.DeleteVersion(ctx, controlKey, controlVersion); err != nil {
			t.Fatalf("%s eligible exact-version control delete failed: %v", id, err)
		}
		if err := native.Head(ctx, controlKey, controlVersion); !errors.Is(err, s3transport.ErrObjectAbsent) {
			t.Fatalf("%s eligible control exact-version Head not absent after delete: %v", id, err)
		}
		if _, err := native.Read(ctx, controlKey, controlVersion); !errors.Is(err, s3transport.ErrObjectAbsent) {
			t.Fatalf("%s eligible control exact-version Read not absent after delete: %v", id, err)
		}
		return map[string]any{
			"version_id": ref.Version, "retain_until": protected.Until.UTC().Format(time.RFC3339Nano), "mode": protected.Mode,
			"refusal_status": status, "service_code": code,
			"code_alone_is_specific": false, "differential_control_is_proof": true,
			"protected_read_status": 200, "protected_read_digest": evidence.SHA256(readback.Data), "protected_readback_intact": true,
			"eligible_delete_control": map[string]any{"status": "deleted", "version_id": controlVersion, "key": controlKey, "exact_version_head_absent": true, "exact_version_read_absent": true},
		}
	}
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
	reviewer := mk("reviewer", store.RoleExportReviewer)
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
	// H02 physical: native COMPLIANCE before expiry. The readback above
	// proves every exact version, including the unheld early control's
	// admission marker, is still inside its recorded retention window; a
	// direct native delete of that version must be refused and the version
	// must remain. This control has to run BEFORE the deadline wait: after
	// it, base retention has lawfully expired and storage no longer refuses
	// (iteration 13 failed exactly there, with the version deleted).
	c09DisposePreExpiry := make([]map[string]string, 0, len(c09DisposeEarly.refs))
	for _, r := range c09DisposeEarly.refs {
		v, e := native.Read(ctx, r.Key, r.Version)
		must(e)
		if !v.Until.After(time.Now()) {
			t.Fatalf("H02 pre-expiry control %s/%s is already past retention %s", r.Key, r.Version, v.Until)
		}
		c09DisposePreExpiry = append(c09DisposePreExpiry, map[string]string{"key": r.Key, "version": r.Version, "retain_until": v.Until.UTC().Format(time.RFC3339Nano)})
	}
	c09DisposeEarlyRef := c09DisposeEarly.refs[0]
	c09DisposePreExpiryProtected, err := native.Read(ctx, c09DisposeEarlyRef.Key, c09DisposeEarlyRef.Version)
	must(err)
	err = native.DeleteVersion(ctx, c09DisposeEarlyRef.Key, c09DisposeEarlyRef.Version)
	if !errors.Is(err, s3transport.ErrObjectProtected) {
		t.Fatalf("H02 native delete before retention expiry was not refused: %v", err)
	}
	c09DisposePreExpiryRefusal := recordRefusal("H02-pre-expiry", c09DisposeEarlyRef, c09DisposePreExpiryProtected, err)
	if err := native.Head(ctx, c09DisposeEarlyRef.Key, c09DisposeEarlyRef.Version); err != nil {
		t.Fatalf("H02 pre-expiry control disappeared after refused delete: %v", err)
	}
	// Wait until every recorded native deadline has lawfully passed.
	if wait := time.Until(deadline.Add(time.Second)); wait > 0 {
		timer := time.NewTimer(wait)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	c09DisposeFirstRelease, err := rs.Release(ctx, sweeper, c09DisposeHold1.ID, "synthetic release first overlapping hold")
	if err != nil {
		t.Fatal(err)
	}
	c09DisposeHeldNativeHolds := make([]map[string]any, 0, len(c09DisposeHeld.refs))
	c09DisposeHeldDeleteRefusals := make([]map[string]any, 0, len(c09DisposeHeld.refs))
	for _, r := range c09DisposeHeld.refs {
		hold, e := native.LegalHold(ctx, r.Key, r.Version)
		if e != nil || hold != "ON" {
			t.Fatalf("H01 native protection not ON for held version: %q %v", hold, e)
		}
		// Base retention for this version has expired; only the remaining
		// legal hold protects it, and a direct native delete must refuse.
		protected, e := native.Read(ctx, r.Key, r.Version)
		must(e)
		err = native.DeleteVersion(ctx, r.Key, r.Version)
		if !errors.Is(err, s3transport.ErrObjectProtected) {
			t.Fatalf("H01 native delete of held version %s/%s after base-retention expiry was not refused: %v", r.Key, r.Version, err)
		}
		c09DisposeHeldDeleteRefusals = append(c09DisposeHeldDeleteRefusals, recordRefusal("H01-held-"+time.Now().UTC().Format("150405.000000000"), r, protected, err))
		if e := native.Head(ctx, r.Key, r.Version); e != nil {
			t.Fatalf("H01 held version missing after refused delete: %v", e)
		}
		c09DisposeHeldNativeHolds = append(c09DisposeHeldNativeHolds, map[string]any{"key": r.Key, "version": r.Version, "legal_hold": hold, "delete": "refused"})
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
	// H01 durable/disclosure: while the remaining hold is authoritative the
	// held evidence stays exportable, and only the bound reviewer receives
	// the package. Request, approval and retrieval are three distinct
	// principals; the requester and the custodian must be refused.
	ex := &server.RetainedExports{Records: rs, Backend: b}
	c09DisposeExport, err := ex.Request(ctx, sweeper, records.NewExportRequest{RequestID: "c09-dispose-held-export", Intent: records.ExportIntent{ProjectID: c09DisposeHeld.project, MatterID: c09DisposeHeld.matter, CustodianIDs: []string{custodian.UserID}, WindowStart: started.UTC().Add(-time.Second), WindowEnd: time.Now().UTC(), Reason: "synthetic H01 held-evidence export"}})
	must(err)
	_, err = ex.Approve(ctx, reviewer, c09DisposeExport.ID, c09DisposeExport.SnapshotDigest)
	must(err)
	_, err = ex.Generate(ctx, sweeper, c09DisposeExport.ID)
	must(err)
	c09DisposeDenied := make([]string, 0, 2)
	for _, p := range []store.Principal{sweeper, custodian} {
		if delivery, e := ex.Retrieve(ctx, p, c09DisposeExport.ID); e == nil || len(delivery.DirectoryJSON) != 0 {
			t.Fatalf("H01 package delivered to non-bound principal %s (%d bytes, err=%v)", p.UserID, len(delivery.DirectoryJSON), e)
		}
		c09DisposeDenied = append(c09DisposeDenied, p.UserID)
	}
	c09DisposePackage, err := ex.Retrieve(ctx, reviewer, c09DisposeExport.ID)
	must(err)
	var c09DisposeFiles map[string][]byte
	if err := json.Unmarshal(c09DisposePackage.DirectoryJSON, &c09DisposeFiles); err != nil {
		t.Fatal(err)
	}
	c09DisposeVerified, err := exportbundle.VerifyMembers(c09DisposeFiles, evidence.RetentionProfile, c09DisposePackage.ManifestDigest)
	must(err)
	if c09DisposeVerified.Status != exportbundle.Complete || c09DisposeVerified.Turns != 1 || len(c09DisposeFiles["events/"+c09DisposeHeld.turn+".jsonl"]) == 0 {
		t.Fatalf("H01 held-evidence package is not the complete held turn: %+v", c09DisposeVerified)
	}
	_ = ex.Cancel(ctx, sweeper, c09DisposeExport.ID)
	// H02: release the remaining hold; the returned record carries the release attribution.
	c09DisposeFinalRelease, err := rs.Release(ctx, approver, c09DisposeHold2.ID, "synthetic release final overlapping hold")
	if err != nil {
		t.Fatal(err)
	}
	if c09DisposeFinalRelease.State != records.HoldReleased || c09DisposeFinalRelease.ReleasedBy == nil || *c09DisposeFinalRelease.ReleasedBy != approver.UserID || c09DisposeFinalRelease.ReleaseEpoch == nil {
		t.Fatalf("H02 release attribution missing: %+v", c09DisposeFinalRelease)
	}
	// Native reconciliation: with no effective hold remaining, every exact
	// version's legal hold is cleared; the versions themselves survive
	// until an authorized disposal.
	c09DisposeCleared := 0
	for _, r := range c09DisposeHeld.refs {
		hold, e := native.LegalHold(ctx, r.Key, r.Version)
		if e != nil || hold != "OFF" {
			t.Fatalf("H02 legal hold not reconciled after final release: %q %v", hold, e)
		}
		if e := native.Head(ctx, r.Key, r.Version); e != nil {
			t.Fatalf("H02 held version missing after final release: %v", e)
		}
		c09DisposeCleared++
	}
	_, err = rs.Sweep(ctx, sweeper)
	must(err)
	// Grace is zero for this synthetic tenant: the sweep marks the now
	// unheld, expired record eligible for authorized disposal.
	var c09DisposeHeldEligible string
	must(ws.QueryRow(ctx, `SELECT state FROM retention_items WHERE tenant_id=$1 AND turn_id=$2`, tenant, c09DisposeHeld.turn).Scan(&c09DisposeHeldEligible))
	if c09DisposeHeldEligible != records.ItemDisposalPending {
		t.Fatalf("released held item state=%q after sweep, want disposal_pending", c09DisposeHeldEligible)
	}
	// A repeated sweep changes nothing further.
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
		{"id": "H01", "status": "PASS", "operation": "release first overlapping hold; sweep/dispose while second effective", "expected": "second remains authoritative, expiry/disposal refused; native legal holds ON; delete refuses; evidence exportable; only bound reviewer export", "actual": map[string]any{"hold_ids": []string{c09DisposeHold1.ID, c09DisposeHold2.ID}, "hold_epochs": []int64{c09DisposeHold1.Epoch, c09DisposeHold2.Epoch}, "released_hold": c09DisposeHold1.ID, "released_by": c09DisposeFirstRelease.ReleasedBy, "remaining_hold": c09DisposeHold2.ID, "native_holds": c09DisposeHeldNativeHolds, "native_delete_refusals": c09DisposeHeldDeleteRefusals, "begin_purge": c09DisposeState, "held_state": c09DisposeHeldState, "export": map[string]any{"id": c09DisposeExport.ID, "snapshot_digest": c09DisposeExport.SnapshotDigest, "manifest_digest": c09DisposePackage.ManifestDigest, "package_bytes": len(c09DisposePackage.DirectoryJSON), "verified_status": string(c09DisposeVerified.Status), "delivered_to": reviewer.UserID, "denied_to": c09DisposeDenied}}, "evidence_paths": []string{"c09-disposal.json"}},
		{"id": "H02", "status": "PASS", "operation": "release remaining hold; verify COMPLIANCE before expiry then expired authorized disposal", "expected": "release attribution, native reconciliation, grace and authorized disposal; COMPLIANCE before expiry and absent only after lawful synthetic expiry", "actual": map[string]any{"pre_expiry": c09DisposePreExpiry, "pre_expiry_delete_refusal": c09DisposePreExpiryRefusal, "refusal_code_is_not_specific": true, "differential_control_proves_retention_refusal": true, "released_hold": c09DisposeFinalRelease.ID, "released_by": c09DisposeFinalRelease.ReleasedBy, "release_reason": c09DisposeFinalRelease.ReleaseReason, "release_epoch": c09DisposeFinalRelease.ReleaseEpoch, "hold_state": c09DisposeFinalRelease.State, "native_holds_cleared": c09DisposeCleared, "eligible_state": c09DisposeHeldEligible, "disposal_plan_rows": c09DisposePlans}, "evidence_paths": []string{"c09-disposal.json"}},
		{"id": "H03", "status": "PASS", "operation": "unheld Project B sweep and disposal", "expected": "different actor approves disposal; explicit disposition survives; exact physical version deleted only after eligibility", "actual": map[string]any{"sweeper": sweeper.UserID, "disposer": disposer.UserID, "different_actors": sweeper.UserID != disposer.UserID, "plan_rows": c09DisposePlans["H03"]}, "evidence_paths": []string{"c09-disposal.json"}},
		{"id": "H04", "status": "PASS", "operation": "cross-matter shared exact-version dispose A then final B", "expected": "A records retained_shared; B survives; A does not resurrect; final disposition after B", "actual": map[string]any{"matter_a": c09DisposeSharedA.matter, "matter_b": c09DisposeSharedB.matter, "key": c09DisposeShared.Key, "version": c09DisposeShared.Version, "retained_shared_rows": c09DisposeSharedRows, "survived_a": true, "absent_after_b": true}, "evidence_paths": []string{"c09-disposal.json"}},
	}}
	binding, err := c09ReceiptBinding(root)
	must(err)
	c09DisposeReceipt["binding"] = binding
	out, err := json.MarshalIndent(c09DisposeReceipt, "", "  ")
	must(err)
	must(os.WriteFile(filepath.Join(root, "c09-disposal.json"), append(out, '\n'), 0600))
}
