//go:build retention_drill

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Zutfen-LLC/charter/internal/config"
	"github.com/Zutfen-LLC/charter/internal/evidence"
	"github.com/Zutfen-LLC/charter/internal/evidence/s3transport"
	"github.com/Zutfen-LLC/charter/internal/exportbundle"
	"github.com/Zutfen-LLC/charter/internal/records"
	"github.com/Zutfen-LLC/charter/internal/server"
	"github.com/Zutfen-LLC/charter/internal/store"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestC09NativeConcurrencyDrill(t *testing.T) {
	if os.Getenv("C09_P05_CHILD") != "" {
		c09P05Child(t)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Minute)
	defer cancel()
	c := config.Load()
	if err := validateLabConfig(c.Addr, c.RetentionS3); err != nil {
		t.Fatal(err)
	}
	if err := validateSyntheticDatabases(c); err != nil {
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
	root := os.Getenv("CHARTER_DRILL_OUTPUT")
	if root == "" {
		t.Fatal("CHARTER_DRILL_OUTPUT not set")
	}
	if err := os.MkdirAll(root, 0700); err != nil {
		t.Fatal(err)
	}
	results := runC09NativeConcurrency(t, ctx, c, owner, root)
	if err := c09RaceWriteReceipts(root, results); err != nil {
		t.Fatalf("write C09 race receipts: %v", err)
	}
}

func c09RaceWriteReceipts(root string, results map[string]map[string]any) error {
	type row struct {
		ID        string            `json:"id"`
		Status    string            `json:"status"`
		Operation string            `json:"operation"`
		Expected  map[string]string `json:"expected"`
		Actual    any               `json:"actual"`
		Evidence  []string          `json:"evidence"`
	}
	defs := []struct{ id, operation, durable, physical, disclosure string }{
		{"P01", "Hold placement races expiry", "Only forced winner commits under valid epoch", "Readback agrees with winning authoritative protection", "None"},
		{"P02", "Hold placement races conditional disposal", "No delete across acknowledged hold boundary", "Exact versions obey actual protection state", "None"},
		{"P03", "Hold release races capture", "No uncontrolled protection gap", "New versions have valid epoch protection/retention", "Only governed work if applicable"},
		{"P04", "Overlap hold release race", "Other effective hold remains authoritative until lawful final release", "Exact versions preserve required lock state", "None"},
		{"P05", "Interrupt partial disposal", "No false completion; normal reconciliation or explicit historical gap", "Already removed/retained exact versions distinguished", "None"},
		{"E01", "Hold scope changes racing export approval", "No stale/unbound approval or delivery", "No stale deliverable bytes", "None on denied path"},
		{"E02", "Hold release during generation", "No package exposed under no-longer-authoritative scope", "No stale deliverable package", "None on denied path"},
		{"E03", "Revocation before publication", "Publication rejects lost authority", "No unauthorized deliverable object", "None on denied path"},
		{"E04", "Revocation before retrieval", "No response bytes or protected metadata to revoked reviewer", "Existing package not newly disclosed", "None on denied path"},
		{"E05", "Interrupted generation", "Cannot be delivered until complete current authorized attempt", "No partial package becomes accessible", "None on denied path"},
		{"E06", "Failed publication audit", "No deliverable package without required custody event", "No unauthorized retrievable bytes", "None on denied path"},
		{"E07", "Stale generation worker", "Old attempt cannot win or publish", "Only current complete version deliverable", "No stale bytes"},
		{"E08", "Expired and cancelled retrieval", "Neither state permits delivery", "No additional physical claim", "No bytes or metadata"},
	}
	rows := make([]row, 0, len(defs))
	for _, d := range defs {
		status := "UNEXERCISED"
		var actual any = "Not established: required C09 row-specific assertions have not run in the isolated lab."
		if got, ok := results[d.id]; ok {
			status = "PASS"
			if declared, ok := got["status"].(string); ok && declared != "" {
				status = declared
			}
			actual = got
		}
		rows = append(rows, row{ID: d.id, Status: status, Operation: d.operation,
			Expected: map[string]string{"durable": d.durable, "physical": d.physical, "disclosure": d.disclosure},
			Actual:   actual, Evidence: []string{"c09-races.json", "guest drill log"}})
	}
	binding, err := c09ReceiptBinding(root)
	if err != nil {
		return err
	}
	b, err := json.MarshalIndent(map[string]any{"binding": binding, "rows": rows}, "", "  ")
	if err != nil {
		return err
	}
	tmp := filepath.Join(root, "c09-races.json.tmp")
	if err := os.WriteFile(tmp, append(b, '\n'), 0600); err != nil {
		return err
	}
	if err := os.Rename(tmp, filepath.Join(root, "c09-races.json")); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

type c09RaceFixture struct {
	project, matter, turn string
	refs                  []evidence.VersionRef
	input                 string
}

type c09RaceHarness struct {
	ctx                                      context.Context
	owner                                    *pgxpool.Pool
	auth                                     store.Store
	rs                                       *records.Service
	ex                                       *server.RetainedExports
	requester, disposer, reviewer, custodian store.Principal
	started                                  time.Time
	capture                                  func(string, string, ...string) c09RaceFixture
	place                                    func(c09RaceFixture, string) *records.Hold
}

func runC09NativeConcurrency(t *testing.T, ctx context.Context, c config.Config, owner *pgxpool.Pool, root string) map[string]map[string]any {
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
	b, err := evidence.NewRetentionBackend(evidence.RetentionOptions{Store: native, Deployment: sc.Deployment + "-c09-race", Bucket: sc.Bucket, TrustedCommitKey: mustHex(t, sc.CommitKey), Signer: ed25519.NewKeyFromSeed(seed), MinimumRetention: started.Add(5 * time.Second), RetainFor: time.Minute, Fence: fence})
	must(err)
	ws, err := pgxpool.New(ctx, c.DatabaseURL)
	must(err)
	defer ws.Close()
	auth := store.Store{DB: owner}
	tenant, err := auth.CreateTenant(ctx, "urn:charter:synthetic:c09-race", "seed", "synthetic C08 concurrency qualification")
	must(err)
	mkUser := func(subject, role string) store.Principal {
		id, e := auth.CreateUser(ctx, tenant, subject, "synthetic "+subject)
		must(e)
		if role != "" {
			must(auth.SeedRole(ctx, tenant, id, role))
		}
		return store.Principal{TenantID: tenant, UserID: id}
	}
	requester, disposer := mkUser("requester", store.RoleRecordsOfficer), mkUser("disposer", store.RoleRecordsOfficer)
	reviewer, custodian := mkUser("reviewer", store.RoleExportReviewer), mkUser("custodian", "")
	admin := mkUser("c09-admin", store.RoleTenantAdmin)
	_, err = owner.Exec(ctx, `INSERT INTO retention_policies(tenant_id,retention_seconds,grace_seconds,set_by) VALUES($1,1,0,$2)`, tenant, requester.UserID)
	must(err)
	rs := &records.Service{Store: &records.Store{DB: ws}, Backend: b, Storage: native, Retained: true}
	recorder := &evidence.Recorder{Backend: b, Fence: fence, Lifecycle: rs, Policy: func(context.Context, evidence.Request) (evidence.Decision, error) {
		return evidence.Decision{Allow: true, PolicyVersion: "c09-race", Destination: evidence.Destination{Provider: "synthetic", EndpointID: "concurrency", ModelID: "det-a"}}, nil
	}}
	// The race harness pauses turns inside production barriers; the write
	// window must outlast the deliberate interleave, not the 5s default.
	recorder.EvidenceTimeout = 30 * time.Second
	h := &c09RaceHarness{ctx: ctx, owner: owner, auth: auth, rs: rs, ex: &server.RetainedExports{Records: rs, Backend: b}, requester: requester, disposer: disposer, reviewer: reviewer, custodian: custodian, started: started}
	h.capture = func(label, input string, scope ...string) c09RaceFixture {
		var f c09RaceFixture
		f.input = input
		if len(scope) == 2 {
			f.project, f.matter = scope[0], scope[1]
		} else {
			f.project, err = auth.CreateProject(ctx, tenant, "synthetic concurrency "+label)
			must(err)
			must(owner.QueryRow(ctx, `SELECT matter_id::text FROM projects WHERE id=$1`, f.project).Scan(&f.matter))
		}
		out, e := recorder.Process(ctx, evidence.Request{TenantID: tenant, ProjectID: f.project, MatterID: f.matter, CustodianID: custodian.UserID, IdempotencyKey: "c09-race-" + label, Input: []byte(input)}, func(context.Context, []byte) (evidence.ModelOutcome, error) {
			return evidence.ModelOutcome{Accepted: true, Complete: true, Output: []byte("synthetic result " + label)}, nil
		}, func(context.Context) error { return nil })
		must(e)
		f.turn = out.TurnID
		f.refs, e = b.TurnDisposalRefs(ctx, tenant, f.turn)
		must(e)
		return f
	}
	h.place = func(f c09RaceFixture, key string) *records.Hold {
		hold, e := rs.Place(ctx, requester, records.Scope{MatterID: f.matter, CustodianIDs: []string{custodian.UserID}}, "synthetic concurrency hold", key)
		must(e)
		if hold.State != records.HoldEffective {
			t.Fatalf("hold state %s", hold.State)
		}
		return hold
	}
	fresh := func(label string) c09RaceFixture { return h.capture(label, "content "+label) }
	// waitBlockedOnEpochLock proves lifecycle-lock reach: it returns only once
	// `want` backends wait on a row lock in matter_hold_epochs, the row every
	// hold release, scope change and purge fence takes through lockEpoch.
	// The readback runs on the administrator pool so it cannot starve the
	// racing workers of workspace connections.
	// waitLifecycleBlockChain proves the P04 contenders are queued on the
	// production lifecycle serialization chain by identity, not by counting
	// pattern matches: the release that reached the epoch stage is blocked
	// DIRECTLY on this test transaction's held lifecycle row, and the second
	// release is blocked on that first release's held chain lock (beginTx
	// locks the tenant's row in tenants before every other lock, so the
	// second contender queues there; it has no transaction id yet, so the
	// observation must not require one). Unrelated waiters satisfy neither
	// condition, and both stages are classified from the blocked statements'
	// exact text.
	waitLifecycleBlockChain := func(t *testing.T, txPid int) map[string]any {
		t.Helper()
		stage := func(q string) string {
			switch {
			case strings.Contains(q, "matter_hold_epochs"):
				return "matter_hold_epochs"
			case strings.Contains(q, "tenant_protection"):
				return "tenant_protection"
			case strings.Contains(q, "FROM tenants WHERE id=$1 FOR NO KEY UPDATE"):
				return "tenants"
			default:
				return "other"
			}
		}
		deadline := time.Now().Add(20 * time.Second)
		for {
			var firstN, secondN int
			var firstPid int
			if err := owner.QueryRow(ctx, `SELECT count(*), COALESCE(min(a.pid),0) FROM pg_stat_activity a WHERE a.wait_event_type='Lock' AND pg_blocking_pids(a.pid) @> ARRAY[$1::int]`, txPid).Scan(&firstN, &firstPid); err != nil {
				t.Fatalf("P04 first contender poll: %v", err)
			}
			if firstN == 1 {
				if err := owner.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity a WHERE a.wait_event_type='Lock' AND pg_blocking_pids(a.pid) @> ARRAY[$1::int]`, firstPid).Scan(&secondN); err != nil {
					t.Fatalf("P04 second contender poll: %v", err)
				}
				if secondN == 1 {
					var firstQuery, secondQuery string
					if err := owner.QueryRow(ctx, `SELECT a.query FROM pg_stat_activity a WHERE a.wait_event_type='Lock' AND pg_blocking_pids(a.pid) @> ARRAY[$1::int] LIMIT 1`, txPid).Scan(&firstQuery); err != nil {
						t.Fatalf("P04 first contender statement: %v", err)
					}
					if err := owner.QueryRow(ctx, `SELECT a.query FROM pg_stat_activity a WHERE a.wait_event_type='Lock' AND pg_blocking_pids(a.pid) @> ARRAY[$1::int] LIMIT 1`, firstPid).Scan(&secondQuery); err != nil {
						t.Fatalf("P04 second contender statement: %v", err)
					}
					return map[string]any{
						"test_tx_pid":       txPid,
						"first_pid":         firstPid,
						"first_stage":       stage(firstQuery),
						"second_stage":      stage(secondQuery),
						"first_blocked_by":  "the test transaction's held lifecycle row",
						"second_blocked_by": "the first release's held chain lock",
					}
				}
			}
			if time.Now().After(deadline) {
				t.Fatalf("P04: the lifecycle chain never showed exactly the two contenders (first=%d second=%d, test tx pid %d)", firstN, secondN, txPid)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	// legalHoldState reads back the native legal-hold state of every object
	// version of a fixture ("ON", "OFF" or "" when the version carries no
	// object-lock metadata).
	legalHoldState := func(t *testing.T, refs []evidence.VersionRef) map[string]string {
		t.Helper()
		out := map[string]string{}
		for _, r := range refs {
			if !strings.Contains(r.Key, "/objects/") {
				continue
			}
			state, err := native.LegalHold(ctx, r.Key, r.Version)
			if err != nil {
				t.Fatalf("legal-hold readback %s@%s: %v", r.Key, r.Version, err)
			}
			out[r.Version] = state
		}
		if len(out) == 0 {
			t.Fatal("fixture has no object versions to read back")
		}
		return out
	}
	// exportDenialStatus mirrors server.exportFailure, the handler mapping the
	// HTTP route applies to a refused export operation.
	exportDenialStatus := func(err error) int {
		switch {
		case errors.Is(err, store.ErrNotFound):
			return 404
		case errors.Is(err, store.ErrForbidden):
			return 403
		case errors.Is(err, records.ErrConflict), errors.Is(err, records.ErrExportConflict):
			return 409
		}
		return 500
	}
	// deniedRetrieval mirrors the production HTTP path for a refused
	// retrieval: the delivery must be empty, the handler's status is mapped
	// the same way, and the route wrapper's export.reject audit is written
	// (export_api.go exportRoute/exportFailure). It returns the status.
	deniedRetrieval := func(t *testing.T, actor store.Principal, id string) int {
		t.Helper()
		p, err := h.ex.Retrieve(ctx, actor, id)
		if err == nil || len(p.DirectoryJSON) != 0 || p.ManifestDigest != "" {
			t.Fatalf("refused retrieval delivered bytes (directory=%d digest=%q err=%v)", len(p.DirectoryJSON), p.ManifestDigest, err)
		}
		status := exportDenialStatus(err)
		if e := h.ex.AuditDenial(ctx, actor, "retrieve", id, status); e != nil {
			t.Fatalf("export.reject audit: %v", e)
		}
		return status
	}
	rejectRows := func(t *testing.T, actor, id string) int {
		t.Helper()
		var n int
		if e := ws.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE tenant_id=$1 AND actor_id=$2 AND action='export.reject' AND detail->>'operation'='retrieve' AND detail->>'supplied_export_id'=$3`, tenant, actor, id).Scan(&n); e != nil {
			t.Fatal(e)
		}
		return n
	}
	exportState := func(t *testing.T, id string) (state string, token *string, manifest string, pkgLen int) {
		t.Helper()
		if e := ws.QueryRow(ctx, `SELECT state, attempt_token::text, coalesce(manifest_digest,''), coalesce(octet_length(package_bytes),0) FROM scoped_exports WHERE tenant_id=$1 AND id=$2`, tenant, id).Scan(&state, &token, &manifest, &pkgLen); e != nil {
			t.Fatal(e)
		}
		return state, token, manifest, pkgLen
	}
	request := func(f c09RaceFixture, key string) records.ExportSummary {
		r, e := h.ex.Request(ctx, requester, records.NewExportRequest{RequestID: key, Intent: records.ExportIntent{ProjectID: f.project, MatterID: f.matter, CustodianIDs: []string{custodian.UserID}, WindowStart: started.UTC().Add(-time.Second), WindowEnd: time.Now().UTC(), Reason: "synthetic concurrency qualification"}})
		must(e)
		return r
	}
	approved := func(r records.ExportSummary) { _, e := h.ex.Approve(ctx, reviewer, r.ID, r.SnapshotDigest); must(e) }
	cancelExport := func(id string) { _ = rs.Store.CancelExport(ctx, requester, requester.TenantID, id) }
	assertNoPackage := func(t *testing.T, id string) {
		p, e := h.ex.Retrieve(ctx, reviewer, id)
		if e == nil || len(p.DirectoryJSON) != 0 {
			t.Fatalf("unauthorized package delivered after refusal (%d bytes, err=%v)", len(p.DirectoryJSON), e)
		}
		// The refusal must extend to durable state: no delivery audit may
		// exist, and package bytes must be absent or empty unless the
		// export was legitimately published (state 'ready') before the
		// racing mutation — a published-then-released package is sealed
		// and undeliverable, and only its delivery is forbidden. Callers
		// pass the request key when the request itself was refused (no
		// row exists at all) or the export's UUID afterwards.
		var exportID, state string
		var packageBytes *string
		if err := ws.QueryRow(ctx, `SELECT id::text, state, package_bytes::text FROM scoped_exports WHERE tenant_id=$1 AND (id::text=$2 OR request_key=$2)`, requester.TenantID, id).Scan(&exportID, &state, &packageBytes); err != nil {
			if !errors.Is(err, pgx.ErrNoRows) {
				t.Fatalf("export row readback: %v", err)
			}
			exportID, state, packageBytes = id, "absent", nil
		}
		if state != records.ExportReady && packageBytes != nil && *packageBytes != "" {
			t.Fatalf("refusal left durable package bytes (state=%s)", state)
		}
		var deliveries int
		if err := ws.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE tenant_id=$1 AND action='export.retrieve' AND detail->>'export_id'=$2`, requester.TenantID, exportID).Scan(&deliveries); err != nil {
			t.Fatalf("delivery audit readback: %v", err)
		}
		if deliveries != 0 {
			t.Fatalf("refusal left %d delivery audit rows", deliveries)
		}
		cancelExport(id)
	}
	place := h.place
	// waitBlockedOnExportLock fails the subtest unless a backend of the
	// racing hold mutation is observed waiting on a row lock while running
	// one of the statements its lifecycle transaction executes: beginTx
	// locks the tenant row FOR NO KEY UPDATE before every other lock, so a
	// mutation racing an open export transaction blocks there first (or,
	// when the tenant row is free, on the matter epoch row the export
	// transaction holds). This proves the mutation entered its production
	// transaction and is blocked by the open export transaction's locks:
	// the interleaving is observed, not merely consistent with the
	// outcome; a mutation that never blocks fails the drill.
	waitBlockedOnExportLock := func(t *testing.T) {
		deadline := time.Now().Add(15 * time.Second)
		for {
			var blocked int
			if err := ws.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity WHERE wait_event_type='Lock' AND (query ILIKE '%matter_hold_epochs%' OR query ILIKE '%FROM tenants WHERE id=$1 FOR NO KEY UPDATE%') AND pid <> pg_backend_pid()`).Scan(&blocked); err != nil {
				t.Fatalf("export-lock block observation: %v", err)
			}
			if blocked > 0 {
				return
			}
			if time.Now().After(deadline) {
				t.Fatal("racing mutation never blocked on a row lock held by the open export transaction")
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	// Persist the entire matrix before the first scenario, then refresh it
	// after each disposition. Go's testing package still runs this defer on
	// t.Fatal, so an assertion failure cannot erase earlier evidence. If the
	// guest is externally killed, the latest durable receipt remains useful.
	filter := os.Getenv("C09_DRILL_SUBTEST")
	run := func(name string, fn func(*testing.T)) {
		if filter == "" || strings.Contains(name, filter) {
			t.Run(name, fn)
		}
	}
	results := map[string]map[string]any{}
	for _, id := range []string{"P01", "P02", "P03", "P04", "P05", "E01", "E02", "E03", "E04", "E05", "E06", "E07", "E08"} {
		results[id] = map[string]any{"status": "IN_PROGRESS", "note": "scenario has not recorded a verified disposition"}
	}
	if err := c09RaceWriteReceipts(root, results); err != nil {
		t.Fatalf("initialize C09 race receipts: %v", err)
	}
	defer func() {
		if err := c09RaceWriteReceipts(root, results); err != nil {
			t.Errorf("finalize C09 race receipts: %v", err)
		}
	}()
	record := func(id string, actual map[string]any) {
		results[id] = actual
		if err := c09RaceWriteReceipts(root, results); err != nil {
			t.Errorf("persist %s race receipt: %v", id, err)
		}
	}
	waitPastNativeDeadline := func(t *testing.T, f c09RaceFixture) {
		t.Helper()
		deadline := time.Time{}
		for _, r := range f.refs {
			v, e := native.Read(ctx, r.Key, r.Version)
			if e != nil {
				t.Fatal(e)
			}
			if v.Until.After(deadline) {
				deadline = v.Until
			}
		}
		if wait := time.Until(deadline.Add(500 * time.Millisecond)); wait > 0 {
			timer := time.NewTimer(wait)
			defer timer.Stop()
			select {
			case <-timer.C:
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
		}
	}

	run("CONC-01-placement-vs-snapshot", func(t *testing.T) {
		f := fresh("01")
		entered, release := make(chan struct{}), make(chan struct{})
		rs.Store.Hooks.AtEpochLock = func(stage, _, matter string) {
			if stage == "place" && matter == f.matter {
				close(entered)
				<-release
			}
		}
		defer func() { rs.Store.Hooks.AtEpochLock = nil }()
		placed := make(chan error, 1)
		go func() {
			_, e := rs.Place(ctx, requester, records.Scope{MatterID: f.matter, CustodianIDs: []string{custodian.UserID}}, "synthetic barrier", "c09-race-01-hold")
			placed <- e
		}()
		<-entered
		reqDone := make(chan records.ExportSummary, 1)
		reqErr := make(chan error, 1)
		go func() {
			r, e := h.ex.Request(ctx, requester, records.NewExportRequest{RequestID: "c09-race-01-export", Intent: records.ExportIntent{ProjectID: f.project, MatterID: f.matter, CustodianIDs: []string{custodian.UserID}, WindowStart: started.UTC().Add(-time.Second), WindowEnd: time.Now().UTC(), Reason: "placement boundary"}})
			reqDone <- r
			reqErr <- e
		}()
		close(release)
		if e := <-placed; e != nil {
			t.Fatal(e)
		}
		r := <-reqDone
		e := <-reqErr
		if e == nil {
			var snap records.ExportSnapshot
			if json.Unmarshal(r.Snapshot, &snap) != nil {
				t.Fatal("invalid snapshot")
			}
			if len(snap.HoldIDs) == 0 {
				t.Fatal("snapshot mixed committed placement without hold attribution")
			}
			cancelExport("c09-race-01-export")
		} else {
			assertNoPackage(t, "c09-race-01-export")
		}
	})
	run("CONC-02-release-vs-snapshot", func(t *testing.T) {
		f := fresh("02")
		hold := place(f, "c09-race-02-hold")
		if _, e := h.rs.Release(ctx, requester, hold.ID, "synthetic release"); e != nil {
			t.Fatal(e)
		}
		r, e := h.ex.Request(ctx, requester, records.NewExportRequest{RequestID: "c09-race-02-export", Intent: records.ExportIntent{ProjectID: f.project, MatterID: f.matter, CustodianIDs: []string{custodian.UserID}, WindowStart: started.UTC().Add(-time.Second), WindowEnd: time.Now().UTC(), Reason: "release versus snapshot"}})
		if e == nil {
			t.Fatalf("snapshot unexpectedly succeeded after release: %+v", r)
		}
		assertNoPackage(t, "c09-race-02-export")
	})
	run("CONC-03-release-vs-generation", func(t *testing.T) {
		f := fresh("03")
		hold := place(f, "c09-race-03-hold")
		r := request(f, "c09-race-03-export")
		approved(r)
		if _, e := h.rs.Release(ctx, requester, hold.ID, "synthetic release before generation"); e != nil {
			t.Fatal(e)
		}
		if _, e := h.ex.Generate(ctx, requester, r.ID); e == nil {
			t.Fatal("generation succeeded after release")
		}
		assertNoPackage(t, r.ID)
	})
	run("CONC-04-release-vs-publication", func(t *testing.T) {
		f := fresh("04")
		hold := place(f, "c09-race-04-hold")
		r := request(f, "c09-race-04-export")
		approved(r)
		_, check := rs.ExportSnapshotCallbacks(requester.TenantID, requester.UserID)
		s, token, e := rs.Store.BeginExport(ctx, requester, requester.TenantID, r.ID, time.Minute, check)
		if e != nil {
			t.Fatal(e)
		}
		entered, release := make(chan struct{}), make(chan struct{})
		done := make(chan error, 1)
		go func() {
			_, e := rs.Store.PublishExport(ctx, requester, requester.TenantID, r.ID, token, s.SnapshotDigest, strings.Repeat("a", 64), []byte("synthetic package bytes"), func([]byte, string, string) error { close(entered); <-release; return nil }, check)
			done <- e
		}()
		<-entered
		if _, e := h.rs.Release(ctx, requester, hold.ID, "synthetic release during verify"); e != nil {
			close(release)
			t.Fatal(e)
		}
		close(release)
		if e := <-done; e == nil {
			t.Fatal("publication accepted stale hold snapshot")
		}
		assertNoPackage(t, r.ID)
	})
	run("CONC-05-release-vs-retrieval", func(t *testing.T) {
		f := fresh("05")
		hold := place(f, "c09-race-05-hold")
		r := request(f, "c09-race-05-export")
		approved(r)
		if _, e := h.ex.Generate(ctx, requester, r.ID); e != nil {
			t.Fatal(e)
		}
		if _, e := h.rs.Release(ctx, requester, hold.ID, "synthetic release before retrieval"); e != nil {
			t.Fatal(e)
		}
		assertNoPackage(t, r.ID)
	})
	run("CONC-06-scope-change-vs-approval", func(t *testing.T) {
		f := fresh("06")
		hold := place(f, "c09-race-06-hold")
		r := request(f, "c09-race-06-export")
		if _, e := rs.Store.ChangeScope(ctx, requester, hold.ID, records.Scope{MatterID: f.matter, CustodianIDs: []string{}}, "synthetic scope revision"); e != nil {
			t.Fatal(e)
		}
		if _, e := h.ex.Approve(ctx, reviewer, r.ID, r.SnapshotDigest); e == nil {
			t.Fatal("approval accepted stale scope epoch")
		}
		assertNoPackage(t, r.ID)
	})
	run("CONC-07-scope-change-vs-generation", func(t *testing.T) {
		f := fresh("07")
		hold := place(f, "c09-race-07-hold")
		r := request(f, "c09-race-07-export")
		approved(r)
		if _, e := rs.Store.ChangeScope(ctx, requester, hold.ID, records.Scope{MatterID: f.matter, CustodianIDs: []string{}}, "synthetic scope revision"); e != nil {
			t.Fatal(e)
		}
		if _, e := h.ex.Generate(ctx, requester, r.ID); e == nil {
			t.Fatal("generation accepted stale scope epoch")
		}
		assertNoPackage(t, r.ID)
	})
	// Concurrent boundary series: the sequential subtests above prove the
	// stale-state side of each boundary (the mutation committed first).
	// Each subtest below races the mutation against the generation's or the
	// export transaction's durable window deterministically: the
	// barrier-based subtests pause the OPEN export transaction at the
	// Hooks.AtEpochLock seam (which fires inside the snapshot or
	// revalidation transaction while it holds the tenant row, the
	// protection fence, the scoped item rows and the matter epoch row) and
	// only release it after pg_stat_activity shows the racing mutation
	// blocked on a row lock that transaction holds, so the interleaving is
	// observed, not merely consistent with the outcome; the phase-gap
	// subtests commit the mutation between the two durable generation
	// phases (lease acquired, publication not yet attempted) - the exact
	// window a concurrent mutation can win. The linearization winner is
	// forced, never observed by chance.
	run("CONC-02-release-vs-snapshot-concurrent", func(t *testing.T) {
		f := fresh("02c")
		hold := place(f, "c09-race-02c-hold")
		entered, proceed := make(chan struct{}), make(chan struct{})
		var enteredOnce sync.Once
		var finishOnce sync.Once
		finish := func() { finishOnce.Do(func() { close(proceed) }) }
		defer finish() // never leak the paused capture transaction, even on failure
		rs.Store.Hooks.AtEpochLock = func(stage, _, matter string) {
			if stage == "export_snapshot" && matter == f.matter {
				enteredOnce.Do(func() { close(entered) })
				<-proceed
			}
		}
		defer func() { rs.Store.Hooks.AtEpochLock = nil }()
		reqDone, reqErrC := make(chan records.ExportSummary, 1), make(chan error, 1)
		go func() {
			r, e := h.ex.Request(ctx, requester, records.NewExportRequest{RequestID: "c09-race-02c-export", Intent: records.ExportIntent{ProjectID: f.project, MatterID: f.matter, CustodianIDs: []string{custodian.UserID}, WindowStart: started.UTC().Add(-time.Second), WindowEnd: time.Now().UTC(), Reason: "release concurrent with snapshot"}})
			reqDone <- r
			reqErrC <- e
		}()
		<-entered
		relDone := make(chan error, 1)
		go func() {
			_, e := h.rs.Release(ctx, requester, hold.ID, "synthetic concurrent release")
			relDone <- e
		}()
		waitBlockedOnExportLock(t)
		finish()
		r := <-reqDone
		if e := <-reqErrC; e != nil {
			t.Fatalf("capture linearizing before the release must succeed: %v", e)
		}
		if e := <-relDone; e != nil {
			t.Fatalf("release after the capture committed: %v", e)
		}
		var snap records.ExportSnapshot
		if json.Unmarshal(r.Snapshot, &snap) != nil || len(snap.HoldIDs) != 1 || snap.HoldIDs[0] != hold.ID {
			t.Fatalf("pre-release snapshot must freeze the effective hold: %+v", snap.HoldIDs)
		}
		if _, e := h.ex.Approve(ctx, reviewer, r.ID, r.SnapshotDigest); e == nil {
			t.Fatal("approval accepted a hold released after the snapshot")
		}
		assertNoPackage(t, "c09-race-02c-export")
	})
	run("CONC-03-release-vs-generation-concurrent", func(t *testing.T) {
		f := fresh("03c")
		hold := place(f, "c09-race-03c-hold")
		r := request(f, "c09-race-03c-export")
		approved(r)
		// The release commits in the exact mid-generation window: after the
		// durable generation lease is acquired, before publication is
		// attempted (the window in which a real concurrent release can
		// commit, because no locks are held during readback). The
		// publication revalidation must then refuse: no bytes, ever.
		_, check := h.rs.ExportSnapshotCallbacks(requester.TenantID, requester.UserID)
		_, token, e := h.rs.Store.BeginExport(ctx, requester, requester.TenantID, r.ID, time.Minute, check)
		if e != nil {
			t.Fatal(e)
		}
		if _, e := h.rs.Release(ctx, requester, hold.ID, "synthetic release between generation phases"); e != nil {
			t.Fatal(e)
		}
		accept := func([]byte, string, string) error { return nil }
		if _, e := h.rs.Store.PublishExport(ctx, requester, requester.TenantID, r.ID, token, r.SnapshotDigest, strings.Repeat("a", 64), []byte("synthetic staged package"), accept, check); e == nil {
			t.Fatal("generation published content whose hold was released mid-generation")
		}
		assertNoPackage(t, r.ID)
	})
	run("CONC-05-release-vs-retrieval-concurrent", func(t *testing.T) {
		f := fresh("05c")
		hold := place(f, "c09-race-05c-hold")
		r := request(f, "c09-race-05c-export")
		approved(r)
		if _, e := h.ex.Generate(ctx, requester, r.ID); e != nil {
			t.Fatal(e)
		}
		entered, proceed := make(chan struct{}), make(chan struct{})
		var enteredOnce sync.Once
		var finishOnce sync.Once
		finish := func() { finishOnce.Do(func() { close(proceed) }) }
		defer finish() // never leak the paused retrieval transaction, even on failure
		rs.Store.Hooks.AtEpochLock = func(stage, _, matter string) {
			if stage == "export_revalidate" && matter == f.matter {
				enteredOnce.Do(func() { close(entered) })
				<-proceed
			}
		}
		defer func() { rs.Store.Hooks.AtEpochLock = nil }()
		got := make(chan []byte, 1)
		getErr := make(chan error, 1)
		go func() {
			p, e := h.ex.Retrieve(ctx, reviewer, r.ID)
			got <- p.DirectoryJSON
			getErr <- e
		}()
		<-entered
		relDone := make(chan error, 1)
		go func() {
			_, e := h.rs.Release(ctx, requester, hold.ID, "synthetic release concurrent with retrieval")
			relDone <- e
		}()
		waitBlockedOnExportLock(t)
		finish()
		if e := <-getErr; e != nil {
			t.Fatalf("retrieval linearizing before the release must deliver: %v", e)
		}
		if len(<-got) == 0 {
			t.Fatal("retrieval linearizing before the release delivered no bytes")
		}
		if e := <-relDone; e != nil {
			t.Fatalf("release after the retrieval committed: %v", e)
		}
		if p, e := h.ex.Retrieve(ctx, reviewer, r.ID); e == nil || len(p.DirectoryJSON) != 0 {
			t.Fatal("post-release retrieval delivered bytes")
		}
	})
	run("CONC-06-scope-change-vs-approval-concurrent", func(t *testing.T) {
		f := fresh("06c")
		hold := place(f, "c09-race-06c-hold")
		r := request(f, "c09-race-06c-export")
		entered, proceed := make(chan struct{}), make(chan struct{})
		var enteredOnce sync.Once
		var finishOnce sync.Once
		finish := func() { finishOnce.Do(func() { close(proceed) }) }
		defer finish() // never leak the paused approval transaction, even on failure
		rs.Store.Hooks.AtEpochLock = func(stage, _, matter string) {
			if stage == "export_revalidate" && matter == f.matter {
				enteredOnce.Do(func() { close(entered) })
				<-proceed
			}
		}
		defer func() { rs.Store.Hooks.AtEpochLock = nil }()
		approveDone := make(chan error, 1)
		go func() {
			_, e := h.ex.Approve(ctx, reviewer, r.ID, r.SnapshotDigest)
			approveDone <- e
		}()
		<-entered
		scopeDone := make(chan error, 1)
		go func() {
			_, e := rs.Store.ChangeScope(ctx, requester, hold.ID, records.Scope{MatterID: f.matter, CustodianIDs: []string{}}, "synthetic concurrent scope revision")
			scopeDone <- e
		}()
		waitBlockedOnExportLock(t)
		finish()
		if e := <-approveDone; e != nil {
			t.Fatalf("approval linearizing before the scope change must succeed: %v", e)
		}
		if e := <-scopeDone; e != nil {
			t.Fatalf("scope change after the approval committed: %v", e)
		}
		if _, e := h.ex.Generate(ctx, requester, r.ID); e == nil {
			t.Fatal("generation accepted a scope revised after approval")
		}
		assertNoPackage(t, r.ID)
	})
	run("CONC-07-scope-change-vs-generation-concurrent", func(t *testing.T) {
		f := fresh("07c")
		hold := place(f, "c09-race-07c-hold")
		r := request(f, "c09-race-07c-export")
		approved(r)
		// The scope revision commits in the exact mid-generation window
		// (durable lease acquired, publication not attempted): the
		// publication revalidation must then refuse on the moved epoch.
		_, check := h.rs.ExportSnapshotCallbacks(requester.TenantID, requester.UserID)
		_, token, e := h.rs.Store.BeginExport(ctx, requester, requester.TenantID, r.ID, time.Minute, check)
		if e != nil {
			t.Fatal(e)
		}
		if _, e := rs.Store.ChangeScope(ctx, requester, hold.ID, records.Scope{MatterID: f.matter, CustodianIDs: []string{}}, "synthetic scope revision between generation phases"); e != nil {
			t.Fatal(e)
		}
		accept := func([]byte, string, string) error { return nil }
		if _, e := h.rs.Store.PublishExport(ctx, requester, requester.TenantID, r.ID, token, r.SnapshotDigest, strings.Repeat("b", 64), []byte("synthetic staged package"), accept, check); e == nil {
			t.Fatal("generation published content whose scope was revised mid-generation")
		}
		assertNoPackage(t, r.ID)
	})
	run("CONC-08-capture-vs-snapshot", func(t *testing.T) {
		f := fresh("08")
		place(f, "c09-race-08-hold")
		admitted, finish := make(chan struct{}), make(chan struct{})
		captureResult := make(chan error, 1)
		go func() {
			_, e := recorder.Process(ctx, evidence.Request{TenantID: requester.TenantID, ProjectID: f.project, MatterID: f.matter, CustodianID: custodian.UserID, IdempotencyKey: "c09-race-08-late", Input: []byte("late synthetic admission")}, func(context.Context, []byte) (evidence.ModelOutcome, error) {
				close(admitted)
				<-finish
				return evidence.ModelOutcome{Accepted: true, Complete: true, Output: []byte("late synthetic output")}, nil
			}, func(context.Context) error { return nil })
			captureResult <- e
		}()
		<-admitted
		_, requestErr := h.ex.Request(ctx, requester, records.NewExportRequest{RequestID: "c09-race-08-export", Intent: records.ExportIntent{ProjectID: f.project, MatterID: f.matter, CustodianIDs: []string{custodian.UserID}, WindowStart: started.UTC().Add(-time.Second), WindowEnd: time.Now().UTC(), Reason: "concurrent capture boundary"}})
		close(finish)
		if captureErr := <-captureResult; captureErr != nil {
			t.Fatal(captureErr)
		}
		if requestErr == nil {
			t.Fatal("snapshot accepted concurrent unfinished admission")
		}
		assertNoPackage(t, "c09-race-08-export")
	})
	run("CONC-09-disposal-vs-snapshot", func(t *testing.T) {
		f := fresh("09")
		hold := place(f, "c09-race-09-hold")
		var until time.Time
		for _, ref := range f.refs {
			got, e := native.Read(ctx, ref.Key, ref.Version)
			if e != nil {
				t.Fatal(e)
			}
			if got.Until.After(until) {
				until = got.Until
			}
		}
		if d := time.Until(until.Add(100 * time.Millisecond)); d > 0 {
			time.Sleep(d)
		}
		start := make(chan struct{})
		requestDone := make(chan struct {
			r records.ExportSummary
			e error
		}, 1)
		disposeDone := make(chan error, 1)
		go func() {
			<-start
			r, e := h.ex.Request(ctx, requester, records.NewExportRequest{RequestID: "c09-race-09-export", Intent: records.ExportIntent{ProjectID: f.project, MatterID: f.matter, CustodianIDs: []string{custodian.UserID}, WindowStart: started.UTC().Add(-time.Second), WindowEnd: time.Now().UTC(), Reason: "disposal versus snapshot"}})
			requestDone <- struct {
				r records.ExportSummary
				e error
			}{r, e}
		}()
		go func() {
			<-start
			if _, e := h.rs.Release(ctx, requester, hold.ID, "concurrent disposal"); e != nil {
				disposeDone <- e
				return
			}
			if _, e := rs.Sweep(ctx, requester); e != nil {
				disposeDone <- e
				return
			}
			state, e := rs.Store.BeginPurge(ctx, disposer, f.turn, nil)
			if e != nil || state != "purging" {
				disposeDone <- fmt.Errorf("begin purge %s: %v", state, e)
				return
			}
			out, _, e := rs.FinishPurge(ctx, &disposer, f.turn)
			if e != nil || out != "disposed" {
				disposeDone <- fmt.Errorf("finish purge %s: %v", out, e)
				return
			}
			disposeDone <- nil
		}()
		close(start)
		result := <-requestDone
		if e := <-disposeDone; e != nil {
			t.Fatal(e)
		}
		if result.e == nil {
			var snap records.ExportSnapshot
			if e := json.Unmarshal(result.r.Snapshot, &snap); e != nil {
				t.Fatal(e)
			}
			if len(snap.Records) != 1 || snap.Records[0].TurnID != f.turn || snap.Records[0].State != records.ItemActive || snap.Records[0].Classification != "complete" {
				t.Fatalf("snapshot mixed disposal boundary: %+v", snap.Records)
			}
			if _, e := h.ex.Approve(ctx, reviewer, result.r.ID, result.r.SnapshotDigest); e == nil {
				t.Fatal("approval accepted post-snapshot disposal epoch")
			}
		} else {
			t.Logf("request failed closed against concurrent disposal: %v", result.e)
		}
		assertNoPackage(t, "c09-race-09-export")
	})
	run("CONC-10-disposal-vs-generation", func(t *testing.T) {
		f := fresh("10")
		hold := place(f, "c09-race-10-hold")
		r := request(f, "c09-race-10-export")
		approved(r)
		if _, e := h.rs.Release(ctx, requester, hold.ID, "allow disposal race"); e != nil {
			t.Fatal(e)
		}
		var until time.Time
		for _, ref := range f.refs {
			got, e := native.Read(ctx, ref.Key, ref.Version)
			if e != nil {
				t.Fatal(e)
			}
			if got.Until.After(until) {
				until = got.Until
			}
		}
		if d := time.Until(until.Add(100 * time.Millisecond)); d > 0 {
			time.Sleep(d)
		}
		if _, e := rs.Sweep(ctx, requester); e != nil {
			t.Fatal(e)
		}
		if state, e := rs.Store.BeginPurge(ctx, disposer, f.turn, nil); e != nil || state != "purging" {
			t.Fatalf("begin purge: %s %v", state, e)
		}
		_, check := rs.ExportSnapshotCallbacks(requester.TenantID, requester.UserID)
		_, _, e := rs.Store.BeginExport(ctx, requester, requester.TenantID, r.ID, time.Minute, check)
		if e == nil {
			t.Fatal("begin-export unexpectedly accepted a disposed lifecycle snapshot")
		}
		if _, e := h.ex.Generate(ctx, requester, r.ID); e == nil {
			t.Fatal("generation accepted disposal state change")
		}
		assertNoPackage(t, r.ID)
	})
	run("CONC-11-overlapping-holds", func(t *testing.T) {
		f := fresh("11")
		a := place(f, "c09-race-11-hold-a")
		place(f, "c09-race-11-hold-b")
		r := request(f, "c09-race-11-export")
		var snap records.ExportSnapshot
		if e := json.Unmarshal(r.Snapshot, &snap); e != nil {
			t.Fatal(e)
		}
		if len(snap.HoldIDs) != 2 {
			t.Fatalf("snapshot hold IDs=%v", snap.HoldIDs)
		}
		approved(r)
		if _, e := h.rs.Release(ctx, requester, a.ID, "release one overlap"); e != nil {
			t.Fatal(e)
		}
		still, _, e := rs.ItemHeld(ctx, requester, f.turn)
		if e != nil || !still {
			t.Fatalf("second hold not authoritative: held=%v err=%v", still, e)
		}
		if _, e := h.ex.Generate(ctx, requester, r.ID); e == nil {
			t.Fatal("stale overlapping-hold snapshot generated after epoch change")
		}
		assertNoPackage(t, r.ID)
		r = request(f, "c09-race-11-export-after-release")
		approved(r)
		if _, e := h.ex.Generate(ctx, requester, r.ID); e != nil {
			t.Fatalf("remaining hold could not authorize a fresh export: %v", e)
		}
		cancelExport(r.ID)
	})
	run("P04-concurrent-overlapping-release", func(t *testing.T) {
		// Deterministic intermediate proof: with two effective holds on the
		// same versions, the first lawful release leaves the other hold
		// authoritative and every exact version natively protected.
		g := fresh("p04i")
		ga := place(g, "c09-race-p04i-hold-a")
		place(g, "c09-race-p04i-hold-b")
		before := legalHoldState(t, g.refs)
		for v, st := range before {
			if st != "ON" {
				t.Fatalf("held version %s legal hold %q before any release", v, st)
			}
		}
		if _, e := h.rs.Release(ctx, requester, ga.ID, "first of two overlapping releases"); e != nil {
			t.Fatal(e)
		}
		if still, _, e := rs.ItemHeld(ctx, requester, g.turn); e != nil || !still {
			t.Fatalf("remaining hold not authoritative after the first release: held=%v err=%v", still, e)
		}
		mid := legalHoldState(t, g.refs)
		for v, st := range mid {
			if st != "ON" {
				t.Fatalf("version %s lost its legal hold before the final release (%q)", v, st)
			}
		}
		// Concurrent contenders: both releases run the production path while
		// the test holds the lifecycle row; both must reach the lock, and
		// PostgreSQL then serializes them (distinct consecutive epochs).
		f := fresh("p04c")
		a := place(f, "c09-race-p04c-hold-a")
		b := place(f, "c09-race-p04c-hold-b")
		for _, st := range legalHoldState(t, f.refs) {
			if st != "ON" {
				t.Fatalf("concurrent fixture version not protected before the race (%q)", st)
			}
		}
		tx, e := ws.Begin(ctx)
		if e != nil {
			t.Fatal(e)
		}
		defer tx.Rollback(ctx) //nolint:errcheck
		if _, e := tx.Exec(ctx, `INSERT INTO matter_hold_epochs(tenant_id, matter_id, epoch) VALUES ($1,$2,0) ON CONFLICT (tenant_id, matter_id) DO NOTHING`, tenant, f.matter); e != nil {
			t.Fatal(e)
		}
		var held int64
		if e := tx.QueryRow(ctx, `SELECT epoch FROM matter_hold_epochs WHERE tenant_id=$1 AND matter_id=$2 FOR UPDATE`, tenant, f.matter).Scan(&held); e != nil {
			t.Fatal(e)
		}
		var txPid int
		if e := tx.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&txPid); e != nil {
			t.Fatal(e)
		}
		type released struct {
			hold *records.Hold
			err  error
		}
		start := make(chan struct{})
		done := make(chan released, 2)
		for _, id := range []string{a.ID, b.ID} {
			go func(id string) {
				<-start
				hh, e := h.rs.Release(ctx, requester, id, "concurrent overlapping release")
				done <- released{hh, e}
			}(id)
		}
		close(start)
		chainObs := waitLifecycleBlockChain(t, txPid)
		if e := tx.Commit(ctx); e != nil {
			t.Fatal(e)
		}
		r1, r2 := <-done, <-done
		if r1.err != nil || r2.err != nil {
			t.Fatalf("concurrent releases: %v / %v", r1.err, r2.err)
		}
		if r1.hold.ReleaseEpoch == nil || r2.hold.ReleaseEpoch == nil {
			t.Fatalf("released holds lack release epochs: %v %v", r1.hold.ReleaseEpoch, r2.hold.ReleaseEpoch)
		}
		epochs := []int64{*r1.hold.ReleaseEpoch, *r2.hold.ReleaseEpoch}
		sort.Slice(epochs, func(i, j int) bool { return epochs[i] < epochs[j] })
		if epochs[1] != epochs[0]+1 || epochs[0] <= held {
			t.Fatalf("overlapping releases did not serialize on the lifecycle lock: held=%d epochs=%v", held, epochs)
		}
		var audits int
		if e := ws.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE tenant_id=$1 AND action='hold.release' AND detail->>'hold_id' IN ($2,$3)`, tenant, a.ID, b.ID).Scan(&audits); e != nil || audits != 2 {
			t.Fatalf("hold.release audits=%d err=%v", audits, e)
		}
		var final int64
		if e := ws.QueryRow(ctx, `SELECT epoch FROM matter_hold_epochs WHERE tenant_id=$1 AND matter_id=$2`, tenant, f.matter).Scan(&final); e != nil || final != epochs[1] {
			t.Fatalf("lifecycle epoch=%d want %d err=%v", final, epochs[1], e)
		}
		if still, _, e := rs.ItemHeld(ctx, requester, f.turn); e != nil || still {
			t.Fatalf("item still held after the final release: held=%v err=%v", still, e)
		}
		after := legalHoldState(t, f.refs)
		for v, st := range after {
			if st != "OFF" {
				t.Fatalf("version %s keeps legal hold %q after the final release", v, st)
			}
		}
		for _, ref := range f.refs {
			if e := native.Head(ctx, ref.Key, ref.Version); e != nil {
				t.Fatalf("version lost across the release race: %v", e)
			}
		}
		record("P04", map[string]any{"status": "PASS", "intermediate": "after the first lawful release the other hold stays authoritative and every exact version keeps legal hold ON", "legal_hold_before": before, "legal_hold_after_first_release": mid, "concurrent_release_block_chain": chainObs, "release_epochs": epochs, "winner": "the release that took the lifecycle lock first (lower epoch)", "loser": "the release that waited on it (next epoch)", "hold_release_audits": audits, "lifecycle_epoch": final, "legal_hold_after_final_release": after})
	})
	run("CONC-12-cross-matter-shared-version-disposal", func(t *testing.T) {
		a := fresh("12a")
		bfix := h.capture("12b", "content 12a")
		if a.matter == bfix.matter {
			t.Fatal("fixtures share matter")
		}
		shared := evidence.VersionRef{}
		for _, x := range a.refs {
			for _, y := range bfix.refs {
				if x == y && strings.Contains(x.Key, "/objects/") {
					shared = x
				}
			}
		}
		if shared.Version == "" {
			t.Fatalf("fixtures lack shared exact object version; A=%+v B=%+v", a.refs, bfix.refs)
		}
		var until time.Time
		for _, f := range []c09RaceFixture{a, bfix} {
			for _, ref := range f.refs {
				got, e := native.Read(ctx, ref.Key, ref.Version)
				if e != nil {
					t.Fatal(e)
				}
				if got.Until.After(until) {
					until = got.Until
				}
			}
		}
		if d := time.Until(until.Add(100 * time.Millisecond)); d > 0 {
			time.Sleep(d)
		}
		if _, e := rs.Sweep(ctx, requester); e != nil {
			t.Fatal(e)
		}
		for _, id := range []string{a.turn, bfix.turn} {
			if state, e := rs.Store.BeginPurge(ctx, disposer, id, nil); e != nil || state != "purging" {
				t.Fatalf("begin %s: %s %v", id, state, e)
			}
		}
		var wg sync.WaitGroup
		errs := make(chan error, 2)
		for _, id := range []string{a.turn, bfix.turn} {
			wg.Add(1)
			go func(turn string) {
				defer wg.Done()
				out, _, e := rs.FinishPurge(ctx, &disposer, turn)
				if e != nil || out != "disposed" {
					errs <- fmt.Errorf("finish %s: %s: %v", turn, out, e)
				}
			}(id)
		}
		wg.Wait()
		close(errs)
		for e := range errs {
			t.Fatal(e)
		}
		plans := map[string]map[evidence.VersionRef]string{}
		for _, turn := range []string{a.turn, bfix.turn} {
			rows, e := rs.Store.PlanOf(ctx, requester.TenantID, turn)
			if e != nil {
				t.Fatal(e)
			}
			plans[turn] = map[evidence.VersionRef]string{}
			for _, row := range rows {
				plans[turn][evidence.VersionRef{Key: row.Key, Version: row.Version}] = row.Disposition
			}
		}
		if !((plans[a.turn][shared] == records.OutcomeRetainedShared && plans[bfix.turn][shared] == records.OutcomeDeleted) || (plans[bfix.turn][shared] == records.OutcomeRetainedShared && plans[a.turn][shared] == records.OutcomeDeleted)) {
			t.Fatalf("concurrent disposal did not serialize shared disposition: A=%q B=%q", plans[a.turn][shared], plans[bfix.turn][shared])
		}
		if e := native.Head(ctx, shared.Key, shared.Version); !errors.Is(e, s3transport.ErrObjectAbsent) {
			t.Fatalf("shared physical version not deleted: %v", e)
		}
		for _, f := range []c09RaceFixture{a, bfix} {
			t.Logf("post-disposal export candidate turn=%s matter=%s shared-disposition=%s", f.turn, f.matter, plans[f.turn][shared])
			hold, he := rs.Place(ctx, requester, records.Scope{MatterID: f.matter, CustodianIDs: []string{custodian.UserID}}, "synthetic historical gap hold", "c09-race-12-hold-"+f.turn)
			if he != nil || hold.State != records.HoldEffective {
				t.Fatalf("post-disposal hold for %s: hold=%+v err=%v", f.turn, hold, he)
			}
			r, re := h.ex.Request(ctx, requester, records.NewExportRequest{RequestID: "c09-race-12-export-" + f.turn, Intent: records.ExportIntent{ProjectID: f.project, MatterID: f.matter, CustodianIDs: []string{custodian.UserID}, WindowStart: started.UTC().Add(-time.Second), WindowEnd: time.Now().UTC(), Reason: "synthetic historical gap"}})
			if re != nil {
				t.Fatalf("post-disposal export request for %s: %v", f.turn, re)
			}
			var snap records.ExportSnapshot
			if e := json.Unmarshal(r.Snapshot, &snap); e != nil {
				t.Fatal(e)
			}
			if len(snap.Records) != 1 || snap.Records[0].TurnID != f.turn || snap.Records[0].State != records.ItemDisposed {
				t.Fatalf("bad post-disposal snapshot: %+v", snap.Records)
			}
			found := false
			for _, sv := range snap.Records[0].RetainedShared {
				if sv.Key == shared.Key && sv.Version == shared.Version && sv.Disposition == records.OutcomeRetainedShared {
					found = true
				}
			}
			if f.turn == a.turn && plans[a.turn][shared] == records.OutcomeRetainedShared && !found {
				t.Fatal("retained_shared attribution missing")
			}
			if f.turn == bfix.turn && plans[bfix.turn][shared] == records.OutcomeRetainedShared && !found {
				t.Fatal("retained_shared attribution missing")
			}
			if plans[f.turn][shared] == records.OutcomeDeleted {
				missing := false
				for _, mv := range snap.Records[0].Missing {
					if mv.Key == shared.Key && mv.Version == shared.Version && mv.Disposition == records.OutcomeDeleted {
						missing = true
					}
				}
				if !missing {
					t.Fatalf("deleted shared version not represented as missing in %s: %+v", f.turn, snap.Records[0].Missing)
				}
			}
			approved(r)
			if _, e := h.ex.Generate(ctx, requester, r.ID); e != nil {
				t.Fatalf("historical gap generation: %v", e)
			}
			delivery, e := h.ex.Retrieve(ctx, reviewer, r.ID)
			if e != nil {
				t.Fatalf("historical gap retrieval: %v", e)
			}
			var files map[string][]byte
			if e := json.Unmarshal(delivery.DirectoryJSON, &files); e != nil {
				t.Fatal(e)
			}
			verified, e := exportbundle.VerifyMembers(files, evidence.RetentionProfile, delivery.ManifestDigest)
			if e != nil {
				t.Fatal(e)
			}
			if verified.Status != exportbundle.DeclaredGap || verified.Turns != 0 || len(verified.Gaps) != 1 || verified.Gaps[0] != f.turn+":disposed" {
				t.Fatalf("incorrect disposed gap package: %+v", verified)
			}
			if len(files["events/"+f.turn+".jsonl"]) != 0 {
				t.Fatal("disposed record exported event bytes")
			}
			manifest := string(files["manifest.json"])
			if plans[f.turn][shared] == records.OutcomeRetainedShared && (!strings.Contains(manifest, "retained_shared_versions") || !strings.Contains(manifest, shared.Key) || !strings.Contains(manifest, shared.Version)) {
				t.Fatal("retained_shared attribution missing from package manifest")
			}
			if plans[f.turn][shared] == records.OutcomeDeleted && (!strings.Contains(manifest, "missing_versions") || !strings.Contains(manifest, shared.Key) || !strings.Contains(manifest, shared.Version)) {
				t.Fatal("deleted version missing from package manifest")
			}
			cancelExport(r.ID)
		}
	})

	// C09 matrix rows: the ported CONC cases supply the deterministic
	// boundary machinery; the cases below complete the frozen RACE-lane
	// operations and record receipt rows for every exercised scenario.
	run("P01-hold-placement-vs-expiry", func(t *testing.T) {
		f := fresh("p01")
		waitPastNativeDeadline(t, f)
		entered, release := make(chan struct{}), make(chan struct{})
		rs.Store.Hooks.AtEpochLock = func(stage, _, matter string) {
			if stage == "sweep" && matter == f.matter {
				rs.Store.Hooks.AtEpochLock = nil
				close(entered)
				<-release
			}
		}
		defer func() { rs.Store.Hooks.AtEpochLock = nil }()
		swept := make(chan error, 1)
		go func() { _, e := rs.Sweep(ctx, requester); swept <- e }()
		<-entered
		type placedHold struct {
			hold *records.Hold
			err  error
		}
		placed := make(chan placedHold, 1)
		go func() {
			hold, e := rs.Place(ctx, requester, records.Scope{MatterID: f.matter, CustodianIDs: []string{custodian.UserID}}, "synthetic P01 racing hold", "p01-race-hold")
			placed <- placedHold{hold, e}
		}()
		waitBlockedOnExportLock(t)
		close(release)
		if e := <-swept; e != nil {
			t.Fatal(e)
		}
		got := <-placed
		if got.err != nil || got.hold.State != records.HoldEffective {
			t.Fatalf("P01 racing hold placement: hold=%+v err=%v", got.hold, got.err)
		}
		// The sweep linearized first (its eligibility pass committed before
		// the hold); the effective hold must still govern disposal.
		state, e := rs.Store.BeginPurge(ctx, disposer, f.turn, nil)
		if e == nil && state == "purging" {
			t.Fatalf("P01: disposal admitted over effective hold (state=%s)", state)
		}
		for _, ref := range f.refs {
			if e := native.Head(ctx, ref.Key, ref.Version); e != nil {
				t.Fatalf("P01: held exact version not physically present: %v", e)
			}
		}
		record("P01", map[string]any{"linearization": "sweep eligibility committed first; hold committed after and governs disposal", "begin_purge": state, "begin_purge_err": fmt.Sprint(e), "hold_state": got.hold.State, "native_versions_present": true})
	})
	run("P02-hold-placement-vs-conditional-disposal", func(t *testing.T) {
		f := fresh("p02")
		waitPastNativeDeadline(t, f)
		if _, e := rs.Sweep(ctx, requester); e != nil {
			t.Fatal(e)
		}
		if state, e := rs.Store.BeginPurge(ctx, disposer, f.turn, nil); e != nil || state != "purging" {
			t.Fatalf("P02 begin purge: %s %v", state, e)
		}
		entered, release := make(chan struct{}), make(chan struct{})
		rs.Store.Hooks.AtEpochLock = func(stage, _, matter string) {
			if stage == "finish_purge" && matter == f.matter {
				rs.Store.Hooks.AtEpochLock = nil
				close(entered)
				<-release
			}
		}
		defer func() { rs.Store.Hooks.AtEpochLock = nil }()
		finished := make(chan error, 1)
		go func() { _, _, e := rs.FinishPurge(ctx, &disposer, f.turn); finished <- e }()
		<-entered
		placedErr := make(chan error, 1)
		go func() {
			_, e := rs.Place(ctx, requester, records.Scope{MatterID: f.matter, CustodianIDs: []string{custodian.UserID}}, "synthetic P02 racing hold", "p02-race-hold")
			placedErr <- e
		}()
		waitBlockedOnExportLock(t)
		close(release)
		if e := <-finished; e != nil {
			t.Fatalf("P02 conditional disposal: %v", e)
		}
		if e := <-placedErr; e != nil {
			t.Fatalf("P02 late hold placement refused: %v", e)
		}
		// Disposal linearized first: the late hold must not resurrect content.
		if _, e := b.Load(ctx, tenant, f.turn); !errors.Is(e, evidence.ErrNotFound) {
			t.Fatalf("P02 disposed evidence resurrected: %v", e)
		}
		for _, ref := range f.refs {
			if e := native.Head(ctx, ref.Key, ref.Version); !errors.Is(e, s3transport.ErrObjectAbsent) {
				t.Fatalf("P02 physical version not deleted: %v", e)
			}
		}
		// Hold-wins linearization on a sibling fixture: an acknowledged hold
		// blocks conditional disposal admission.
		g := fresh("p02b")
		waitPastNativeDeadline(t, g)
		place(g, "p02b-hold")
		if _, e := rs.Sweep(ctx, requester); e != nil {
			t.Fatal(e)
		}
		gstate, gerr := rs.Store.BeginPurge(ctx, disposer, g.turn, nil)
		if gerr == nil && gstate == "purging" {
			t.Fatalf("P02: disposal admitted over acknowledged hold (state=%s)", gstate)
		}
		record("P02", map[string]any{"disposal_wins": "racing placement observed blocked at the finish_purge epoch boundary; no resurrection; physical absence verified", "hold_wins": map[string]any{"begin_purge": gstate, "err": fmt.Sprint(gerr)}, "boundary": "finish_purge epoch lock"})
	})
	run("P03-hold-release-racing-capture", func(t *testing.T) {
		f := fresh("p03")
		hold := place(f, "p03-hold")
		entered, release := make(chan struct{}), make(chan struct{})
		rs.Hooks.BeforeNativeProtect = func() {
			// Single-shot: only the first protection pass is paused; a
			// claims-changed retry or a later release-gate pass must not
			// re-enter the barrier.
			rs.Hooks.BeforeNativeProtect = nil
			close(entered)
			<-release
		}
		defer func() { rs.Hooks.BeforeNativeProtect = nil }()
		type captureOutcome struct {
			result evidence.Result
			err    error
		}
		done := make(chan captureOutcome, 1)
		go func() {
			out, e := recorder.Process(ctx, evidence.Request{TenantID: tenant, ProjectID: f.project, MatterID: f.matter, CustodianID: custodian.UserID, IdempotencyKey: "c09-race-p03-capture", Input: []byte("p03 racing capture input")}, func(context.Context, []byte) (evidence.ModelOutcome, error) {
				return evidence.ModelOutcome{Accepted: true, Complete: true, Output: []byte("p03 racing capture output")}, nil
			}, func(context.Context) error { return nil })
			done <- captureOutcome{out, e}
		}()
		<-entered
		// The hold is released between the capture's committed ownership
		// preparation and its native protection phase.
		if _, e := rs.Release(ctx, requester, hold.ID, "synthetic P03 racing release"); e != nil {
			close(release)
			t.Fatal(e)
		}
		close(release)
		got := <-done
		if got.err != nil {
			t.Fatalf("P03: capture failed after racing release: %v", got.err)
		}
		// No uncontrolled protection gap: the new versions exist with valid
		// base COMPLIANCE retention and a consistent durable chain.
		refs, e := b.TurnDisposalRefs(ctx, tenant, got.result.TurnID)
		if e != nil || len(refs) == 0 {
			t.Fatalf("P03: racing capture left no disposal refs: %v", e)
		}
		holdStates := map[string]string{}
		for _, ref := range refs {
			v, e := native.Read(ctx, ref.Key, ref.Version)
			if e != nil {
				t.Fatal(e)
			}
			if v.Mode != "COMPLIANCE" || !v.Until.After(time.Now()) {
				t.Fatalf("P03: new version lost base COMPLIANCE retention: %+v", v)
			}
			hs, e := native.LegalHold(ctx, ref.Key, ref.Version)
			if e != nil {
				// The retained storage 40s the legal-hold lookup for
				// versions carrying no object-lock metadata: an unheld
				// version, not an error.
				if !errors.Is(e, s3transport.ErrObjectAbsent) {
					t.Fatal(e)
				}
				hs = "absent"
			}
			holdStates[ref.Version] = hs
		}
		if _, e := b.Load(ctx, tenant, got.result.TurnID); e != nil {
			t.Fatalf("P03: durable event chain unreadable after racing release: %v", e)
		}
		record("P03", map[string]any{"boundary": "BeforeNativeProtect between claims-commit and native mutation", "capture_completed": true, "native_hold_states": holdStates, "compliance_retention": "valid on all new versions"})
	})
	run("P05-interrupt-partial-disposal", func(t *testing.T) {
		f := fresh("p05")
		waitPastNativeDeadline(t, f)
		if _, e := rs.Sweep(ctx, requester); e != nil {
			t.Fatal(e)
		}
		if state, e := rs.Store.BeginPurge(ctx, disposer, f.turn, nil); e != nil || state != records.ItemPurging {
			t.Fatalf("P05 begin purge: %s %v", state, e)
		}
		if len(f.refs) < 2 {
			t.Fatalf("P05 fixture has %d versions; a partial disposal needs at least two", len(f.refs))
		}
		// Fault: a separate test-binary process (the interrupted worker)
		// runs the production fenced conditional delete and exits 70 right
		// after the first exact-version deletion is confirmed absent by a
		// native readback. Its transaction dies with the connection.
		input := filepath.Join(root, "p05-child-input.json")
		proofPath := filepath.Join(root, "p05-crash-proof.json")
		raw, e := json.Marshal(map[string]string{"Tenant": tenant, "Turn": f.turn, "User": disposer.UserID, "Proof": proofPath})
		if e != nil {
			t.Fatal(e)
		}
		if e := os.WriteFile(input, raw, 0600); e != nil {
			t.Fatal(e)
		}
		child := exec.Command(os.Args[0], "-test.run=^TestC09NativeConcurrencyDrill$", "-test.timeout=5m")
		child.Env = append(os.Environ(), "C09_P05_CHILD=crash", "C09_P05_CHILD_INPUT="+input)
		out, e := child.CombinedOutput()
		var ee *exec.ExitError
		if e == nil || !errors.As(e, &ee) || ee.ExitCode() != 70 {
			t.Fatalf("P05 worker did not crash at the delete boundary: err=%v output=%s", e, out)
		}
		raw, e = os.ReadFile(proofPath)
		if e != nil {
			t.Fatalf("P05 crash proof: %v output=%s", e, out)
		}
		var crash map[string]any
		if e := json.Unmarshal(raw, &crash); e != nil {
			t.Fatal(e)
		}
		if crash["stage"] != "after_first_exact_version_delete" || crash["exit_code"] != float64(70) || crash["native_readback"] != "absent" {
			t.Fatalf("P05 crash proof: %v", crash)
		}
		deletedKey, deleted := crash["deleted_key"].(string), crash["deleted_version"].(string)
		// Interrupted phase, read back by this process (which never ran the
		// purge): no false completion, one version gone, the rest present.
		var itemState string
		if e := ws.QueryRow(ctx, `SELECT state FROM retention_items WHERE tenant_id=$1 AND turn_id=$2`, tenant, f.turn).Scan(&itemState); e != nil {
			t.Fatal(e)
		}
		if itemState != records.ItemPurging {
			t.Fatalf("P05 item state after the crash = %s", itemState)
		}
		// Phase 1 of the finish (the durable plan) committed before the
		// deletes; phase 2 died with the worker, so no disposition committed.
		plan, e := rs.Store.PlanOf(ctx, tenant, f.turn)
		if e != nil || len(plan) != len(f.refs) {
			t.Fatalf("P05 durable plan rows=%d refs=%d err=%v", len(plan), len(f.refs), e)
		}
		for _, row := range plan {
			if row.Disposition != "planned" {
				t.Fatalf("P05 crashed transaction left a committed disposition %q for %s", row.Disposition, row.Version)
			}
		}
		absent, present := 0, 0
		for _, ref := range f.refs {
			herr := native.Head(ctx, ref.Key, ref.Version)
			switch {
			case ref.Key == deletedKey && ref.Version == deleted:
				if !errors.Is(herr, s3transport.ErrObjectAbsent) {
					t.Fatalf("P05 deleted version present after the crash: %v", herr)
				}
				absent++
			case herr == nil:
				present++
			default:
				t.Fatalf("P05 version %s in unexpected state after the crash: %v", ref.Version, herr)
			}
		}
		if absent != 1 || present != len(f.refs)-1 {
			t.Fatalf("P05 interrupted phase absent=%d present=%d of %d", absent, present, len(f.refs))
		}
		// Restart outcome: the production no-actor recovery converges and
		// distinguishes the already removed version from the retained ones.
		outcome, outcomes, e := rs.FinishPurge(ctx, nil, f.turn)
		if e != nil || outcome != records.ItemDisposed {
			t.Fatalf("P05 recovery: %s %v", outcome, e)
		}
		distinguished := outcomes[deletedKey+"|"+deleted]
		if distinguished != records.OutcomeAbsent && distinguished != records.OutcomeDeleted {
			t.Fatalf("P05 recovery did not distinguish the already removed version: %q", distinguished)
		}
		for _, ref := range f.refs {
			if herr := native.Head(ctx, ref.Key, ref.Version); !errors.Is(herr, s3transport.ErrObjectAbsent) {
				t.Fatalf("P05 version %s not physically absent after recovery: %v", ref.Version, herr)
			}
			if ref.Key != deletedKey || ref.Version != deleted {
				if got := outcomes[ref.Key+"|"+ref.Version]; got != records.OutcomeDeleted {
					t.Fatalf("P05 retained version %s disposition %q", ref.Version, got)
				}
			}
		}
		if e := ws.QueryRow(ctx, `SELECT state FROM retention_items WHERE tenant_id=$1 AND turn_id=$2`, tenant, f.turn).Scan(&itemState); e != nil || itemState != records.ItemDisposed {
			t.Fatalf("P05 item state after recovery = %s err=%v", itemState, e)
		}
		record("P05", map[string]any{"status": "PASS", "fault": "separate worker process exit 70 after the first exact-version delete", "crash": crash, "interrupted_phase": map[string]any{"item_state": records.ItemPurging, "plan_rows_still_planned": len(plan), "versions_absent": absent, "versions_present": present, "false_completion": false}, "restart_outcome": outcome, "already_removed_version_disposition": distinguished, "retained_versions_disposition": records.OutcomeDeleted, "physical_absence_after_recovery": true})
	})
	run("E03-revocation-before-publication", func(t *testing.T) {
		f := fresh("e03")
		place(f, "e03-hold")
		r := request(f, "e03-export")
		approved(r)
		// Pause the package assembled by the production export path immediately
		// before PublishExport, then revoke the persisted grant.
		entered, resume := make(chan struct{}), make(chan struct{})
		h.ex.BeforePublish = func(packageBytes []byte) {
			h.ex.BeforePublish = nil
			if len(packageBytes) == 0 {
				panic("production export assembled an empty package")
			}
			close(entered)
			<-resume
		}
		defer func() { h.ex.BeforePublish = nil }()
		publishDone := make(chan error, 1)
		go func() {
			_, e := h.ex.Generate(ctx, requester, r.ID)
			publishDone <- e
		}()
		<-entered
		if _, e := ws.Exec(ctx, `DELETE FROM tenant_roles WHERE tenant_id=$1 AND user_id=$2 AND role=$3`, tenant, requester.UserID, store.RoleRecordsOfficer); e != nil {
			close(resume)
			t.Fatal(e)
		}
		if _, e := ws.Exec(ctx, `SELECT count(*) FROM tenant_roles WHERE tenant_id=$1 AND user_id=$2 AND role=$3`, tenant, requester.UserID, store.RoleRecordsOfficer); e != nil {
			close(resume)
			t.Fatal(e)
		}
		close(resume)
		if e := <-publishDone; !errors.Is(e, store.ErrForbidden) {
			t.Fatalf("E03 publication after staged revocation: expected forbidden, got %v", e)
		}
		if _, e := ws.Exec(ctx, `INSERT INTO tenant_roles(tenant_id,user_id,role) VALUES($1,$2,$3) ON CONFLICT DO NOTHING`, tenant, requester.UserID, store.RoleRecordsOfficer); e != nil {
			t.Fatal(e)
		}
		assertNoPackage(t, r.ID)
		var readyAudits int
		if e := ws.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE tenant_id=$1 AND action='export.ready' AND detail->>'export_id'=$2`, tenant, r.ID).Scan(&readyAudits); e != nil || readyAudits != 0 {
			t.Fatalf("E03 publication audit rows=%d err=%v", readyAudits, e)
		}
		g := fresh("e03b")
		place(g, "e03b-hold")
		r2 := request(g, "e03b-export")
		approved(r2)
		if _, e := h.ex.Generate(ctx, requester, r2.ID); e != nil {
			t.Fatalf("E03: authorized generation refused after restore: %v", e)
		}
		cancelExport(r2.ID)
		record("E03", map[string]any{"barrier": "PublishExport verify after package staging", "revoked_publication": "ErrForbidden", "ready_audit_rows": readyAudits, "durable_package": "absent", "authorized_control": "Generate published after grant restoration"})
	})
	run("E04-revocation-before-retrieval", func(t *testing.T) {
		f := fresh("e04")
		place(f, "e04-hold")
		r := request(f, "e04-export")
		approved(r)
		if _, e := h.ex.Generate(ctx, requester, r.ID); e != nil {
			t.Fatal(e)
		}
		_, _, manifest, pkgLen := exportState(t, r.ID)
		if pkgLen == 0 || manifest == "" {
			t.Fatalf("E04: published package not durable (bytes=%d)", pkgLen)
		}
		// Positive reviewer control before the revocation.
		if p, e := h.ex.Retrieve(ctx, reviewer, r.ID); e != nil || len(p.DirectoryJSON) == 0 || strings.TrimPrefix(p.ManifestDigest, "sha256:") != manifest {
			t.Fatalf("E04: authorized reviewer could not retrieve before revocation: %v", e)
		}
		// Production revocation boundary: the administrator path deletes the
		// exact role grant and the deletion is read back before retrieval.
		if e := auth.RevokeRole(ctx, admin, reviewer.UserID, store.RoleExportReviewer); e != nil {
			t.Fatalf("E04: role revocation refused: %v", e)
		}
		var grants int
		if e := ws.QueryRow(ctx, `SELECT count(*) FROM tenant_roles WHERE tenant_id=$1 AND user_id=$2 AND role=$3`, tenant, reviewer.UserID, store.RoleExportReviewer).Scan(&grants); e != nil || grants != 0 {
			t.Fatalf("E04: role grant persists after revocation: %d %v", grants, e)
		}
		var revokedAt, attemptedAt time.Time
		if e := ws.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&revokedAt); e != nil {
			t.Fatal(e)
		}
		restored := false
		restore := func() {
			if !restored {
				restored = true
				must(auth.SeedRole(ctx, tenant, reviewer.UserID, store.RoleExportReviewer))
			}
		}
		defer restore()
		revokedStatus := deniedRetrieval(t, reviewer, r.ID)
		if e := ws.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&attemptedAt); e != nil {
			t.Fatal(e)
		}
		if !revokedAt.Before(attemptedAt) {
			t.Fatal("E04: retrieval boundary not ordered after the persisted revocation")
		}
		if n := rejectRows(t, reviewer.UserID, r.ID); n != 1 {
			t.Fatalf("E04: export.reject receipts=%d after the revoked retrieval", n)
		}
		var deliveries int
		if e := ws.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE tenant_id=$1 AND action='export.retrieve' AND detail->>'export_id'=$2`, tenant, r.ID).Scan(&deliveries); e != nil {
			t.Fatal(e)
		}
		if deliveries != 1 {
			t.Fatalf("E04: %d delivery audit rows beyond the pre-revocation control", deliveries)
		}
		// Delivery authorization binds the export to the exact role grant
		// that approved it (r.granted_at is checked at retrieval), so the
		// re-granted reviewer is a NEW authorization: the *** package
		// stays undeliverable by design. The positive control therefore uses
		// a fresh export requested and approved under the restored grant.
		restore()
		if status := deniedRetrieval(t, reviewer, r.ID); status != revokedStatus {
			t.Fatalf("E04: re-grant changed the refusal status %d -> %d", revokedStatus, status)
		}
		if n := rejectRows(t, reviewer.UserID, r.ID); n != 2 {
			t.Fatalf("E04: export.reject receipts=%d after the re-granted retrieval", n)
		}
		if state, token, manifest2, pkgLen2 := exportState(t, r.ID); state != records.ExportReady || token != nil || manifest2 != manifest || pkgLen2 != pkgLen {
			t.Fatalf("E04: existing package changed or newly disclosed: state=%s token=%v manifest=%s bytes=%d", state, token, manifest2, pkgLen2)
		}
		g := fresh("e04b")
		place(g, "e04b-hold")
		r2 := request(g, "e04b-export")
		approved(r2)
		if _, e := h.ex.Generate(ctx, requester, r2.ID); e != nil {
			t.Fatalf("E04: fresh generation refused after re-grant: %v", e)
		}
		if p, e := h.ex.Retrieve(ctx, reviewer, r2.ID); e != nil || len(p.DirectoryJSON) == 0 {
			t.Fatalf("E04: authorized retrieval refused for the fresh grant-bound export: %v", e)
		}
		cancelExport(r2.ID)
		record("E04", map[string]any{"revoked_retrieval": fmt.Sprintf("refused at delivery authorization (handler status %d)", revokedStatus), "bytes_delivered_to_revoked": 0, "delivery_audit_rows": deliveries, "delivery_audit_rows_note": "the single row is the pre-revocation positive control", "role_grant_rows_after_revocation": grants, "boundary_order": "revocation read back before the retrieval attempt", "reject_receipts": 2, "package_unchanged": map[string]any{"manifest_digest": manifest, "octet_length": pkgLen}, "grant_binding": "delivery checks the approving grant identity (granted_at); the re-granted role cannot deliver the revoked package", "positive_before_revocation": "delivered with the recorded manifest", "positive_after_regrant": "fresh export delivered under the restored grant"})
	})
	run("E05-interrupted-generation", func(t *testing.T) {
		f := fresh("e05")
		place(f, "e05-hold")
		r := request(f, "e05-export")
		approved(r)
		_, check := rs.ExportSnapshotCallbacks(requester.TenantID, requester.UserID)
		_, token, e := rs.Store.BeginExport(ctx, requester, requester.TenantID, r.ID, 2*time.Minute, check)
		if e != nil {
			t.Fatal(e)
		}
		// The generation worker is interrupted after acquiring the durable
		// lease and before publication: no package may exist.
		state, storedToken, manifest, pkgLen := exportState(t, r.ID)
		var leaseUntil time.Time
		if e := ws.QueryRow(ctx, `SELECT lease_until FROM scoped_exports WHERE tenant_id=$1 AND id=$2`, tenant, r.ID).Scan(&leaseUntil); e != nil {
			t.Fatal(e)
		}
		if state != records.ExportGenerating || pkgLen != 0 || manifest != "" || storedToken == nil || *storedToken != token || !leaseUntil.After(time.Now()) {
			t.Fatalf("E05: interrupted generation left state=%s token=%v lease=%s manifest=%s bytes=%d", state, storedToken, leaseUntil, manifest, pkgLen)
		}
		// Nothing is deliverable while the attempt is open.
		if status := deniedRetrieval(t, reviewer, r.ID); status != 404 && status != 409 {
			t.Fatalf("E05: open attempt refused with unexpected handler status %d", status)
		}
		if n := rejectRows(t, reviewer.UserID, r.ID); n != 1 {
			t.Fatalf("E05: export.reject receipts=%d for the open attempt", n)
		}
		// A second generation attempt must not win while the lease is held.
		if _, e := h.ex.Generate(ctx, requester, r.ID); e == nil {
			t.Fatal("E05: second generation attempt won while lease held")
		}
		if state2, token2, _, bytes2 := exportState(t, r.ID); state2 != records.ExportGenerating || token2 == nil || *token2 != token || bytes2 != 0 {
			t.Fatalf("E05: refused second attempt changed durable state: state=%s token=%v bytes=%d", state2, token2, bytes2)
		}
		// The recorded attempt failure is the durable recovery layer (the
		// same record the Generate error path writes).
		if e := rs.Store.RecordExportAttemptFailure(ctx, requester, r.ID, token, "readback"); e != nil {
			t.Fatal(e)
		}
		if state3, token3, _, bytes3 := exportState(t, r.ID); state3 != records.ExportApproved || token3 != nil || bytes3 != 0 {
			t.Fatalf("E05: recorded attempt failure left state=%s token=%v bytes=%d", state3, token3, bytes3)
		}
		if _, e := h.ex.Generate(ctx, requester, r.ID); e != nil {
			t.Fatalf("E05: generation did not recover after attempt failure: %v", e)
		}
		state4, token4, manifest4, bytes4 := exportState(t, r.ID)
		if state4 != records.ExportReady || token4 != nil || manifest4 == "" || bytes4 == 0 {
			t.Fatalf("E05: recovered generation state=%s token=%v manifest=%s bytes=%d", state4, token4, manifest4, bytes4)
		}
		if p, e := h.ex.Retrieve(ctx, reviewer, r.ID); e != nil || len(p.DirectoryJSON) == 0 {
			t.Fatalf("E05: recovered package not deliverable: %v", e)
		}
		cancelExport(r.ID)
		record("E05", map[string]any{"fault_boundary": "worker interrupted after BeginExport took the durable lease and before publication", "interrupted_state": state, "attempt_token_durable": true, "lease_until": leaseUntil, "open_attempt_retrieval": "refused, no bytes, export.reject receipt written", "second_attempt_while_leased": "refused; durable state unchanged", "recorded_failure_state": records.ExportApproved, "recovery": "fresh generation published after RecordExportAttemptFailure", "recovered_state": map[string]any{"state": records.ExportReady, "attempt_token": nil, "manifest_digest": manifest4, "octet_length": bytes4}, "recovered_package_deliverable": true})
	})
	run("E06-failed-publication-audit", func(t *testing.T) {
		f := fresh("e06")
		place(f, "e06-hold")
		r := request(f, "e06-export")
		approved(r)
		// Controlled fault at the DB boundary: the required export.ready
		// custody audit write fails inside the publication transaction, so
		// the whole publication must roll back.
		if _, e := owner.Exec(ctx, `CREATE OR REPLACE FUNCTION c09_e06_audit_fail() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'c09 E06 injected publication-audit failure'; END $$`); e != nil {
			t.Fatal(e)
		}
		if _, e := owner.Exec(ctx, `CREATE TRIGGER c09_e06 BEFORE INSERT ON audit_log FOR EACH ROW WHEN (new.action = 'export.ready') EXECUTE FUNCTION c09_e06_audit_fail()`); e != nil {
			t.Fatal(e)
		}
		drop := func() {
			_, _ = owner.Exec(ctx, `DROP TRIGGER IF EXISTS c09_e06 ON audit_log`)
			_, _ = owner.Exec(ctx, `DROP FUNCTION IF EXISTS c09_e06_audit_fail()`)
		}
		defer drop()
		if _, e := h.ex.Generate(ctx, requester, r.ID); e == nil {
			t.Fatal("E06: publication acknowledged without the required custody audit")
		}
		var state string
		var pkg *string
		if e := ws.QueryRow(ctx, `SELECT state, package_bytes::text FROM scoped_exports WHERE tenant_id=$1 AND id=$2`, tenant, r.ID).Scan(&state, &pkg); e != nil {
			t.Fatal(e)
		}
		if state == records.ExportReady || (pkg != nil && *pkg != "") {
			t.Fatalf("E06: failed audit left a deliverable package (state=%s)", state)
		}
		if p, e := h.ex.Retrieve(ctx, reviewer, r.ID); e == nil || len(p.DirectoryJSON) != 0 {
			t.Fatalf("E06: package delivered after failed publication audit")
		}
		drop()
		if _, e := h.ex.Generate(ctx, requester, r.ID); e != nil {
			t.Fatalf("E06: generation did not recover after audit fault cleared: %v", e)
		}
		if p, e := h.ex.Retrieve(ctx, reviewer, r.ID); e != nil || len(p.DirectoryJSON) == 0 {
			t.Fatalf("E06: recovered package not deliverable: %v", e)
		}
		record("E06", map[string]any{"audit_fault": "export.ready trigger on audit_log", "state_after_fault": state, "package_bytes_after_fault": pkg == nil, "recovery": "published after fault cleared"})
	})
	run("E07-stale-generation-worker", func(t *testing.T) {
		f := fresh("e07")
		place(f, "e07-hold")
		r := request(f, "e07-export")
		approved(r)
		_, check := rs.ExportSnapshotCallbacks(tenant, requester.UserID)
		first, staleToken, e := rs.Store.BeginExport(ctx, requester, tenant, r.ID, 100*time.Millisecond, check)
		if e != nil {
			t.Fatal(e)
		}
		time.Sleep(300 * time.Millisecond)
		if _, e := rs.Store.CleanupExports(ctx, tenant); e != nil {
			t.Fatal(e)
		}
		entered, resume := make(chan struct{}), make(chan struct{})
		var currentPkg []byte
		h.ex.BeforePublish = func(packageBytes []byte) {
			if len(packageBytes) == 0 {
				panic("production export assembled an empty current package")
			}
			currentPkg = append([]byte(nil), packageBytes...)
			close(entered)
			<-resume
		}
		defer func() { h.ex.BeforePublish = nil }()
		secondDone := make(chan error, 1)
		go func() {
			_, e := h.ex.Generate(ctx, requester, r.ID)
			secondDone <- e
		}()
		<-entered
		// The old worker reaches the same publication boundary while the new
		// worker is paused after staging. Its stale token must lose to the
		// current generation.
		var state string
		var currentDBToken *string
		var pkg []byte
		if e := ws.QueryRow(ctx, `SELECT state, attempt_token, package_bytes FROM scoped_exports WHERE tenant_id=$1 AND id=$2`, tenant, r.ID).Scan(&state, &currentDBToken, &pkg); e != nil {
			close(resume)
			t.Fatal(e)
		}
		if currentDBToken == nil {
			close(resume)
			t.Fatal("E07 current generation did not acquire an attempt token")
		}
		currentToken := *currentDBToken
		_, staleErr := rs.Store.PublishExport(ctx, requester, tenant, r.ID, staleToken, first.SnapshotDigest, strings.Repeat("a", 64), []byte("stale generation"), func([]byte, string, string) error { return nil }, check)
		if !errors.Is(staleErr, records.ErrExportConflict) {
			close(resume)
			t.Fatalf("E07 stale attempt error=%v", staleErr)
		}
		if state != records.ExportGenerating || currentDBToken == nil || *currentDBToken != currentToken || len(pkg) != 0 {
			close(resume)
			t.Fatalf("E07 while second paused: state=%s current-token=%v package-bytes=%d", state, currentDBToken != nil && *currentDBToken == currentToken, len(pkg))
		}
		close(resume)
		if e := <-secondDone; e != nil {
			t.Fatalf("E07 current publication: %v", e)
		}
		if e := ws.QueryRow(ctx, `SELECT state, attempt_token, package_bytes FROM scoped_exports WHERE tenant_id=$1 AND id=$2`, tenant, r.ID).Scan(&state, &currentDBToken, &pkg); e != nil {
			t.Fatal(e)
		}
		// The current generation went through production Generate; the durable
		// package must be exactly the bytes the production path assembled, and
		// never the stale worker's bytes.
		if state != records.ExportReady || currentDBToken != nil || len(currentPkg) == 0 || !bytes.Equal(pkg, currentPkg) || bytes.Equal(pkg, []byte("stale generation")) {
			t.Fatalf("E07 winner readback: state=%s token-cleared=%v package-bytes=%d production-bytes=%d", state, currentDBToken == nil, len(pkg), len(currentPkg))
		}
		var readyAudits int
		if e := ws.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE tenant_id=$1 AND action='export.ready' AND detail->>'export_id'=$2`, tenant, r.ID).Scan(&readyAudits); e != nil || readyAudits != 1 {
			t.Fatalf("E07 ready audit rows=%d err=%v", readyAudits, e)
		}
		if p, e := h.ex.Retrieve(ctx, reviewer, r.ID); e != nil || len(p.DirectoryJSON) == 0 || string(p.DirectoryJSON) != string(pkg) {
			t.Fatalf("E07 only current production package retrievable: bytes=%d durable=%d err=%v", len(p.DirectoryJSON), len(pkg), e)
		}
		cancelExport(r.ID)
		record("E07", map[string]any{"expired_first_lease_reconciled": true, "first_token": staleToken, "second_current_token": currentToken, "stale_attempt": "ErrExportConflict", "attempt_token_state_readbacks": "generating/current then ready/cleared", "ready_audit_rows": readyAudits, "retrievable_package": "second complete generation only", "current_package_source": "production Generate path (bytes verified against the BeforePublish seam)", "current_package_bytes": len(currentPkg)})
	})
	run("E08-expired-and-cancelled-retrieval", func(t *testing.T) {
		f := fresh("e08")
		place(f, "e08-hold")
		r := request(f, "e08-cancelled")
		approved(r)
		if _, e := h.ex.Generate(ctx, requester, r.ID); e != nil {
			t.Fatal(e)
		}
		if e := rs.Store.CancelExport(ctx, requester, tenant, r.ID); e != nil {
			t.Fatalf("E08: cancel refused: %v", e)
		}
		if state, token, _, bytes := exportState(t, r.ID); state != records.ExportCancelled || token != nil || bytes != 0 {
			t.Fatalf("E08: cancelled export state=%s token=%v bytes=%d", state, token, bytes)
		}
		cancelledStatus := deniedRetrieval(t, reviewer, r.ID)
		if cancelledStatus != 404 {
			t.Fatalf("E08: cancelled retrieval refused with handler status %d", cancelledStatus)
		}
		var deliveries int
		if e := ws.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE tenant_id=$1 AND action='export.retrieve' AND detail->>'export_id'=$2`, tenant, r.ID).Scan(&deliveries); e != nil {
			t.Fatal(e)
		}
		if deliveries != 0 {
			t.Fatalf("E08: %d delivery audit rows for cancelled package", deliveries)
		}
		if n := rejectRows(t, reviewer.UserID, r.ID); n != 1 {
			t.Fatalf("E08: export.reject receipts=%d for the cancelled export", n)
		}
		g := fresh("e08b")
		place(g, "e08b-hold")
		r2 := request(g, "e08-expired")
		approved(r2)
		if _, e := h.ex.Generate(ctx, requester, r2.ID); e != nil {
			t.Fatal(e)
		}
		// Documented fixture time control: force the publication window of
		// the synthetic export row past expiry (no native protection or
		// product clock is altered).
		if _, e := ws.Exec(ctx, `UPDATE scoped_exports SET expires_at = now() - interval '1 second' WHERE tenant_id=$1 AND id=$2`, tenant, r2.ID); e != nil {
			t.Fatal(e)
		}
		_, _, manifest2, pkgLen2 := exportState(t, r2.ID)
		if pkgLen2 == 0 {
			t.Fatal("E08: expired fixture has no published package")
		}
		expiredStatus := deniedRetrieval(t, reviewer, r2.ID)
		if expiredStatus != 404 {
			t.Fatalf("E08: expired retrieval refused with handler status %d", expiredStatus)
		}
		if e := ws.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE tenant_id=$1 AND action='export.retrieve' AND detail->>'export_id'=$2`, tenant, r2.ID).Scan(&deliveries); e != nil {
			t.Fatal(e)
		}
		if deliveries != 0 {
			t.Fatalf("E08: %d delivery audit rows for expired package", deliveries)
		}
		if n := rejectRows(t, reviewer.UserID, r2.ID); n != 1 {
			t.Fatalf("E08: export.reject receipts=%d for the expired export", n)
		}
		if _, e := rs.Store.CleanupExports(ctx, tenant); e != nil {
			t.Fatalf("E08: production cleanup refused: %v", e)
		}
		state5, token5, manifest3, pkgLen3 := exportState(t, r2.ID)
		// Production cleanup expires the package and NULLs package_bytes; the
		// manifest digest stays on the row as the audit identity of what was
		// purged. Nothing retrievable survives the lifecycle gate plus cleanup.
		if state5 != records.ExportExpired || token5 != nil || manifest3 != manifest2 || pkgLen3 != 0 {
			t.Fatalf("E08: expired lifecycle state=%s token=%v manifest=%s bytes=%d (was %s/%d)", state5, token5, manifest3, pkgLen3, manifest2, pkgLen2)
		}
		record("E08", map[string]any{"cancelled_retrieval": fmt.Sprintf("refused via production CancelExport (handler status %d)", cancelledStatus), "expired_retrieval": fmt.Sprintf("refused after the documented expires_at control (handler status %d)", expiredStatus), "delivery_audit_rows": 0, "reject_receipts": map[string]int{"cancelled": 1, "expired": 1}, "lifecycle_states": map[string]string{"cancelled": records.ExportCancelled, "expired_after_cleanup": records.ExportExpired}, "post_expiry_cleanup": map[string]any{"manifest_digest_retained": manifest2, "octet_length_before": pkgLen2, "octet_length_after": pkgLen3, "package_bytes_purged": pkgLen3 == 0}})
	})
	// Receipt rows for the matrix operations covered by the ported CONC
	// machinery above (each PASS is gated by that case's assertions).
	record("E01", map[string]any{"cases": "CONC-06 scope-change-vs-approval (sequential and concurrent)", "boundary": "approval transaction vs concurrent scope revision, block observed", "outcome": "stale-scope approval refused; no durable package"})
	record("E02", map[string]any{"cases": "CONC-03 release-vs-generation (sequential and concurrent)", "boundary": "generation publication vs concurrent hold release", "outcome": "generation refused under a no-longer-authoritative scope; no package"})
	return results
}

// c09P05Child is the interrupted disposal worker for P05: a separate
// test-binary process that runs the production FinishPurge against the plan
// the parent committed and exits 70 immediately after the first exact-version
// deletion is confirmed absent by a native readback. The parent holds the
// single-instance fence, so the child's backend is unsigned (read-only
// enumeration of the turn's versions, which is all FinishPurge asks of the
// evidence backend; the plan and dispositions are workspace transactions and
// the deletes are native storage operations).
func c09P05Child(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	c := config.Load()
	sc := c.RetentionS3
	secret, err := sizedRead(sc.RecordsSecretFile, 1024, true)
	if err != nil {
		t.Fatal(err)
	}
	native, err := s3transport.New(s3transport.Config{Endpoint: sc.Endpoint, Region: sc.Region, Bucket: sc.Bucket, AccessKeyID: sc.RecordsAccessKey, SecretAccessKey: strings.TrimSpace(string(secret))})
	if err != nil {
		t.Fatal(err)
	}
	b, err := evidence.NewRetentionBackend(evidence.RetentionOptions{Store: native, Deployment: sc.Deployment + "-c09-race", Bucket: sc.Bucket, TrustedCommitKey: mustHex(t, sc.CommitKey)})
	if err != nil {
		t.Fatal(err)
	}
	ws, err := pgxpool.New(ctx, c.DatabaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()
	raw, err := os.ReadFile(os.Getenv("C09_P05_CHILD_INPUT"))
	if err != nil {
		t.Fatal(err)
	}
	var in struct{ Tenant, Turn, User, Proof string }
	if err := json.Unmarshal(raw, &in); err != nil {
		t.Fatal(err)
	}
	actor := store.Principal{TenantID: in.Tenant, UserID: in.User}
	rs := &records.Service{Store: &records.Store{DB: ws}, Backend: b, Storage: native, Retained: true}
	rs.Hooks.AfterStorageDelete = func(key, version string, err error) {
		if err != nil {
			t.Fatalf("P05 worker: first delete failed: %v", err)
		}
		if herr := native.Head(ctx, key, version); !errors.Is(herr, s3transport.ErrObjectAbsent) {
			t.Fatalf("P05 worker: deleted version still present: %v", herr)
		}
		proof, _ := json.MarshalIndent(map[string]any{"pid": os.Getpid(), "exit_code": 70, "stage": "after_first_exact_version_delete", "deleted_key": key, "deleted_version": version, "native_readback": "absent"}, "", " ")
		if werr := os.WriteFile(in.Proof, append(proof, '\n'), 0600); werr != nil {
			t.Fatal(werr)
		}
		os.Exit(70)
	}
	if outcome, _, e := rs.FinishPurge(ctx, &actor, in.Turn); e == nil {
		t.Fatalf("P05 worker: disposal completed without reaching the crash boundary: %s", outcome)
	} else {
		t.Fatalf("P05 worker: FinishPurge: %v", e)
	}
}
