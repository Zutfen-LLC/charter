//go:build retention_drill

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Zutfen-LLC/charter/internal/config"
	"github.com/Zutfen-LLC/charter/internal/evidence"
	"github.com/Zutfen-LLC/charter/internal/evidence/s3transport"
	"github.com/Zutfen-LLC/charter/internal/oidc/syntheticidp"
	"github.com/Zutfen-LLC/charter/internal/sharepoint"
	"github.com/Zutfen-LLC/charter/internal/store"
	"github.com/jackc/pgx/v5/pgxpool"
)

// TestC09IntegratedGovernancePilot exercises the production HTTP composition
// against fresh synthetic PostgreSQL and the retained native storage profile.
func TestC09IntegratedGovernancePilot(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	c := config.Load()
	if c.EvidenceBackend != config.EvidenceBackendRetentionS3 || c.RetentionS3.RecordsAccessKey == "" || c.RetentionS3.RecordsSecretFile == "" {
		t.Fatal("C09 requires retained profile and records-scoped storage")
	}
	must(validateLabConfig(c.Addr, c.RetentionS3))
	must(validateSyntheticDatabases(c))
	ownerDSN := os.Getenv("CHARTER_DRILL_OWNER_DSN")
	if _, err := labDSN(ownerDSN); err != nil {
		t.Fatal(err)
	}
	owner, err := pgxpool.New(ctx, ownerDSN)
	must(err)
	defer owner.Close()
	must(owner.Ping(ctx))
	var blank bool
	must(owner.QueryRow(ctx, "SELECT NOT EXISTS (SELECT 1 FROM tenants)").Scan(&blank))
	if !blank {
		t.Fatal("C09 requires a fresh empty synthetic database")
	}
	root := os.Getenv("CHARTER_DRILL_OUTPUT")
	if root == "" {
		t.Fatal("CHARTER_DRILL_OUTPUT not set")
	}
	if err := os.MkdirAll(root, 0700); err != nil {
		t.Fatal(err)
	}
	runC09Workflow(t, ctx, c, owner, root)
}

type c09HTTPResult struct {
	Status int    `json:"status"`
	Digest string `json:"response_sha256"`
	Bytes  int    `json:"response_bytes"`
	Body   []byte `json:"-"`
}

func runC09Workflow(t *testing.T, ctx context.Context, c config.Config, owner *pgxpool.Pool, root string) {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	var invocationCount atomic.Int64
	idp := syntheticidp.New("charter-c09-drill", "synthetic-c09")
	defer idp.Server.Close()
	st := store.Store{DB: owner}
	tenant, err := st.CreateTenant(ctx, idp.Issuer, "synthetic-c09", "synthetic C09 qualification")
	must(err)
	users := map[string]string{}
	for _, name := range []string{"custodian", "records", "records-disposal", "reviewer", "other-reviewer", "admin", "operator", "member-b", "unauthorized"} {
		id, e := st.CreateUser(ctx, tenant, name, "synthetic "+name)
		must(e)
		users[name] = id
	}
	for name, roles := range map[string][]string{"records": {store.RoleRecordsOfficer, store.RoleExportReviewer}, "records-disposal": {store.RoleRecordsOfficer}, "reviewer": {store.RoleExportReviewer}, "other-reviewer": {store.RoleExportReviewer}, "admin": {store.RoleTenantAdmin}, "operator": {store.RoleOperator}} {
		for _, role := range roles {
			must(st.SeedRole(ctx, tenant, users[name], role))
		}
	}
	projectA, err := st.CreateProject(ctx, tenant, "synthetic C09 project A")
	must(err)
	projectB, err := st.CreateProject(ctx, tenant, "synthetic C09 project B")
	must(err)
	projectBudget, err := st.CreateProject(ctx, tenant, "synthetic C09 exhausted budget control")
	must(err)
	foreignTenant, err := st.CreateTenant(ctx, idp.Issuer, "synthetic-c09-foreign", "foreign control")
	must(err)
	foreignUser, err := st.CreateUser(ctx, foreignTenant, "foreign", "synthetic foreign control")
	must(err)
	foreignProject, err := st.CreateProject(ctx, foreignTenant, "foreign project")
	must(err)
	must(st.SeedMember(ctx, foreignTenant, foreignProject, foreignUser))
	var matterA string
	must(owner.QueryRow(ctx, `SELECT matter_id::text FROM projects WHERE id=$1`, projectA).Scan(&matterA))
	for _, project := range []string{projectA, projectB} {
		member := "custodian"
		if project == projectB {
			member = "member-b"
		}
		must(st.SeedMember(ctx, tenant, project, users[member]))
		must((evidence.PG{DB: owner}).SetPolicy(ctx, evidence.BudgetPolicy{TenantID: tenant, ProjectID: project, LocalOnly: project == projectB, AllowedModels: []string{"det-a", "hosted-test"}, ProjectCap: 10000000}))
	}
	must(st.SeedMember(ctx, tenant, projectBudget, users["custodian"]))
	must((evidence.PG{DB: owner}).SetPolicy(ctx, evidence.BudgetPolicy{TenantID: tenant, ProjectID: projectBudget, LocalOnly: true, AllowedModels: []string{"det-a"}, ProjectCap: 1}))
	must((evidence.PG{DB: owner}).SetPolicy(ctx, evidence.BudgetPolicy{TenantID: foreignTenant, ProjectID: foreignProject, LocalOnly: true, AllowedModels: []string{"det-a"}, ProjectCap: 10000000}))
	connector, fixture, err := c06RetainedSource(tenant, projectA, users["custodian"])
	must(err)
	c.OIDC = config.OIDC{Issuer: idp.Issuer, JWKSURL: idp.JWKSURL(), Audience: "charter-c09-drill", TenantID: "synthetic-c09", RequiredScope: "charter.access", AllowInsecureLoopback: true}
	client := &http.Client{Timeout: 105 * time.Second, Transport: &http.Transport{Proxy: nil}}
	addr := "http://" + c.Addr
	observe := func() { invocationCount.Add(1) }
	stop, err := startC09Pilot(ctx, c, connector, client, addr, observe)
	must(err)
	defer func() { must(stop()) }()
	tokens := map[string]string{}
	for name := range users {
		tokens[name] = idp.Token(name)
	}
	tokens["foreign"] = idp.Mint(syntheticidp.Claims{Subject: "foreign", Tenant: "synthetic-c09-foreign"})
	do := func(method, path, actor, key string, payload any, want int) c09HTTPResult {
		t.Helper()
		var b []byte
		if payload != nil {
			var e error
			b, e = json.Marshal(payload)
			must(e)
		}
		req, e := http.NewRequestWithContext(ctx, method, addr+path, bytes.NewReader(b))
		must(e)
		req.Header.Set("Authorization", "Bearer "+tokens[actor])
		req.Header.Set("Content-Type", "application/json")
		if key != "" {
			req.Header.Set("Idempotency-Key", key)
		}
		resp, e := client.Do(req)
		must(e)
		defer resp.Body.Close()
		body, e := io.ReadAll(io.LimitReader(resp.Body, (32<<20)+1))
		must(e)
		if resp.StatusCode != want {
			t.Fatalf("%s %s actor=%s request=%s got %d want %d (body bytes %d)", method, path, actor, key, resp.StatusCode, want, len(body))
		}
		if want >= 400 && (len(body) > 512 || bytes.Contains(body, []byte("manifest.json"))) {
			t.Fatal("denial disclosed package data")
		}
		sum := sha256.Sum256(body)
		return c09HTTPResult{Status: resp.StatusCode, Digest: "sha256:" + hex.EncodeToString(sum[:]), Bytes: len(body), Body: body}
	}
	parse := func(r c09HTTPResult) map[string]any { var m map[string]any; must(json.Unmarshal(r.Body, &m)); return m }
	started := time.Now().UTC()
	hold := parse(do("POST", "/v1/holds", "records", "c09-hold", map[string]any{"matter_id": matterA, "custodian_ids": []string{users["custodian"]}, "reason": "synthetic C09 hold"}, 200))
	if hold["state"] != "effective" {
		t.Fatalf("hold not effective: %v", hold)
	}
	sourceReq := map[string]any{"input": "synthetic C09 held work", "sharepoint_sources": []any{map[string]any{"document_id": "sp-original-doc", "version": "1.0", "offset": 8, "length": 21}}}
	localA := parse(do("POST", "/v1/projects/"+projectA+"/model-calls", "custodian", "c09-local-a", sourceReq, 200))
	if localA["turn_id"] == nil {
		t.Fatal("local turn missing identity")
	}
	hold2 := parse(do("POST", "/v1/holds", "records", "c09-hold-overlap", map[string]any{"matter_id": matterA, "custodian_ids": []string{users["custodian"]}, "reason": "synthetic C09 independent overlapping hold"}, 200))
	if hold2["state"] != "effective" || hold2["id"] == hold["id"] {
		t.Fatal("independent overlapping hold not effective")
	}
	// A05: revoke source permission at the fixture boundary and ensure no
	// second source-bearing call reaches either adapter.
	fixture.Grant("sp-original-doc", "synthetic-delegate", false)
	beforeDeniedSource := invocationCount.Load()
	do("POST", "/v1/projects/"+projectA+"/model-calls", "custodian", "c09-source-revoked", sourceReq, 404)
	if invocationCount.Load() != beforeDeniedSource {
		t.Fatal("revoked source request reached a provider adapter")
	}
	fixture.Grant("sp-original-doc", "synthetic-delegate", true)
	hosted := parse(do("POST", "/v1/projects/"+projectA+"/model-calls", "custodian", "c09-hosted", map[string]any{"input": "synthetic hosted C09 work", "model_id": "hosted-test", "sharepoint_sources": sourceReq["sharepoint_sources"]}, 200))
	if hosted["turn_id"] == nil || invocationCount.Load() != 2 {
		t.Fatalf("local and hosted adapter invocations = %d, want 2", invocationCount.Load())
	}
	policyB := func(id string) any { return map[string]any{"input": "synthetic local-only test", "model_id": id} }
	bLocal := parse(do("POST", "/v1/projects/"+projectB+"/model-calls", "member-b", "c09-b-local", policyB("det-a"), 200))
	before := invocationCount.Load()
	do("POST", "/v1/projects/"+projectB+"/model-calls", "member-b", "c09-b-hosted", policyB("hosted-test"), 403)
	if invocationCount.Load() != before {
		t.Fatal("local-only refusal invoked hosted provider")
	}
	// A04: the one-unit project cap cannot admit the request estimate.
	before = invocationCount.Load()
	do("POST", "/v1/projects/"+projectBudget+"/model-calls", "custodian", "c09-budget-exhausted", map[string]any{"input": "synthetic budget boundary"}, 403)
	if invocationCount.Load() != before {
		t.Fatal("budget refusal invoked an adapter")
	}
	var budgetReservations int
	must(owner.QueryRow(ctx, `SELECT count(*) FROM evidence_budget_reservations WHERE tenant_id=$1 AND project_id=$2`, tenant, projectBudget).Scan(&budgetReservations))
	if budgetReservations != 0 {
		t.Fatalf("budget-denied turn created %d reservations", budgetReservations)
	}
	// Exercise actual successful-call accounting on Project B.
	usage, e := (evidence.PG{DB: owner}).Summary(ctx, tenant, projectB)
	must(e)
	if usage.Remaining <= 0 || usage.Settled <= 0 || usage.Outstanding != 0 {
		t.Fatal("budget control did not retain positive balance")
	}
	// Source edit and deletion are confined to the synthetic upstream fixture.
	fixture.Put(sharepoint.Document{Metadata: sharepoint.Metadata{TenantID: "synthetic-ms-tenant", SiteID: "synthetic-site", LibraryID: "synthetic-library", DocumentID: "sp-original-doc", Version: "2.0", ETag: "synthetic-etag-2"}, Content: []byte("changed synthetic C09 source v2")})
	fixture.Delete("sp-original-doc")
	// Workspace removal and revocation through production HTTP routes.
	chat, err := st.CreateArtifact(ctx, tenant, projectA, "synthetic C09 chat", "not retained chat")
	must(err)
	do("DELETE", "/v1/artifacts/"+chat, "custodian", "", nil, 204)
	do("DELETE", "/v1/projects/"+projectA, "admin", "", nil, 204)
	do("POST", "/v1/users/"+users["custodian"]+"/disable", "admin", "", nil, 204)
	for _, actor := range []string{"admin", "operator", "member-b", "unauthorized"} {
		do("GET", "/v1/projects/"+projectA+"/artifacts", actor, "", nil, 404)
		do("GET", "/v1/retention/items/"+localA["turn_id"].(string)+"/events", actor, "", nil, 403)
	}
	do("GET", "/v1/projects/"+projectA+"/artifacts", "custodian", "", nil, 403)
	do("GET", "/v1/retention/items/"+localA["turn_id"].(string)+"/events", "custodian", "", nil, 403)
	do("GET", "/v1/projects", "foreign", "", nil, 401)
	// The supported sweep discovers newly captured native admissions in the
	// lifecycle catalog. Pre-existing holds protect new versions at write time
	// but do not create the catalog row used by export snapshot selection.
	do("POST", "/v1/retention/sweep", "records", "", nil, 200)
	do("GET", "/v1/retention/items/"+localA["turn_id"].(string)+"/events", "records", "", nil, 200)
	do("GET", "/v1/retention/items/"+bLocal["turn_id"].(string)+"/events", "records", "", nil, 403)
	// Export is requested after held capture and workspace deletion.
	start := started.Add(-time.Second)
	end := time.Now().UTC().Add(time.Second)
	exportReq := map[string]any{"project_id": projectA, "matter_id": matterA, "custodian_ids": []string{users["custodian"]}, "window_start": start.Format(time.RFC3339Nano), "window_end": end.Format(time.RFC3339Nano), "reason": "synthetic C09 review"}
	do("POST", "/v1/exports", "admin", "", exportReq, 403)
	do("POST", "/v1/exports", "operator", "", exportReq, 403)
	do("POST", "/v1/exports", "reviewer", "", exportReq, 403)
	requested := parse(do("POST", "/v1/exports", "records", "c09-export", exportReq, 200))
	exportID := requested["export_id"].(string)
	path := "/v1/exports/" + exportID
	do("GET", path+"/package", "reviewer", "", nil, 404)
	approval := map[string]any{"snapshot_digest": requested["snapshot_digest"]}
	do("POST", path+"/approve", "records", "", approval, 409)
	approved := parse(do("POST", path+"/approve", "reviewer", "", approval, 200))
	if approved["state"] != "approved" {
		t.Fatal("independent reviewer approval absent")
	}
	ready := parse(do("POST", path+"/generate", "records", "", nil, 200))
	anchor, ok := ready["manifest_digest"].(string)
	if !ok || !strings.HasPrefix(anchor, "sha256:") {
		t.Fatal("trusted manifest anchor missing")
	}
	do("GET", path+"/package", "admin", "", nil, 403)
	do("GET", path+"/package", "operator", "", nil, 403)
	do("GET", path+"/package", "other-reviewer", "", nil, 404)
	do("GET", "/v1/exports/"+exportID+"/package", "foreign", "", nil, 401)
	got := do("GET", path+"/package", "reviewer", "", nil, 200)
	if got.Digest == "" {
		t.Fatal("retrieval receipt digest missing")
	}
	// Keep the complete native response body as the wire package; the independently
	// controlled anchor is derived from the publication response, never retrieval.
	must(os.WriteFile(filepath.Join(root, "c09-transport.json"), got.Body, 0600))
	anchorBytes := []byte(anchor + "\n")
	must(os.WriteFile(filepath.Join(root, "c09-anchor.txt"), anchorBytes, 0600))
	var files map[string][]byte
	must(json.Unmarshal(got.Body, &files))
	if files["events/"+bLocal["turn_id"].(string)+".jsonl"] != nil {
		t.Fatal("other-project turn escaped scope")
	}
	if len(files) == 0 {
		t.Fatal("empty transport package")
	}
	// Corroborate retained record chain and exact source fixture version using native reader.
	secret, e := sizedRead(c.RetentionS3.RecordsSecretFile, 1024, true)
	must(e)
	native, e := s3transport.New(s3transport.Config{Endpoint: c.RetentionS3.Endpoint, Region: c.RetentionS3.Region, Bucket: c.RetentionS3.Bucket, AccessKeyID: c.RetentionS3.RecordsAccessKey, SecretAccessKey: strings.TrimSpace(string(secret))})
	must(e)
	backend, e := evidence.NewRetentionBackend(evidence.RetentionOptions{Store: native, Deployment: c.RetentionS3.Deployment, Bucket: c.RetentionS3.Bucket, TrustedCommitKey: mustHex(t, c.RetentionS3.CommitKey)})
	must(e)
	turn := localA["turn_id"].(string)
	events, e := backend.Load(ctx, tenant, turn)
	must(e)
	if e := backend.VerifyRetainedTurn(ctx, tenant, turn, events); e != nil {
		t.Fatal(e)
	}
	refs, e := backend.TurnVersionRefs(ctx, tenant, turn)
	must(e)
	objects, e := backend.LoadRetainedObjects(ctx, tenant, turn, events)
	must(e)
	if len(refs) == 0 || len(objects) == 0 {
		t.Fatal("native retained versions missing")
	}
	var allHeldRefs []evidence.VersionRef
	for _, heldTurn := range []string{turn, hosted["turn_id"].(string)} {
		physical, e := backend.TurnVersionRefs(ctx, tenant, heldTurn)
		must(e)
		allHeldRefs = append(allHeldRefs, physical...)
		exact, e := backend.LoadExportReadback(ctx, tenant, projectA, heldTurn, physical)
		must(e)
		if !bytes.Equal(files["events/"+heldTurn+".jsonl"], append(bytes.Join(exact.CanonicalEvents, []byte{'\n'}), '\n')) {
			t.Fatal("exported event chain differs from exact native version readback")
		}
		for digest, body := range exact.Objects {
			if !bytes.Equal(files["objects/"+strings.TrimPrefix(digest, "sha256:")], body) {
				t.Fatal("exported object differs from exact native version readback")
			}
		}
		for _, ref := range physical {
			nativeHold, e := native.LegalHold(ctx, ref.Key, ref.Version)
			must(e)
			if nativeHold != "ON" {
				t.Fatalf("held exact version is not natively protected: %s", ref.Version)
			}
		}
	}
	// Source bytes must remain exactly as captured despite edit+delete.
	foundSource := false
	for _, obj := range objects {
		if bytes.Equal(obj, []byte("exact retained source")) {
			foundSource = true
		}
	}
	if !foundSource {
		t.Fatal("captured original source bytes did not survive source edit/delete")
	}
	freshPackage := func() string {
		b := parse(do("POST", "/v1/exports", "records", "c09-export-after-one-release", exportReq, 200))
		base := "/v1/exports/" + b["export_id"].(string)
		do("POST", base+"/approve", "reviewer", "", map[string]any{"snapshot_digest": b["snapshot_digest"]}, 200)
		r := parse(do("POST", base+"/generate", "records", "", nil, 200))
		digest, ok := r["manifest_digest"].(string)
		if !ok || digest == anchor {
			t.Fatal("fresh export must have an independent manifest identity")
		}
		pkg := do("GET", base+"/package", "reviewer", "", nil, 200)
		must(os.WriteFile(filepath.Join(root, "c09-replacement.json"), pkg.Body, 0600))
		must(os.WriteFile(filepath.Join(root, "c09-replacement-anchor.txt"), []byte(digest+"\n"), 0600))
		return base + "/package"
	}
	purge := func() c09HTTPResult {
		return do("POST", "/v1/retention/items/"+turn+"/purge", "records-disposal", "", nil, 200)
	}
	c09HoldAfterExport(t, ctx, root, native, do, parse,
		[2]string{hold["id"].(string), hold2["id"].(string)}, allHeldRefs,
		func() { do("POST", "/v1/retention/sweep", "records", "", nil, 200) },
		purge, purge, path+"/package", freshPackage)
	// Durable audit source and bounded lifecycle receipt.
	var auditRows []map[string]any
	rows, e := owner.Query(ctx, `SELECT action,COALESCE(actor_id::text,''),detail FROM audit_log WHERE tenant_id=$1 ORDER BY id`, tenant)
	must(e)
	for rows.Next() {
		var action, actor string
		var detail []byte
		must(rows.Scan(&action, &actor, &detail))
		auditRows = append(auditRows, map[string]any{"action": action, "actor_id": actor, "detail": json.RawMessage(detail)})
	}
	must(rows.Err())
	rows.Close()
	var placement []map[string]any
	for _, call := range []struct{ key, model, turn string }{{"c09-local-a", "det-a", turn}, {"c09-hosted", "hosted-test", hosted["turn_id"].(string)}, {"c09-b-local", "det-a", bLocal["turn_id"].(string)}} {
		var model, stage string
		var reserved, used int64
		var dispatch, unknown bool
		must(owner.QueryRow(ctx, `SELECT model_id,status,reserved_amount,actual_amount,dispatch_possible,unknown FROM evidence_budget_reservations WHERE tenant_id=$1 AND turn_id=$2 AND idempotency_key=$3`, tenant, call.turn, call.key).Scan(&model, &stage, &reserved, &used, &dispatch, &unknown))
		if model != call.model || stage != "settled" || !dispatch || unknown || used <= 0 || reserved < used {
			t.Fatalf("unexpected accounting for %s: model=%s status=%s reserved=%d settled=%d dispatch=%t unknown=%t", call.key, model, stage, reserved, used, dispatch, unknown)
		}
		placement = append(placement, map[string]any{"request": call.key, "turn_id": call.turn, "model": model, "reserved": reserved, "settled": used})
	}
	output := map[string]any{"started_at": started.Format(time.RFC3339Nano), "candidate_head": os.Getenv("C09_REPO_HEAD"), "scenarios": []map[string]any{{"id": "A01", "status": "EXERCISED", "turn_id": localA["turn_id"], "hold_id": hold["id"], "native_versions": len(refs)}, {"id": "A02", "status": "EXERCISED", "turn_id": hosted["turn_id"], "route": "hosted-test", "native_invocations": invocationCount.Load()}, {"id": "A03", "status": "EXERCISED", "local_turn_id": bLocal["turn_id"], "hosted_refusal": 403, "provider_count_unchanged": true}, {"id": "B01", "status": "EXERCISED", "source_edit_and_delete": true, "captured_source_bytes_verified": true}, {"id": "B02", "status": "EXERCISED", "chat_project_deleted_and_custodian_revoked": true}, {"id": "B03", "status": "PARTIAL", "foreign_retrieval_denied": true, "foreign_listing_denied": true, "foreign_positive_on_own_instance": "UNEXERCISED"}, {"id": "C01", "status": "EXERCISED", "export_id": exportID, "anchor": anchor, "package_bytes": len(got.Body), "reviewer": "reviewer"}, {"id": "C02", "status": "PARTIAL", "unauthorized_and_foreign_retrieval_denied": true, "unbound_and_other_project_controls": "PARTIAL"}}, "durable_audit_rows": auditRows, "budget_remaining_before_control": usage.Remaining, "accounting": placement, "trusted_anchor_sha256": evidence.SHA256(anchorBytes), "package_wire_sha256": got.Digest}
	b, e := json.MarshalIndent(output, "", "  ")
	must(e)
	must(os.WriteFile(filepath.Join(root, "c09-workflow.json"), append(b, '\n'), 0600))
}

// serveWithC09Pilot is a trusted synthetic fixture seam. It deliberately
// requires both the retained profile and the concrete in-memory connector.
func serveWithC09Pilot(ctx context.Context, cfg config.Config, connector *sharepoint.Connector, observe func()) error {
	if cfg.EvidenceBackend != config.EvidenceBackendRetentionS3 || connector == nil || !connector.Synthetic() {
		return errors.New("C09 pilot requires retained synthetic profile and synthetic connector")
	}
	return serveWithComposition(ctx, cfg, connector, true, observe)
}

func startC09Pilot(ctx context.Context, c config.Config, connector *sharepoint.Connector, client *http.Client, addr string, observe func()) (func() error, error) {
	run, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- serveWithC09Pilot(run, c, connector, observe) }()
	stop := func() error { cancel(); return <-done }
	for i := 0; i < 70; i++ {
		select {
		case err := <-done:
			cancel()
			return nil, fmt.Errorf("C09 pilot stopped before readiness: %v", err)
		default:
		}
		probe, pc := context.WithTimeout(ctx, time.Second)
		req, _ := http.NewRequestWithContext(probe, http.MethodGet, addr+"/readyz", nil)
		resp, e := client.Do(req)
		if e == nil {
			_ = resp.Body.Close()
		}
		pc()
		if e == nil && resp.StatusCode == 200 {
			return stop, nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	_ = stop()
	return nil, fmt.Errorf("C09 pilot did not become ready")
}
