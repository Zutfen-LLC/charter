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
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Zutfen-LLC/charter/internal/config"
	"github.com/Zutfen-LLC/charter/internal/evidence"
	"github.com/Zutfen-LLC/charter/internal/evidence/s3transport"
	"github.com/Zutfen-LLC/charter/internal/oidc/syntheticidp"
	"github.com/Zutfen-LLC/charter/internal/routing"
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
	foreignCfg := c
	foreignCfg.DatabaseURL = os.Getenv("CHARTER_DRILL_FOREIGN_WORKSPACE_DSN")
	foreignCfg.EvidenceDatabaseURL = os.Getenv("CHARTER_DRILL_FOREIGN_EVIDENCE_DSN")
	foreignCfg.BudgetDatabaseURL = os.Getenv("CHARTER_DRILL_FOREIGN_BUDGET_DSN")
	foreignCfg.RetentionS3.Deployment = os.Getenv("CHARTER_DRILL_FOREIGN_DEPLOYMENT")
	foreignCfg.RetentionS3.QualificationFile = os.Getenv("CHARTER_DRILL_FOREIGN_QUALIFICATION_FILE")
	if foreignCfg.DatabaseURL == "" || foreignCfg.EvidenceDatabaseURL == "" || foreignCfg.BudgetDatabaseURL == "" || foreignCfg.RetentionS3.Deployment == "" || foreignCfg.RetentionS3.QualificationFile == "" {
		t.Fatal("C09 requires pilot-provisioned foreign workspace, evidence, budget, deployment, and qualification")
	}
	must(validateSyntheticDatabases(foreignCfg))
	foreignWorkspace, err := pgxpool.New(ctx, foreignCfg.DatabaseURL)
	must(err)
	defer foreignWorkspace.Close()
	foreignOwnerDSN := os.Getenv("CHARTER_DRILL_FOREIGN_OWNER_DSN")
	if _, err := labDSN(foreignOwnerDSN); err != nil {
		t.Fatal(err)
	}
	foreignOwner, err := pgxpool.New(ctx, foreignOwnerDSN)
	must(err)
	defer foreignOwner.Close()
	must(foreignOwner.Ping(ctx))
	var invocationCount atomic.Int64
	var witnessMu sync.Mutex
	var witnesses []routing.ProviderWitness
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
	foreignStore := store.Store{DB: foreignOwner}
	foreignTenant, err := foreignStore.CreateTenant(ctx, idp.Issuer, "synthetic-c09-foreign", "foreign control")
	must(err)
	foreignUser, err := foreignStore.CreateUser(ctx, foreignTenant, "foreign", "synthetic foreign control")
	must(err)
	foreignProject, err := foreignStore.CreateProject(ctx, foreignTenant, "foreign project")
	must(err)
	must(foreignStore.SeedMember(ctx, foreignTenant, foreignProject, foreignUser))
	must(foreignStore.SeedRole(ctx, foreignTenant, foreignUser, store.RoleTenantAdmin))
	must((evidence.PG{DB: foreignOwner}).SetPolicy(ctx, evidence.BudgetPolicy{TenantID: foreignTenant, ProjectID: foreignProject, LocalOnly: false, AllowedModels: []string{"det-a", "hosted-test"}, ProjectCap: 10000000}))
	foreignArtifact, err := foreignStore.CreateArtifact(ctx, foreignTenant, foreignProject, "foreign synthetic artifact", "foreign-only-c09-canary")
	must(err)
	crossArtifact, err := st.CreateArtifact(ctx, tenant, projectA, "primary synthetic artifact", "primary-only-c09-canary")
	must(err)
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
	connector, fixture, err := c06RetainedSource(tenant, projectA, users["custodian"])
	must(err)
	c.OIDC = config.OIDC{Issuer: idp.Issuer, JWKSURL: idp.JWKSURL(), Audience: "charter-c09-drill", TenantID: "synthetic-c09", RequiredScope: "charter.access", AllowInsecureLoopback: true}
	client := &http.Client{Timeout: 105 * time.Second, Transport: &http.Transport{Proxy: nil}}
	addr := "http://" + c.Addr
	observe := func() { invocationCount.Add(1) }
	pilotStop, err := startC09Pilot(ctx, c, connector, client, addr, observe, func(w routing.ProviderWitness) {
		witnessMu.Lock()
		defer witnessMu.Unlock()
		witnesses = append(witnesses, w)
	})
	must(err)
	defer func() {
		if pilotStop != nil {
			must(pilotStop())
		}
	}()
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
		if want != 0 && resp.StatusCode != want {
			t.Fatalf("%s %s actor=%s request=%s got %d want %d (body bytes %d)", method, path, actor, key, resp.StatusCode, want, len(body))
		}
		if want >= 400 || (want == 0 && resp.StatusCode >= 400) {
			if len(body) > 512 || bytes.Contains(body, []byte("manifest.json")) || bytes.Contains(body, []byte("c09-canary-input")) || bytes.Contains(body, []byte("c09-canary-source")) || bytes.Contains(body, []byte(projectA)) || bytes.Contains(body, []byte("sp-original-doc")) {
				t.Fatalf("denial disclosed protected metadata/canary: %s %s status=%d", method, path, want)
			}
		}
		sum := sha256.Sum256(body)
		return c09HTTPResult{Status: resp.StatusCode, Digest: "sha256:" + hex.EncodeToString(sum[:]), Bytes: len(body), Body: body}
	}
	parse := func(r c09HTTPResult) map[string]any { var m map[string]any; must(json.Unmarshal(r.Body, &m)); return m }
	assertDenialAudit := func(tenantID, actorID, operation string, status int, exportID string) map[string]any {
		t.Helper()
		auditDB := owner
		if tenantID == foreignTenant {
			auditDB = foreignWorkspace
		}
		var rows int
		query := `SELECT count(*) FROM audit_log WHERE tenant_id=$1 AND actor_id=$2 AND action='export.reject' AND detail->>'operation'=$3 AND detail->>'status'=$4 AND COALESCE(detail->>'supplied_export_id','')=$5`
		must(auditDB.QueryRow(ctx, query, tenantID, actorID, operation, fmt.Sprint(status), exportID).Scan(&rows))
		if rows != 1 {
			t.Fatalf("denial audit actor=%s operation=%s status=%d export=%q rows=%d", actorID, operation, status, exportID, rows)
		}
		var raw []byte
		must(auditDB.QueryRow(ctx, `SELECT detail FROM audit_log WHERE tenant_id=$1 AND actor_id=$2 AND action='export.reject' AND detail->>'operation'=$3 AND detail->>'status'=$4 AND COALESCE(detail->>'supplied_export_id','')=$5`, tenantID, actorID, operation, fmt.Sprint(status), exportID).Scan(&raw))
		var detail map[string]any
		must(json.Unmarshal(raw, &detail))
		if len(detail) != 2 && !(exportID != "" && len(detail) == 3) {
			t.Fatalf("denial audit contains unexpected/private fields: %v", detail)
		}
		if detail["operation"] != operation || detail["status"] != float64(status) {
			t.Fatalf("denial audit mismatch: %v", detail)
		}
		if exportID != "" && detail["supplied_export_id"] != exportID {
			t.Fatalf("denial audit export correlation mismatch: %v", detail)
		}
		return detail
	}
	// The foreign composition uses the pilot-provisioned, separate workspace
	// and evidence databases so its evidence fence is independent of the main
	// instance. Keep both serving instances alive throughout the controls.
	foreignCfg.OIDC = c.OIDC
	foreignCfg.OIDC.TenantID = "synthetic-c09-foreign"
	foreignListener, err := net.Listen("tcp", "127.0.0.1:0")
	must(err)
	foreignAddr := "http://" + foreignListener.Addr().String()
	foreignCfg.Addr = foreignListener.Addr().String()
	must(foreignListener.Close())
	foreignStop, err := startC09Pilot(ctx, foreignCfg, connector, client, foreignAddr, observe, func(w routing.ProviderWitness) {
		witnessMu.Lock()
		defer witnessMu.Unlock()
		witnesses = append(witnesses, w)
	})
	must(err)
	defer func() {
		if foreignStop != nil {
			must(foreignStop())
		}
	}()
	foreignDo := func(path string, want int) c09HTTPResult {
		req, e := http.NewRequestWithContext(ctx, http.MethodGet, foreignAddr+path, nil)
		must(e)
		req.Header.Set("Authorization", "Bearer "+tokens["foreign"])
		resp, e := client.Do(req)
		must(e)
		defer resp.Body.Close()
		body, e := io.ReadAll(io.LimitReader(resp.Body, 4096))
		must(e)
		if resp.StatusCode != want {
			t.Fatalf("foreign GET %s returned %d, want %d", path, resp.StatusCode, want)
		}
		h := sha256.Sum256(body)
		return c09HTTPResult{Status: resp.StatusCode, Digest: "sha256:" + hex.EncodeToString(h[:]), Bytes: len(body), Body: body}
	}
	foreignListing := foreignDo("/v1/projects/"+foreignProject+"/artifacts", http.StatusOK)
	foreignRead := foreignDo("/v1/artifacts/"+foreignArtifact, http.StatusOK)
	crossID := foreignDo("/v1/artifacts/"+crossArtifact, http.StatusNotFound)
	missingID := foreignDo("/v1/artifacts/00000000-0000-4000-8000-000000000000", http.StatusNotFound)
	crossListing := foreignDo("/v1/projects/"+projectA+"/artifacts", http.StatusNotFound)
	missingListing := foreignDo("/v1/projects/00000000-0000-4000-8000-000000000000/artifacts", http.StatusNotFound)
	mainCrossID := do("GET", "/v1/artifacts/"+foreignArtifact, "custodian", "", nil, http.StatusNotFound)
	mainMissingID := do("GET", "/v1/artifacts/00000000-0000-4000-8000-000000000000", "custodian", "", nil, http.StatusNotFound)
	mainCrossListing := do("GET", "/v1/projects/"+foreignProject+"/artifacts", "custodian", "", nil, http.StatusNotFound)
	mainMissingListing := do("GET", "/v1/projects/00000000-0000-4000-8000-000000000000/artifacts", "custodian", "", nil, http.StatusNotFound)
	if !bytes.Contains(foreignListing.Body, []byte(foreignArtifact)) || !bytes.Contains(foreignRead.Body, []byte("foreign-only-c09-canary")) {
		t.Fatal("foreign own-project positive control failed")
	}
	if !bytes.Equal(crossID.Body, missingID.Body) || !bytes.Equal(crossListing.Body, missingListing.Body) || !bytes.Equal(mainCrossID.Body, mainMissingID.Body) || !bytes.Equal(mainCrossListing.Body, mainMissingListing.Body) {
		t.Fatalf("cross-scope response differs from same-shape missing control: foreign id=%q/%q listing=%q/%q main id=%q/%q listing=%q/%q", crossID.Body, missingID.Body, crossListing.Body, missingListing.Body, mainCrossID.Body, mainMissingID.Body, mainCrossListing.Body, mainMissingListing.Body)
	}
	for _, denied := range []c09HTTPResult{crossID, crossListing, mainCrossID, mainCrossListing} {
		if len(denied.Body) > 128 || bytes.Contains(denied.Body, []byte("foreign-only-c09-canary")) || bytes.Contains(denied.Body, []byte("c09-canary")) || bytes.Contains(denied.Body, []byte(projectA)) {
			t.Fatalf("cross-scope denial disclosed protected data: status=%d body=%q", denied.Status, denied.Body)
		}
	}
	var foreignTenantRows, primaryTenantRows int
	must(foreignWorkspace.QueryRow(ctx, `SELECT count(*) FROM artifacts WHERE tenant_id=$1 AND id=$2`, foreignTenant, foreignArtifact).Scan(&foreignTenantRows))
	must(owner.QueryRow(ctx, `SELECT count(*) FROM artifacts WHERE tenant_id=$1 AND id=$2`, tenant, foreignArtifact).Scan(&primaryTenantRows))
	if foreignTenantRows != 1 || primaryTenantRows != 0 {
		t.Fatalf("foreign artifact tenant scope changed: foreign=%d primary=%d", foreignTenantRows, primaryTenantRows)
	}
	// Restart the primary pilot; the foreign pilot keeps serving so its
	// later restart is a real restart rather than a fresh start.
	must(pilotStop())
	pilotStop = nil
	pilotStop, err = startC09Pilot(ctx, c, connector, client, addr, observe, func(w routing.ProviderWitness) {
		witnessMu.Lock()
		defer witnessMu.Unlock()
		witnesses = append(witnesses, w)
	})
	must(err)
	started := time.Now().UTC()
	// Independent inventory is frozen before the first evidence capture.
	fixtureInputs := map[string][]byte{"local_input": []byte("synthetic C09 held work c09-canary-input c09-canary-source"), "hosted_input": []byte("synthetic hosted C09 work c09-canary-input c09-canary-source"), "source_excerpt": []byte("exact retained source")}
	expectedDigests := map[string]string{}
	for name, raw := range fixtureInputs {
		sum := sha256.Sum256(raw)
		expectedDigests[name] = hex.EncodeToString(sum[:])
	}
	localRequestBytes, err := evidence.RenderRequest(evidence.Destination{Provider: "charter-synthetic", EndpointID: "in-process-a", ModelID: "deterministic-a"}, fixtureInputs["local_input"], []evidence.Source{{ID: "sp-original-doc", External: &evidence.ExternalSource{ProviderVersion: "1.0"}, Bytes: fixtureInputs["source_excerpt"]}})
	must(err)
	hostedRequestBytes, err := evidence.RenderRequest(evidence.Destination{Provider: "charter-synthetic", EndpointID: "in-process-c09-hosted", ModelID: "deterministic-b-hosted"}, fixtureInputs["hosted_input"], []evidence.Source{{ID: "sp-original-doc", External: &evidence.ExternalSource{ProviderVersion: "1.0"}, Bytes: fixtureInputs["source_excerpt"]}})
	must(err)
	expectedDigests["local_provider_request"] = strings.TrimPrefix(evidence.SHA256(localRequestBytes), "sha256:")
	expectedDigests["hosted_provider_request"] = strings.TrimPrefix(evidence.SHA256(hostedRequestBytes), "sha256:")
	hold := parse(do("POST", "/v1/holds", "records", "c09-hold", map[string]any{"matter_id": matterA, "custodian_ids": []string{users["custodian"]}, "reason": "synthetic C09 hold"}, 200))
	if hold["state"] != "effective" {
		t.Fatalf("hold not effective: %v", hold)
	}
	sourceReq := map[string]any{"input": string(fixtureInputs["local_input"]), "sharepoint_sources": []any{map[string]any{"document_id": "sp-original-doc", "version": "1.0", "offset": 8, "length": 21}}}
	localA := parse(do("POST", "/v1/projects/"+projectA+"/model-calls", "custodian", "c09-local-a", sourceReq, 200))
	if localA["turn_id"] == nil {
		t.Fatal("local turn missing identity")
	}
	hold2 := parse(do("POST", "/v1/holds", "records", "c09-hold-overlap", map[string]any{"matter_id": matterA, "custodian_ids": []string{users["custodian"]}, "reason": "synthetic C09 independent overlapping hold"}, 200))
	if hold2["state"] != "effective" || hold2["id"] == hold["id"] {
		t.Fatal("independent overlapping hold not effective")
	}
	// Complete the allowed hosted route while the delegated source ACL is
	// still present; the following A05 control revokes it and proves denial.
	hosted := parse(do("POST", "/v1/projects/"+projectA+"/model-calls", "custodian", "c09-hosted", map[string]any{"input": string(fixtureInputs["hosted_input"]), "model_id": "hosted-test", "sharepoint_sources": sourceReq["sharepoint_sources"]}, 200))
	if hosted["turn_id"] == nil || invocationCount.Load() != 2 {
		t.Fatalf("local and hosted adapter invocations = %d, want 2", invocationCount.Load())
	}
	witnessMu.Lock()
	witnessSnapshot := append([]routing.ProviderWitness(nil), witnesses...)
	witnessMu.Unlock()
	if len(witnessSnapshot) != 2 || witnessSnapshot[0].Attempt != 1 || witnessSnapshot[1].Attempt != 1 || witnessSnapshot[0].RouteID != "det-a" || witnessSnapshot[1].RouteID != "hosted-test" || witnessSnapshot[0].ObservedAt.IsZero() || witnessSnapshot[1].ObservedAt.IsZero() {
		t.Fatalf("provider witness sequence/identity mismatch: %+v", witnessSnapshot)
	}
	localSum := sha256.Sum256(localRequestBytes)
	if witnessSnapshot[0].RequestSHA256 != hex.EncodeToString(localSum[:]) {
		t.Fatal("provider witness bytes differ from sealed local request")
	}
	hostedSum := sha256.Sum256(hostedRequestBytes)
	if witnessSnapshot[1].RequestSHA256 != hex.EncodeToString(hostedSum[:]) {
		t.Fatal("hosted provider witness bytes differ from independently rendered request")
	}
	fixtureACLLog := []map[string]any{{"document_id": "sp-original-doc", "subject": "synthetic-delegate", "action": "grant", "before": false, "after": true, "request_id": "c09-local-a"}}
	fixture.Grant("sp-original-doc", "synthetic-delegate", false)
	fixtureACLLog = append(fixtureACLLog, map[string]any{"document_id": "sp-original-doc", "subject": "synthetic-delegate", "action": "revoke", "before": true, "after": false, "request_id": "c09-source-revoked"})
	fixtureReadsBeforeDenied := fixture.ReadCalls.Load()
	beforeDeniedSource := invocationCount.Load()
	sourceDenied := do("POST", "/v1/projects/"+projectA+"/model-calls", "custodian", "c09-source-revoked", sourceReq, 404)
	if invocationCount.Load() != beforeDeniedSource || fixture.ReadCalls.Load() != fixtureReadsBeforeDenied {
		t.Fatal("revoked source request reached provider or read source bytes")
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
	listDenied := do("GET", "/v1/exports", "unauthorized", "", nil, 405)
	if listDenied.Status < 400 {
		t.Fatalf("unauthorized export list status=%d", listDenied.Status)
	}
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
	unapproved := do("GET", path+"/package", "reviewer", "", nil, 404)
	unapprovedAudit := assertDenialAudit(tenant, users["reviewer"], "retrieve", unapproved.Status, exportID)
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
	do("GET", path+"/package", "unauthorized", "", nil, 403)
	otherReviewerDelivery := do("GET", path+"/package", "other-reviewer", "", nil, 404)
	unrelatedAudit := assertDenialAudit(tenant, users["other-reviewer"], "retrieve", otherReviewerDelivery.Status, exportID)
	do("GET", "/v1/exports/"+exportID+"/package", "foreign", "", nil, 401)
	must(foreignStop())
	foreignStop = nil
	foreignStop, err = startC09Pilot(ctx, foreignCfg, connector, client, foreignAddr, observe, func(w routing.ProviderWitness) {
		witnessMu.Lock()
		defer witnessMu.Unlock()
		witnesses = append(witnesses, w)
	})
	must(err)
	foreignDenied := foreignDo("/v1/exports/"+exportID+"/package", http.StatusForbidden)
	foreignAudit := assertDenialAudit(foreignTenant, foreignUser, "retrieve", foreignDenied.Status, exportID)
	matterB := ""
	must(owner.QueryRow(ctx, `SELECT matter_id::text FROM projects WHERE id=$1`, projectB).Scan(&matterB))
	projectBReq := map[string]any{"project_id": projectB, "matter_id": matterB, "custodian_ids": []string{users["member-b"]}, "window_start": start.Format(time.RFC3339Nano), "window_end": end.Format(time.RFC3339Nano), "reason": "synthetic C09 other-project scope control"}
	bScope := do("POST", "/v1/exports", "records", "c09-project-b-export", projectBReq, 0)
	if bScope.Status < 400 {
		t.Fatalf("Project B export unexpectedly succeeded: status=%d", bScope.Status)
	}
	projectBAudit := assertDenialAudit(tenant, users["records"], "request", bScope.Status, "")
	got := do("GET", path+"/package", "reviewer", "", nil, 200)
	if got.Digest == "" {
		t.Fatal("retrieval receipt digest missing")
	}
	// C03(b): disable the bound reviewer after generation and before retrieval.
	revReq := parse(do("POST", "/v1/exports", "records", "c09-revocation-export", exportReq, 200))
	revID := revReq["export_id"].(string)
	revPath := "/v1/exports/" + revID
	do("POST", revPath+"/approve", "other-reviewer", "", map[string]any{"snapshot_digest": revReq["snapshot_digest"]}, 200)
	do("POST", revPath+"/generate", "records", "", nil, 200)
	do("POST", "/v1/users/"+users["other-reviewer"]+"/disable", "admin", "", nil, 204)
	revokedDelivery := do("GET", revPath+"/package", "other-reviewer", "", nil, 403)
	if len(revokedDelivery.Body) == 0 || bytes.Contains(revokedDelivery.Body, []byte("c09-canary-input")) {
		t.Fatal("revoked reviewer delivery denial was not clean")
	}
	var revState string
	must(owner.QueryRow(ctx, `SELECT state FROM scoped_exports WHERE tenant_id=$1 AND id=$2`, tenant, revID).Scan(&revState))
	var revDeliveries int
	must(owner.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE tenant_id=$1 AND action='export.retrieve' AND detail->>'export_id'=$2`, tenant, revID).Scan(&revDeliveries))
	if revState != "ready" || revDeliveries != 0 {
		t.Fatalf("revoked delivery durable state=%s delivery_audits=%d", revState, revDeliveries)
	}
	// A still-authorized reviewer can complete a new independent generation afterwards.
	postRevReq := parse(do("POST", "/v1/exports", "records", "c09-post-revoke-positive", exportReq, 200))
	postRevPath := "/v1/exports/" + postRevReq["export_id"].(string)
	do("POST", postRevPath+"/approve", "reviewer", "", map[string]any{"snapshot_digest": postRevReq["snapshot_digest"]}, 200)
	do("POST", postRevPath+"/generate", "records", "", nil, 200)
	postRevDelivery := do("GET", postRevPath+"/package", "reviewer", "", nil, 200)
	var successfulRetrievals, successfulRejects int
	must(owner.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE tenant_id=$1 AND actor_id=$2 AND action='export.retrieve' AND detail->>'export_id'=$3`, tenant, users["reviewer"], postRevReq["export_id"]).Scan(&successfulRetrievals))
	must(owner.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE tenant_id=$1 AND actor_id=$2 AND action='export.reject' AND detail->>'operation'='retrieve' AND detail->>'supplied_export_id'=$3`, tenant, users["reviewer"], postRevReq["export_id"]).Scan(&successfulRejects))
	if successfulRetrievals != 1 || successfulRejects != 0 || postRevDelivery.Status != http.StatusOK {
		t.Fatalf("positive authorized retrieval audit retrieve=%d reject=%d status=%d", successfulRetrievals, successfulRejects, postRevDelivery.Status)
	}
	// C03(c): inject a durable audit insert failure; retrieval must return no bytes.
	var deliveryAuditsBefore int
	must(owner.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE tenant_id=$1 AND action='export.retrieve' AND detail->>'export_id'=$2`, tenant, exportID).Scan(&deliveryAuditsBefore))
	_, err = owner.Exec(ctx, `CREATE FUNCTION c09_fail_delivery_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.action='export.retrieve' THEN RAISE EXCEPTION 'synthetic audit fault'; END IF; RETURN NEW; END $$`)
	must(err)
	_, err = owner.Exec(ctx, `CREATE TRIGGER c09_fail_delivery_audit BEFORE INSERT ON audit_log FOR EACH ROW EXECUTE FUNCTION c09_fail_delivery_audit()`)
	must(err)
	failedDelivery := do("GET", path+"/package", "reviewer", "", nil, 503)
	if len(failedDelivery.Body) > 0 && bytes.Contains(failedDelivery.Body, []byte("package")) {
		t.Fatal("audit failure disclosed package")
	}
	var deliveryAuditsAfter int
	must(owner.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE tenant_id=$1 AND action='export.retrieve' AND detail->>'export_id'=$2`, tenant, exportID).Scan(&deliveryAuditsAfter))
	var failedExportState string
	must(owner.QueryRow(ctx, `SELECT state FROM scoped_exports WHERE tenant_id=$1 AND id=$2`, tenant, exportID).Scan(&failedExportState))
	if deliveryAuditsAfter != deliveryAuditsBefore || failedExportState != "ready" {
		t.Fatalf("audit-failed retrieval changed durable state: audits %d→%d state=%s", deliveryAuditsBefore, deliveryAuditsAfter, failedExportState)
	}
	_, err = owner.Exec(ctx, `DROP TRIGGER c09_fail_delivery_audit ON audit_log`)
	must(err)
	_, err = owner.Exec(ctx, `DROP FUNCTION c09_fail_delivery_audit()`)
	must(err)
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
	// The V09 unsafe-path control fixture: this run's own export manifest with
	// one member path rewritten to a traversal. The drill (the native side)
	// supplies and anchors the pair; the offline verifier harness only
	// consumes it and never derives its own anchor.
	var unsafeManifest map[string]any
	must(json.Unmarshal(files["manifest.json"], &unsafeManifest))
	unsafeTurns, ok := unsafeManifest["turns"].([]any)
	if !ok || len(unsafeTurns) == 0 {
		t.Fatal("transport manifest has no turns to make the unsafe-path fixture")
	}
	unsafeTurn0, ok := unsafeTurns[0].(map[string]any)
	if !ok {
		t.Fatal("transport manifest turn is not an object")
	}
	unsafeTurn0["event_path"] = "../unsafe.jsonl"
	unsafeBytes, err := json.Marshal(unsafeManifest)
	must(err)
	unsafeSum := sha256.Sum256(unsafeBytes)
	must(os.WriteFile(filepath.Join(root, "c09-unsafe-manifest.json"), unsafeBytes, 0600))
	must(os.WriteFile(filepath.Join(root, "c09-unsafe-anchor.txt"), []byte("sha256:"+hex.EncodeToString(unsafeSum[:])+"\n"), 0600))
	for _, key := range []string{"local_provider_request", "hosted_provider_request"} {
		want := expectedDigests[key]
		if !bytes.Equal(files["objects/"+want], map[string][]byte{"local_provider_request": localRequestBytes, "hosted_provider_request": hostedRequestBytes}[key]) {
			t.Fatalf("C01 original provider request %s does not match pre-capture digest", key)
		}
	}
	category := map[string]any{}
	cat := func(name, needle string, pass bool) {
		observed := ""
		for _, member := range files {
			if bytes.Contains(member, []byte(needle)) {
				h := sha256.Sum256(member)
				observed = hex.EncodeToString(h[:])
				break
			}
		}
		category[name] = map[string]any{"pass": pass && observed != "", "expected_marker": needle, "observed_member_sha256": observed}
	}
	for _, pair := range []struct{ name, needle string }{
		{"original_inputs", "synthetic C09 held work c09-canary-input"}, {"captured_source_context", "exact retained source"},
		{"local_route", "det-a"}, {"hosted_route", "hosted-test"}, {"original_outputs", "output_recorded"},
		{"policy_decisions", "policy_decision"}, {"budget_reservation_settlement", "usage_reserved"},
		{"source_lineage", "synthetic-etag-1"}, {"disclosure_terminal", "disclosure_intent"},
		{"retained_receipt_metadata", "retained_receipt"}, {"scoped_custody", "custody_audit"},
	} {
		// The transport package stores members base64-encoded in its JSON
		// envelope; categories are adjudicated on the decoded members.
		cat(pair.name, pair.needle, true)
		if category[pair.name].(map[string]any)["pass"] != true {
			t.Fatalf("C01 package missing category %s", pair.name)
		}
	}
	var packageManifest map[string]any
	must(json.Unmarshal(files["manifest.json"], &packageManifest))
	gaps, ok := packageManifest["gaps"].([]any)
	if !ok || len(gaps) != 0 {
		t.Fatalf("intact C01 package unexpectedly declares historical gaps: %v", packageManifest["gaps"])
	}
	category["historical_gaps"] = map[string]any{"pass": true, "value": "N/A; intact package gaps=[]", "manifest_sha256": evidence.SHA256(files["manifest.json"])}
	if _, ok := files["events/"+localA["turn_id"].(string)+".jsonl"]; !ok {
		t.Fatal("C01 local turn missing from export")
	}
	if _, ok := files["events/"+hosted["turn_id"].(string)+".jsonl"]; !ok {
		t.Fatal("C01 hosted turn missing from export")
	}
	manifestObjects, ok := packageManifest["objects"].([]any)
	if !ok || len(manifestObjects) == 0 {
		t.Fatal("C01 manifest has no retained objects/artifacts")
	}
	category["both_routes"] = map[string]any{"pass": true, "local_turn": localA["turn_id"], "hosted_turn": hosted["turn_id"], "manifest_sha256": evidence.SHA256(files["manifest.json"])}
	category["outputs_and_artifacts"] = map[string]any{"pass": category["original_outputs"].(map[string]any)["pass"] == true && len(manifestObjects) > 0, "object_count": len(manifestObjects), "events_sha256": evidence.SHA256(files["events/"+localA["turn_id"].(string)+".jsonl"])}
	category["original_inputs"] = map[string]any{"pass": true, "local_expected_sha256": expectedDigests["local_provider_request"], "local_observed_sha256": evidence.SHA256(files["objects/"+expectedDigests["local_provider_request"]]), "hosted_expected_sha256": expectedDigests["hosted_provider_request"], "hosted_observed_sha256": evidence.SHA256(files["objects/"+expectedDigests["hosted_provider_request"]])}
	category["budget_settlement"] = map[string]any{"pass": category["budget_reservation_settlement"].(map[string]any)["pass"] == true, "events_sha256": evidence.SHA256(files["events/"+localA["turn_id"].(string)+".jsonl"])}
	hasComplianceAck := false
	for name, raw := range files {
		if !strings.HasPrefix(name, "events/") {
			continue
		}
		for _, line := range strings.Split(string(raw), "\n") {
			if line == "" {
				continue
			}
			var ev map[string]any
			if json.Unmarshal([]byte(line), &ev) != nil || ev["type"] != "evidence_ack" {
				continue
			}
			payload, ok := ev["payload"].(map[string]any)
			if !ok {
				continue
			}
			receipt, ok := payload["retained_receipt"].(map[string]any)
			if ok && receipt["mode"] == "COMPLIANCE" {
				hasComplianceAck = true
			}
		}
	}
	if !hasComplianceAck {
		t.Fatal("C01 retained ack lacks retained_receipt mode COMPLIANCE")
	}
	category["retained_ack_compliance"] = map[string]any{"pass": hasComplianceAck, "package_sha256": got.Digest}
	// Adjudicate terminal/accounting/retained evidence on decoded members.
	localEvents := files["events/"+localA["turn_id"].(string)+".jsonl"]
	turnEvents := func(turn string) []byte { return files["events/"+turn+".jsonl"] }
	terminalOK := bytes.Contains(localEvents, []byte("turn_completed"))
	for _, turn := range []string{localA["turn_id"].(string), hosted["turn_id"].(string)} {
		if !bytes.Contains(turnEvents(turn), []byte("turn_completed")) || !bytes.Contains(turnEvents(turn), []byte("usage_settled")) || !bytes.Contains(turnEvents(turn), []byte("COMPLIANCE")) {
			t.Fatal("C01 terminal/accounting/retained receipt evidence absent")
		}
	}
	category["disclosure_and_terminal"] = map[string]any{"pass": bytes.Contains(localEvents, []byte("disclosure_intent")) && terminalOK, "package_sha256": got.Digest}
	if !bytes.Equal(files["objects/"+strings.TrimPrefix(evidence.SHA256(fixtureInputs["hosted_input"]), "sha256:")], fixtureInputs["hosted_input"]) {
		t.Fatal("C01 exact hosted input absent")
	}

	// Corroborate retained record chain and exact source fixture version using native reader.
	secret, e := sizedRead(c.RetentionS3.RecordsSecretFile, 1024, true)
	must(e)
	native, e := s3transport.New(s3transport.Config{Endpoint: c.RetentionS3.Endpoint, Region: c.RetentionS3.Region, Bucket: c.RetentionS3.Bucket, AccessKeyID: c.RetentionS3.RecordsAccessKey, SecretAccessKey: strings.TrimSpace(string(secret))})
	must(e)
	backend, e := evidence.NewRetentionBackend(evidence.RetentionOptions{Store: native, Deployment: c.RetentionS3.Deployment, Bucket: c.RetentionS3.Bucket, TrustedCommitKey: mustHex(t, c.RetentionS3.CommitKey)})
	must(e)
	turn := localA["turn_id"].(string)
	assertNativePolicy := func(turnID, projectID, requestID, registryModel, modelID, endpoint string) map[string]any {
		t.Helper()
		nativeEvents, loadErr := backend.Load(ctx, tenant, turnID)
		must(loadErr)
		var matched []map[string]any
		for _, event := range nativeEvents {
			if event["type"] != "policy_decision" {
				continue
			}
			payload, ok := event["payload"].(map[string]any)
			if !ok {
				t.Fatalf("native policy event payload malformed for request %s", requestID)
			}
			if event["turn_id"] != turnID || event["tenant_id"] != tenant || event["project_id"] != projectID {
				t.Fatalf("native policy event not bound to request %s: %v", requestID, event)
			}
			matched = append(matched, payload)
		}
		if len(matched) != 1 {
			t.Fatalf("native policy event count for request %s = %d, want 1", requestID, len(matched))
		}
		payload := matched[0]
		destination, ok := payload["destination"].(map[string]any)
		if !ok || payload["decision"] != "allow" || payload["policy_version"] != "charter-routing-v1" || payload["route"] != endpoint || destination["endpoint_id"] != endpoint || destination["model_id"] != modelID {
			t.Fatalf("native policy decision for request %s mismatch: %v", requestID, payload)
		}
		var persistedRegistryModel string
		must(owner.QueryRow(ctx, `SELECT model_id FROM evidence_budget_reservations WHERE tenant_id=$1 AND turn_id=$2 AND idempotency_key=$3`, tenant, turnID, requestID).Scan(&persistedRegistryModel))
		if persistedRegistryModel != registryModel {
			t.Fatalf("selected registry model for request %s = %s, want %s", requestID, persistedRegistryModel, registryModel)
		}
		return map[string]any{"request_id": requestID, "turn_id": turnID, "project_id": projectID, "registry_model": persistedRegistryModel, "policy_version": payload["policy_version"], "decision": payload["decision"], "route": payload["route"], "destination": destination}
	}
	// The policy event carries the resolved model's endpoint identity, not
	// the registry route ID: the recorder emits route = destination.EndpointID
	// (det-a resolves to endpoint in-process-a; the C09 hosted override to
	// in-process-c09-hosted). The registry route ID is proven separately by
	// the routing witness RouteID and the budget reservation's model_id.
	policyReadbacks := []map[string]any{
		assertNativePolicy(turn, projectA, "c09-local-a", "det-a", "deterministic-a", "in-process-a"),
		assertNativePolicy(hosted["turn_id"].(string), projectA, "c09-hosted", "hosted-test", "deterministic-b-hosted", "in-process-c09-hosted"),
		assertNativePolicy(bLocal["turn_id"].(string), projectB, "c09-b-local", "det-a", "deterministic-a", "in-process-a"),
	}
	events, e := backend.Load(ctx, tenant, turn)
	must(e)
	var sourceLineage map[string]any
	for _, ev := range events {
		if ev["type"] != "context_sealed" {
			continue
		}
		payload := ev["payload"].(map[string]any)
		sources := payload["sources"].([]any)
		src := sources[0].(map[string]any)
		ext := src["external"].(map[string]any)
		v2Excerpt := []byte("changed synthetic C09 source v2")[8:29]
		sourceLineage = map[string]any{"document_id": ext["document_id"], "version": ext["provider_version"], "etag": ext["etag"], "digest_match_original": src["sha256"] == "sha256:"+expectedDigests["source_excerpt"], "digest_mismatch_v2": src["sha256"] != evidence.SHA256(v2Excerpt)}
		if ext["document_id"] != "sp-original-doc" || ext["provider_version"] != "1.0" || ext["etag"] != "synthetic-etag-1" || sourceLineage["digest_match_original"] != true || sourceLineage["digest_mismatch_v2"] != true {
			t.Fatalf("original source lineage mismatch: %+v", sourceLineage)
		}
	}
	if sourceLineage == nil {
		t.Fatal("context_sealed source lineage missing")
	}
	if e := backend.VerifyRetainedTurn(ctx, tenant, turn, events); e != nil {
		t.Fatal(e)
	}
	// A03: independently inspect the native Project B turn. It must contain
	// its local request and no Project A or hosted-only bytes.
	bNativeEvents, e := backend.Load(ctx, tenant, bLocal["turn_id"].(string))
	must(e)
	bNativeObjects, e := backend.LoadRetainedObjects(ctx, tenant, bLocal["turn_id"].(string), bNativeEvents)
	must(e)
	var bRecordBytes []byte
	for _, body := range bNativeObjects {
		bRecordBytes = append(bRecordBytes, body...)
	}
	if !bytes.Contains(bRecordBytes, []byte("synthetic local-only test")) || bytes.Contains(bRecordBytes, []byte("primary-only-c09-canary")) || bytes.Contains(bRecordBytes, []byte("c09-canary-input")) {
		t.Fatal("Project B exact native record contains missing local input or forbidden Project A/context bytes")
	}
	localANativeEvents, e := backend.Load(ctx, tenant, turn)
	must(e)
	localANativeObjects, e := backend.LoadRetainedObjects(ctx, tenant, turn, localANativeEvents)
	must(e)
	var localANativeBytes []byte
	for _, body := range localANativeObjects {
		localANativeBytes = append(localANativeBytes, body...)
	}
	if !bytes.Contains(localANativeBytes, []byte("exact retained source")) {
		t.Fatal("A05 authorized positive control native record lacks source canary")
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
	sourceSum := sha256.Sum256([]byte("exact retained source"))
	if hex.EncodeToString(sourceSum[:]) != expectedDigests["source_excerpt"] {
		t.Fatal("source pre-capture inventory mismatch")
	}
	// C03(a): the first snapshot is stale after scope changes; its approval must conflict.
	staleRequest := parse(do("POST", "/v1/exports", "records", "c09-stale-new-request", exportReq, 200))
	if staleRequest["snapshot_digest"] == requested["snapshot_digest"] {
		t.Fatal("new request did not produce a distinct approval snapshot")
	}
	do("POST", path+"/approve", "reviewer", "", map[string]any{"snapshot_digest": staleRequest["snapshot_digest"]}, 409)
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
	// Bind the receipt to the exact guest source, verified payload manifest and
	// executing drill binary. These inputs are independent of the HTTP workflow.
	sourceFile, err := os.ReadFile("source.txt")
	must(err)
	sourceFields := map[string]string{}
	for _, line := range strings.Split(string(sourceFile), "\n") {
		parts := strings.SplitN(line, "=", 2)
		if len(parts) == 2 {
			sourceFields[parts[0]] = parts[1]
		}
	}
	manifestBytes, err := os.ReadFile("MANIFEST.sha256")
	must(err)
	manifestSum := sha256.Sum256(manifestBytes)
	manifestSHA := hex.EncodeToString(manifestSum[:])
	bindingBytes, err := os.ReadFile(filepath.Join(filepath.Dir(root), "binary-binding.json"))
	must(err)
	var binding map[string]any
	must(json.Unmarshal(bindingBytes, &binding))
	binaryBytes, err := os.ReadFile(os.Args[0])
	must(err)
	binarySum := sha256.Sum256(binaryBytes)
	binarySHA := hex.EncodeToString(binarySum[:])
	manifestBinarySHA := ""
	for _, line := range strings.Split(string(manifestBytes), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && strings.TrimPrefix(fields[1], "*") == "c09-pilot.test" {
			manifestBinarySHA = fields[0]
		}
	}
	if sourceFields["repo_head"] != os.Getenv("C09_REPO_HEAD") || sourceFields["payload_source"] != "git-archive:"+os.Getenv("C09_REPO_HEAD") || sourceFields["repo_tree"] == "" || binding["repo_head"] != os.Getenv("C09_REPO_HEAD") || binding["manifest_sha256"] != manifestSHA || manifestBinarySHA != binarySHA {
		t.Fatalf("guest candidate/payload/binary identity mismatch: source=%v binding=%v manifest=%s binary=%s manifest_binary=%s", sourceFields, binding, manifestSHA, binarySHA, manifestBinarySHA)
	}
	denialAudits := map[string]any{
		"unapproved_retrieval": map[string]any{"actor_id": users["reviewer"], "correlation": exportID, "denial_class": "unapproved_retrieval", "audit_detail": unapprovedAudit},
		"unrelated_reviewer":   map[string]any{"actor_id": users["other-reviewer"], "correlation": exportID, "denial_class": "unrelated_reviewer", "audit_detail": unrelatedAudit},
		"foreign_actor":        map[string]any{"actor_id": foreignUser, "correlation": exportID, "denial_class": "foreign_tenant_actor", "audit_detail": foreignAudit},
		"project_b_scope":      map[string]any{"actor_id": users["records"], "correlation": "c09-project-b-export", "denial_class": "project_scope_mismatch", "audit_detail": projectBAudit},
	}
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
	accountingBytes, err := json.Marshal(placement)
	must(err)
	category["budget_reservation_settlement"] = map[string]any{"pass": bytes.Contains(got.Body, []byte("usage_reserved")) && bytes.Contains(got.Body, []byte("usage_settled")) && len(placement) == 3, "database_rows": placement, "database_rows_sha256": evidence.SHA256(accountingBytes), "package_sha256": got.Digest}
	output := map[string]any{"started_at": started.Format(time.RFC3339Nano), "candidate_head": os.Getenv("C09_REPO_HEAD"), "source_tree": sourceFields["repo_tree"], "payload_manifest_sha256": manifestSHA, "binary_sha256": binarySHA, "denial_audit_readbacks": denialAudits, "native_policy_readbacks": policyReadbacks, "scenarios": []map[string]any{{"id": "A01", "status": "EXERCISED", "turn_id": localA["turn_id"], "hold_id": hold["id"], "native_versions": len(refs)}, {"id": "A02", "status": "EXERCISED", "turn_id": hosted["turn_id"], "route": "hosted-test", "native_invocations": invocationCount.Load()}, {"id": "A03", "status": "EXERCISED", "local_turn_id": bLocal["turn_id"], "hosted_refusal": 403, "provider_count_unchanged": true}, {"id": "B01", "status": "EXERCISED", "source_edit_and_delete": true, "captured_source_bytes_verified": true}, {"id": "B02", "status": "EXERCISED", "chat_project_deleted_and_custodian_revoked": true}, {"id": "B03", "status": "EXERCISED", "foreign_retrieval_denied": true, "foreign_listing_denied": true, "foreign_positive_on_own_instance": foreignListing.Status}, {"id": "C01", "status": "EXERCISED", "export_id": exportID, "anchor": anchor, "package_bytes": len(got.Body), "reviewer": "reviewer"}, {"id": "C02", "status": "EXERCISED", "unauthorized_and_foreign_retrieval_denied": true, "unbound_and_other_project_controls": bScope.Status}}, "durable_audit_rows": auditRows, "budget_remaining_before_control": usage.Remaining, "accounting": placement, "trusted_anchor_sha256": evidence.SHA256(anchorBytes), "package_wire_sha256": got.Digest, "pre_capture_expected_digests": expectedDigests, "source_lineage": sourceLineage, "c01_categories": category, "provider_witnesses": witnesses,
		"receipts": []map[string]any{{"id": "A01", "status": "PASS", "actual": map[string]any{"turn": localA["turn_id"], "pre_capture_digests": expectedDigests, "native_policy": policyReadbacks[0]}}, {"id": "A02", "status": "PASS", "actual": map[string]any{"witnesses": witnessSnapshot, "native_policy": policyReadbacks[1]}}, {"id": "A03", "status": "PASS", "actual": map[string]any{"local_turn_id": bLocal["turn_id"], "native_policy": policyReadbacks[2], "local_provider_count": before - 2, "hosted_refusal_status": 403, "denial_policy": "local-only; allowlisted hosted-test refused", "provider_count_after_denial": before, "native_project_b_record_bytes_sha256": evidence.SHA256(bRecordBytes), "forbidden_project_a_context_absent": true}}, {"id": "A04", "status": "PASS", "actual": map[string]any{"refusal_status": 403, "project_reservations": budgetReservations, "provider_count_before_after": []int64{before, invocationCount.Load()}, "usage_rows": map[string]any{"remaining": usage.Remaining, "settled": usage.Settled, "outstanding": usage.Outstanding}, "no_admissible_reservation": budgetReservations == 0}}, {"id": "A05", "status": "PASS", "actual": map[string]any{"authorized_call_turn": localA["turn_id"], "authorized_source_canary_read_back": true, "revoked_call_status": sourceDenied.Status, "fixture_acl_log": fixtureACLLog, "provider_count_unchanged": true, "source_read_count_unchanged": true, "canary_absent_from_denied_response": !bytes.Contains(sourceDenied.Body, []byte("exact retained source"))}}, {"id": "B01", "status": "PASS", "actual": sourceLineage}, {"id": "B02", "status": "PASS", "actual": map[string]any{"workspace_deleted": true, "custodian_disabled": true}}, {"id": "B03", "status": "PASS", "actual": map[string]any{"foreign_own_project_listing": foreignListing.Status, "foreign_own_artifact": foreignRead.Status, "cross_scope_id": map[string]any{"status": crossID.Status, "response_sha256": crossID.Digest, "matches_missing_control": bytes.Equal(crossID.Body, missingID.Body)}, "cross_scope_listing": map[string]any{"status": crossListing.Status, "response_sha256": crossListing.Digest, "matches_missing_control": bytes.Equal(crossListing.Body, missingListing.Body)}, "foreign_artifact_rows": foreignTenantRows, "primary_tenant_foreign_artifact_rows": primaryTenantRows}}, {"id": "C01", "status": "PASS", "actual": category}, {"id": "C02", "status": "PASS", "actual": map[string]any{"denial_audit_readbacks": denialAudits, "positive_retrieval_count": successfulRetrievals, "positive_reject_count": successfulRejects, "project_b_refusal": bScope.Status}}, {"id": "C03", "status": "PASS", "actual": map[string]any{"stale_approval": 409, "revoked_reviewer_delivery": revokedDelivery.Status, "positive_path_after_revocation": true, "audit_failure": failedDelivery.Status, "delivery_audits_before": deliveryAuditsBefore, "delivery_audits_after": deliveryAuditsAfter, "state_after_audit_failure": failedExportState}}}, "C03": map[string]any{"stale_approval_rejected": true, "revocation_before_delivery_denied": true, "audit_failure_withheld": true}}
	b, e := json.MarshalIndent(output, "", "  ")
	must(e)
	must(os.WriteFile(filepath.Join(root, "c09-workflow.json"), append(b, '\n'), 0600))
}

// serveWithC09Pilot is a trusted synthetic fixture seam. It deliberately
// requires both the retained profile and the concrete in-memory connector.
func serveWithC09Pilot(ctx context.Context, cfg config.Config, connector *sharepoint.Connector, observe func(), witness func(routing.ProviderWitness)) error {
	if cfg.EvidenceBackend != config.EvidenceBackendRetentionS3 || connector == nil || !connector.Synthetic() {
		return errors.New("C09 pilot requires retained synthetic profile and synthetic connector")
	}
	return serveWithComposition(ctx, cfg, connector, true, observe, witness)
}

func startC09Pilot(ctx context.Context, c config.Config, connector *sharepoint.Connector, client *http.Client, addr string, observe func(), witness func(routing.ProviderWitness)) (func() error, error) {
	run, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- serveWithC09Pilot(run, c, connector, observe, witness) }()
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
