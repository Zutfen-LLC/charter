package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Zutfen-LLC/charter/internal/evidence"
	"github.com/Zutfen-LLC/charter/internal/records"
	"github.com/Zutfen-LLC/charter/internal/testdb"
)

const inspectionEventBytes = `[{"event":"frozen synthetic record","sequence":0}]`

// No native storage is reachable. The version and bytes have one trusted
// producer; hold establishment and inspection read the same fixture record.
type inspectionStorageFixture struct {
	evidence.Backend
	mu       sync.Mutex
	turn     evidence.TurnIdentity
	ref      evidence.VersionRef
	deadline time.Time
	held     bool
}

func (s *inspectionStorageFixture) InventoryTurns(_ context.Context, tenant string) ([]evidence.TurnIdentity, error) {
	if tenant != s.turn.TenantID {
		return nil, nil
	}
	return []evidence.TurnIdentity{s.turn}, nil
}
func (s *inspectionStorageFixture) TurnDisposalRefs(_ context.Context, tenant, turn string) ([]evidence.VersionRef, error) {
	if tenant != s.turn.TenantID || turn != s.turn.TurnID {
		return nil, evidence.ErrNotFound
	}
	return []evidence.VersionRef{s.ref}, nil
}
func (s *inspectionStorageFixture) Head(_ context.Context, key, version string) error {
	if key != s.ref.Key || version != s.ref.Version {
		return evidence.ErrNotFound
	}
	return nil
}
func (s *inspectionStorageFixture) LegalHold(ctx context.Context, key, version string) (string, error) {
	if err := s.Head(ctx, key, version); err != nil {
		return "", err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.held {
		return "ON", nil
	}
	return "OFF", nil
}
func (s *inspectionStorageFixture) SetLegalHold(ctx context.Context, key, version string, on bool) error {
	if !on {
		return errors.New("clearing protection disabled in inspection fixture")
	}
	if err := s.Head(ctx, key, version); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.held = true
	return nil
}
func (s *inspectionStorageFixture) DeleteVersion(context.Context, string, string) error {
	return errors.New("deletion disabled in inspection fixture")
}
func (s *inspectionStorageFixture) readback(ctx context.Context, tenant string, scope records.SyntheticSelection) (records.SyntheticEventSet, error) {
	if tenant != s.turn.TenantID || scope.Turn != s.turn.TurnID || scope.Matter != s.turn.MatterID || scope.Project != s.turn.ProjectID {
		return records.SyntheticEventSet{}, evidence.ErrNotFound
	}
	return records.SyntheticEventSet{Events: []byte(inspectionEventBytes), Refs: []records.VersionRef{records.VersionRef(s.ref)}, ValidUntil: s.deadline}, nil
}

func TestSyntheticInspectionHTTPAndRuntimeBoundary(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	var matter string
	if err := e.st.DB.QueryRow(ctx, `SELECT matter_id::text FROM projects WHERE id=$1`, e.p1).Scan(&matter); err != nil {
		t.Fatal(err)
	}
	recordsDB, identityDB := testdb.SyntheticRuntime(t, e.st.DB)
	for _, item := range []struct {
		q string
		a []any
	}{
		{`INSERT INTO synthetic_preserve_duties(tenant_id,matter_id,actor_id) VALUES($1,$2,$3)`, []any{e.tenant, matter, e.users["dave"]}},
		{`INSERT INTO synthetic_inspection_policy_revisions(tenant_id,matter_id,project_id,revision,prior_revision,editor_id,approvers,reviewers,max_lifetime_seconds,escalation)
		 VALUES($1,$2,$3,1,0,$4,ARRAY[$5::uuid,$6::uuid,$7::uuid],ARRAY[$6::uuid],120,'records_desk')`, []any{e.tenant, matter, e.p1, e.users["carol"], e.users["erin"], e.users["alice"], e.users["dave"]}},
		{`INSERT INTO identities(tenant_id,subject,user_id) VALUES($1,'sub-alias',$2)`, []any{e.tenant, e.users["dave"]}},
	} {
		if _, err := e.st.DB.Exec(ctx, item.q, item.a...); err != nil {
			t.Fatal(err)
		}
	}
	turn := evidence.NewUUID()
	fixture := &inspectionStorageFixture{turn: evidence.TurnIdentity{TenantID: e.tenant, ProjectID: e.p1, MatterID: matter, CustodianID: e.users["alice"], TurnID: turn, RecordedAt: time.Now().Add(-time.Hour)},
		ref: evidence.VersionRef{Key: "event-set/" + turn, Version: "fixture-v1"}, deadline: time.Now().Add(10 * time.Minute)}
	service := &records.Service{Store: &records.Store{DB: recordsDB}, Backend: fixture, Storage: fixture, Retained: true, Logf: func(string, ...any) {}}
	if _, err := NewSyntheticInspection(ctx, e.auth.Verifier, recordsDB, service, fixture.readback); err == nil {
		t.Fatal("aliased record and identity pools accepted")
	}
	h, err := NewSyntheticInspection(ctx, e.auth.Verifier, identityDB, service, fixture.readback)
	if err != nil {
		t.Fatalf("synthetic composition did not start: %v", err)
	}
	server := httptest.NewServer(h)
	t.Cleanup(server.Close)
	call := func(user, method, path, body string, want int) string {
		t.Helper()
		req, err := http.NewRequest(method, server.URL+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if user != "" {
			req.Header.Set("Authorization", "Bearer "+e.idp.Token("sub-"+user))
		}
		req.Header.Set("Idempotency-Key", "synthetic-http-hold")
		resp, err := server.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		raw, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != want || resp.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("%s %s %s status=%d want=%d: %s", user, method, path, resp.StatusCode, want, raw)
		}
		return string(raw)
	}
	const base = "/v1/synthetic/inspection/"
	for _, r := range [][2]string{{"POST", "/v1/synthetic/holds"}, {"POST", base + "requests"}, {"POST", base + "requests/x/approve"}, {"GET", base + "grants/x/events"}, {"POST", base + "grants/x/revoke"}, {"PUT", "/v1/synthetic/matters/x/inspection-policy"}} {
		call("", r[0], r[1], "", 401)
	}
	for _, path := range []string{"/v1/holds", "/v1/exports/x/package", "/v1/projects", "/v1/retention/items/x/events", base + "grants/x/objects/a"} {
		call("dave", "GET", path, "", 404)
	}
	if got, _ := e.as("dave", "POST", "/v1/synthetic/holds"); got != 404 {
		t.Fatalf("ordinary composition exposed synthetic routes: %d", got)
	}
	var hold map[string]string
	body := call("dave", "POST", "/v1/synthetic/holds", fmt.Sprintf(`{"matter_id":%q,"reason":"fixture only"}`, matter), 200)
	if json.Unmarshal([]byte(body), &hold) != nil || hold["hold_id"] == "" || hold["state"] != "effective" || len(hold) != 2 {
		t.Fatalf("invalid hold acknowledgement: %s", body)
	}
	var req records.SyntheticRequestResult
	body = call("dave", "POST", base+"requests", fmt.Sprintf(`{"project_id":%q,"matter_id":%q,"turn_id":%q,"hold_id":%q,"reviewer_id":%q,"purpose":"fixture review"}`, e.p1, matter, turn, hold["hold_id"], e.users["alice"]), 201)
	if json.Unmarshal([]byte(body), &req) != nil || req.ID == "" || req.Digest == "" {
		t.Fatalf("invalid request receipt: %s", body)
	}
	approval := fmt.Sprintf(`{"selection_digest":%q}`, req.Digest)
	for _, actor := range []string{"alias", "alice", "carol"} {
		call(actor, "POST", base+"requests/"+req.ID+"/approve", approval, 404)
	}
	var grant records.SyntheticGrant
	body = call("erin", "POST", base+"requests/"+req.ID+"/approve", approval, 201)
	if json.Unmarshal([]byte(body), &grant) != nil || grant.ID == "" {
		t.Fatalf("invalid grant receipt: %s", body)
	}
	path := base + "grants/" + grant.ID + "/events"
	if call("dave", "GET", path, "", 404) != call("dave", "GET", base+"grants/"+evidence.NewUUID()+"/events", "", 404) {
		t.Fatal("denial discloses grant existence")
	}
	if got := call("alice", "GET", path, "", 200); got != inspectionEventBytes {
		t.Fatalf("release differs from approved fixture bytes")
	}
	call("carol", "POST", base+"grants/"+grant.ID+"/revoke", "", 204)
	call("alice", "GET", path, "", 404)
	var audit int
	if err := e.st.DB.QueryRow(ctx, `SELECT count(*) FROM synthetic_inspection_audit WHERE grant_id=$1 AND action='use' AND actor_id=$2 AND outcome='allow'`, grant.ID, e.users["alice"]).Scan(&audit); err != nil || audit != 1 {
		t.Fatalf("release audit: %d %v", audit, err)
	}
}
