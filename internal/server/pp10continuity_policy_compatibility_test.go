//go:build pp10continuity && pp10drill

// SPDX-License-Identifier: Apache-2.0
package server

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Zutfen-LLC/charter/internal/authority"

	"github.com/Zutfen-LLC/charter/internal/oidc"
	"github.com/Zutfen-LLC/charter/internal/records"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Seed missing/corrupt/stale configuration in this disposable owner fixture
// BEFORE binding its initial AC authority image. This is not a policy editing
// interface; production policy immutability and every trigger stay unchanged.
func pp10SeedPolicyVariant(t *testing.T, f *membershipHTTP, query string, args ...any) {
	t.Helper()
	tx, err := f.e.st.DB.Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	if _, err := tx.Exec(f.ctx, `SET LOCAL session_replication_role='replica'`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(f.ctx, query, args...); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
}

func TestPP10OrganizationPolicyInputs(t *testing.T) {
	for _, variant := range []string{"absent", "invalid_foreign_appointment", "conflicting_mapping", "stale_grant"} {
		t.Run(variant, func(t *testing.T) {
			f := newReadsHTTP(t)
			var stale records.SyntheticReadGrant
			if variant == "stale_grant" {
				stale = readApprove(t, f, "erin", readRequest(t, f, "dave", f.e.p1, f.matter, f.e.users["alice"], "lifecycle", 60))
			}
			switch variant {
			case "absent":
				pp10SeedPolicyVariant(t, f, `DELETE FROM synthetic_read_policies WHERE tenant_id=$1 AND project_id=$2`, f.e.tenant, f.e.p1)
			case "invalid_foreign_appointment":
				pp10SeedPolicyVariant(t, f, `UPDATE synthetic_read_policies SET sponsors=ARRAY[$3::uuid] WHERE tenant_id=$1 AND project_id=$2`, f.e.tenant, f.e.p1, f.e.users["zed"])
			case "conflicting_mapping":
				f.exec(t, `UPDATE projects SET matter_id=$2 WHERE tenant_id=$1 AND id=$3`, f.e.tenant, f.matter, f.e.p2)
			case "stale_grant":
				pp10SeedPolicyVariant(t, f, `UPDATE synthetic_read_policies SET max_seconds=30 WHERE tenant_id=$1 AND project_id=$2`, f.e.tenant, f.e.p1)
			}
			fx := newPP10ContinuityFixtureFromReads(t, f)
			pp10RequireGateState(t, fx, records.GateOpenCurrent)
			head, err := fx.serving.Head(f.ctx, f.e.tenant)
			if err != nil {
				t.Fatal(err)
			}
			before := pp10Count(t, fx, `SELECT count(*) FROM synthetic_read_requests WHERE tenant_id=$1`, f.e.tenant)
			if variant == "stale_grant" {
				f.call(t, "alice", http.MethodGet, readPagePath(stale, "lifecycle", f.e.p1, f.matter, ""), "", http.StatusNotFound)
			} else {
				body := f.call(t, "dave", http.MethodPost, protectedReadsBase+"requests", readProjectionIntent(f.e.p1, f.matter, f.e.users["alice"], "lifecycle", 20), http.StatusNotFound)
				if body != "{\"error\":\"not found\"}\n" {
					t.Fatalf("policy refusal body differs from nondisclosing contract: %q", body)
				}
			}
			if got := pp10Count(t, fx, `SELECT count(*) FROM synthetic_read_requests WHERE tenant_id=$1`, f.e.tenant); got != before {
				t.Fatal("missing/invalid/conflicting policy synthesized a request or fallback appointment")
			}
			pp10AssertUnchangedAuthorityHead(t, fx, head)
		})
	}
}

func TestPP10TwoOrganizationPolicyConfigurations(t *testing.T) {
	fx := newPP10ContinuityFixture(t)
	f := fx.http
	key, err := authority.GenerateLineageKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := fx.handoff.Bootstrap(f.ctx, f.e.otherTen, key.Digest()); err != nil {
		t.Fatal(err)
	}
	client := authority.NewClient("http://ac/", fx.genesis.DeploymentID, fx.genesis.GenesisDigest, fx.vk, authority.UnixTransport(fx.listener.Addr().String())).WithLineage(key)
	v, err := oidc.NewVerifier(oidc.Config{Issuer: f.e.idp.Issuer, Audience: audience, TenantID: "tenant-b", RequiredScope: f.e.idp.Scope, Keys: &oidc.JWKSFetcher{URL: f.e.idp.JWKSURL(), AllowLoopbackHTTP: true}})
	if err != nil {
		t.Fatal(err)
	}
	f.foreign, err = NewSyntheticProtectedReadsGated(f.ctx, v, f.identity, f.service, f.fixture.readback, records.NewAuthorityGate(client))
	if err != nil {
		t.Fatal(err)
	}
	gA := readApprove(t, f, "erin", readRequest(t, f, "dave", f.e.p1, f.matter, f.e.users["alice"], "lifecycle", 60))
	gB := readApprove(t, f, "B:owner", readRequest(t, f, "B:zed", f.foreignProject, f.foreignMatter, f.foreignSubject, "audit", 30))
	for _, test := range []struct {
		tenant, id string
		seconds    int
	}{{f.e.tenant, gA.ID, 60}, {f.e.otherTen, gB.ID, 30}} {
		var seconds int
		if err := f.e.st.DB.QueryRow(f.ctx, `SELECT extract(epoch FROM expires_at-approved_at)::int FROM synthetic_read_grants WHERE tenant_id=$1 AND id=$2`, test.tenant, test.id).Scan(&seconds); err != nil || seconds != test.seconds {
			t.Fatalf("organization-selected lifetime differs: expected=%d observed=%d query_error=%t", test.seconds, seconds, err != nil)
		}
	}
	f.call(t, "alice", http.MethodGet, readPagePath(gA, "lifecycle", f.e.p1, f.matter, ""), "", http.StatusOK)
	f.call(t, "B:subject", http.MethodGet, readPagePath(gB, "audit", f.foreignProject, f.foreignMatter, ""), "", http.StatusOK)
	f.call(t, "B:zed", http.MethodPost, protectedReadsBase+"requests", readProjectionIntent(f.foreignProject, f.foreignMatter, f.foreignSubject, "audit", 31), http.StatusNotFound)
	f.call(t, "dave", http.MethodPost, protectedReadsBase+"requests", readProjectionIntent(f.foreignProject, f.foreignMatter, f.foreignSubject, "audit", 30), http.StatusNotFound)
	// Close only organization A. Organization B continues through the SAME
	// gated enforcement code; different selected appointments/lifetimes remain.
	f.exec(t, `UPDATE synthetic_authority_position SET position=position+1,acked_position=acked_position+1 WHERE tenant_id=$1`, f.e.tenant)
	f.call(t, "alice", http.MethodGet, readPagePath(gA, "lifecycle", f.e.p1, f.matter, ""), "", http.StatusServiceUnavailable)
	f.call(t, "B:subject", http.MethodGet, readPagePath(gB, "audit", f.foreignProject, f.foreignMatter, ""), "", http.StatusOK)
}

// POL-3.01 cell 2 (stricter selected recovery / no hard-coded recovery
// choice): the organization, not the binary, selects how a protected read
// recovers evidence. The protected-read policy vocabulary the product
// consumes is exactly sponsors/owners/revokers/max_seconds
// (loadReadPolicy, synthetic_read_authority.go); it has no separate
// escalation-route column on this path, so honoring these selected values is
// the whole recovery choice here. Every asserted field below is bound to an
// organization value that differs from every hard-coded candidate a fallback
// implementation would reuse: the fixture default row (synthetic_reads_test:
// max_seconds=90, sponsors=[dave], owners=[dave,alice,erin]), the neighboring
// policy values (60/30 two-org grant lifetimes, 30 stale-variant cap, 120
// inspection lifetime with records_desk), the 604800 validation ceiling, and
// invented constants (300/3600). With defaults so substituted the assertions
// fail: a cap of 90/60/30/120/300/3600/604800 admits the over-cap request
// and keeps the read alive past expiry; sponsors=[dave] admits dave's
// request; owners=[dave,alice,erin] lets default owner dave approve; a
// blanket refusal or cap below one refuses the at-cap admission.
func TestPP10StricterOrganizationRecoveryPolicyHonored(t *testing.T) {
	f := newReadsHTTP(t)
	// The organization tightens its recovery envelope before the authority
	// image binds (fixture input, not a policy editing interface): sole
	// sponsor erin, sole approver alice, schema-minimum one-second grant
	// lifetime, retained revoker bob.
	pp10SeedPolicyVariant(t, f, `UPDATE synthetic_read_policies
		SET sponsors=ARRAY[$3::uuid],owners=ARRAY[$4::uuid],revokers=ARRAY[$5::uuid],max_seconds=1
		WHERE tenant_id=$1 AND project_id=$2 AND matter_id=$6`,
		f.e.tenant, f.e.p1, f.e.users["erin"], f.e.users["alice"], f.e.users["bob"], f.matter)
	var sponsors, owners, revokers []string
	var maxSeconds int64
	if err := f.e.st.DB.QueryRow(f.ctx, `SELECT sponsors::text[],owners::text[],revokers::text[],max_seconds
		FROM synthetic_read_policies WHERE tenant_id=$1 AND project_id=$2 AND matter_id=$3`,
		f.e.tenant, f.e.p1, f.matter).Scan(&sponsors, &owners, &revokers, &maxSeconds); err != nil {
		t.Fatal(err)
	}
	if maxSeconds != 1 || len(sponsors) != 1 || sponsors[0] != f.e.users["erin"] ||
		len(owners) != 1 || owners[0] != f.e.users["alice"] || len(revokers) != 1 || revokers[0] != f.e.users["bob"] {
		t.Fatalf("stricter organization selection not stored verbatim: sponsors=%v owners=%v revokers=%v max_seconds=%d", sponsors, owners, revokers, maxSeconds)
	}
	fx := newPP10ContinuityFixtureFromReads(t, f)
	pp10RequireGateState(t, fx, records.GateOpenCurrent)
	head, err := fx.serving.Head(f.ctx, f.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	before := pp10Count(t, fx, `SELECT count(*) FROM synthetic_read_requests WHERE tenant_id=$1`, f.e.tenant)
	// One second past the organization cap: refusal with no synthesized
	// request or fallback appointment; every hard-coded default above would
	// admit this intent and move the count.
	f.call(t, "erin", http.MethodPost, protectedReadsBase+"requests", readProjectionIntent(f.e.p1, f.matter, f.e.users["carol"], "lifecycle", 2), http.StatusNotFound)
	if got := pp10Count(t, fx, `SELECT count(*) FROM synthetic_read_requests WHERE tenant_id=$1`, f.e.tenant); got != before {
		t.Fatal("request past the organization-selected stricter lifetime recovered through a hard-coded cap")
	}
	pp10AssertUnchangedAuthorityHead(t, fx, head)
	// dave is the fixture-default sponsor but the organization did not
	// appoint him; the default sponsor set would admit this request.
	f.call(t, "dave", http.MethodPost, protectedReadsBase+"requests", readProjectionIntent(f.e.p1, f.matter, f.e.users["carol"], "lifecycle", 1), http.StatusNotFound)
	if got := pp10Count(t, fx, `SELECT count(*) FROM synthetic_read_requests WHERE tenant_id=$1`, f.e.tenant); got != before {
		t.Fatal("unappointed default sponsor recovered a request outside the organization's selection")
	}
	// Exactly at the organization cap the stricter policy admits: the cap is
	// the organization's one-second value, not a refusal default.
	r := readRequest(t, f, "erin", f.e.p1, f.matter, f.e.users["carol"], "lifecycle", 1)
	// dave is an owner of the fixture-default row only; the default owner set
	// would let this approval succeed and issue a grant.
	path, body := readApprovePath(r)
	f.call(t, "dave", http.MethodPost, path, body, http.StatusNotFound)
	if grants := pp10Count(t, fx, `SELECT count(*) FROM synthetic_read_grants WHERE tenant_id=$1 AND request_id=$2`, f.e.tenant, r.ID); grants != 0 {
		t.Fatal("unappointed default owner produced a grant outside the organization's selection")
	}
	g := readApprove(t, f, "alice", r)
	// The org-selected reader recovers the protected page while the
	// organization-selected second is live. The in-window GET runs
	// immediately after approval; the grant-lifetime readback below it is
	// persistence-only and was moved after the GET (QUALITY r4 correction)
	// so no database round trip sits inside the one-second window on a
	// loaded rig.
	page := readPagePath(g, "lifecycle", f.e.p1, f.matter, "")
	f.call(t, "carol", http.MethodGet, page, "", http.StatusOK)
	var seconds int
	if err := f.e.st.DB.QueryRow(f.ctx, `SELECT extract(epoch FROM expires_at-approved_at)::int FROM synthetic_read_grants WHERE tenant_id=$1 AND id=$2`, f.e.tenant, g.ID).Scan(&seconds); err != nil || seconds != 1 {
		t.Fatalf("executed grant lifetime differs from the organization-selected second: expected=1 observed=%d query_error=%t", seconds, err != nil)
	}
	// Past the one-second organization lifetime the same reader is refused:
	// the org-selected expiry executes on the read path, and any hard-coded
	// longer lifetime would still serve the page here.
	time.Sleep(1500 * time.Millisecond)
	f.call(t, "carol", http.MethodGet, page, "", http.StatusNotFound)
}

type pp10CountTransport struct {
	base  http.RoundTripper
	calls atomic.Int64
}

func (c *pp10CountTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	c.calls.Add(1)
	return c.base.RoundTrip(r)
}

func TestPP10OrdinaryProfilesIgnoreClosedGate(t *testing.T) {
	fx := newPP10ContinuityFixture(t)
	f, e := fx.http, fx.http.e
	count := &pp10CountTransport{base: authority.UnixTransport(fx.listener.Addr().String())}
	fx.serving = authority.NewClient("http://ac/", fx.genesis.DeploymentID, fx.genesis.GenesisDigest, fx.vk, count).WithLineage(fx.lineage)
	gated, err := NewSyntheticProtectedReadsGated(f.ctx, e.auth.Verifier, f.identity, f.service, f.fixture.readback, records.NewAuthorityGate(fx.serving))
	if err != nil {
		t.Fatal(err)
	}
	f.h = gated
	g := f.grant(t, f.propose(t))
	e.auth.Records = &records.Service{Store: &records.Store{DB: e.st.DB}, Backend: e.auth.Evidence.Backend, Logf: func(string, ...any) {}}
	e.auth.Evidence.Lifecycle = e.auth.Records
	re := &recordsEnv{env: e, rs: e.auth.Records.Store, svc: e.auth.Records}
	turn := re.admitTurn("bob", e.p2, "pp10-ordinary-profile-control")
	var matter string
	if err := e.st.DB.QueryRow(f.ctx, `SELECT matter_id::text FROM projects WHERE id=$1`, e.p2).Scan(&matter); err != nil {
		t.Fatal(err)
	}
	status, _ := re.postJSON("dave", http.MethodPost, "/v1/holds", fmt.Sprintf(`{"matter_id":%q,"reason":"ordinary profile fixture"}`, matter), "Idempotency-Key", "pp10-ordinary-control")
	if status != http.StatusOK {
		t.Fatalf("ordinary held evidence positive setup failed: status=%d", status)
	}
	type observed struct {
		actor, path string
		status      int
		body        string
	}
	var controls []observed
	for _, route := range []struct{ actor, path string }{{"alice", "/v1/me"}, {"alice", "/v1/projects"}, {"bob", "/v1/artifacts/" + e.a2}, {"bob", "/v1/search?q=needle-two"}, {"dave", "/v1/retention/items/" + turn + "/events"}} {
		code, body := e.as(route.actor, http.MethodGet, route.path)
		if code != http.StatusOK {
			t.Fatalf("ordinary positive %s status=%d", route.path, code)
		}
		controls = append(controls, observed{route.actor, route.path, code, body})
	}
	f.exec(t, `UPDATE synthetic_authority_position SET position=position+1,acked_position=acked_position+1 WHERE tenant_id=$1`, e.tenant)
	f.call(t, "alice", http.MethodGet, membershipReadPath(e.p1, g.ID), "", http.StatusServiceUnavailable)
	if count.calls.Load() == 0 {
		t.Fatal("AC tripwire was not exercised by protected refusal")
	}
	before := count.calls.Load()
	for _, route := range controls {
		code, body := e.as(route.actor, http.MethodGet, route.path)
		if code != route.status || body != route.body {
			t.Fatalf("closed protected gate changed ordinary route %s", route.path)
		}
	}
	if count.calls.Load() != before {
		t.Fatal("ordinary identity/workspace/evidence route consulted protected authority gate")
	}
}

func TestPP10ACSigningCredentialCannotReadPostgreSQL(t *testing.T) {
	fx := newPP10ContinuityFixture(t)
	head, err := fx.serving.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	chain, err := fx.serving.Chain(fx.http.ctx, fx.http.e.tenant, 0)
	if err != nil || fx.serving.VerifyChain(chain, head) != nil {
		t.Fatal("AC signing credential positive control failed")
	}
	key, err := os.ReadFile(filepath.Join(filepath.Dir(fx.listener.Addr().String()), "ac.key"))
	if err != nil {
		t.Fatal("cannot load owned synthetic AC signing credential")
	}
	cfg, err := pgx.ParseConfig(os.Getenv("CHARTER_TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal("cannot parse native database fixture configuration")
	}
	cfg.Password = hex.EncodeToString(key)
	cfg.Fallbacks = nil
	conn, err := pgx.ConnectConfig(context.Background(), cfg)
	if conn != nil {
		_ = conn.Close(context.Background())
		t.Fatal("AC signing credential authenticated to PostgreSQL")
	}
	var authError *pgconn.PgError
	if !errors.As(err, &authError) || authError.Code != "28P01" {
		t.Fatal("AC-to-PostgreSQL control did not reach authoritative password refusal")
	}
	// Preserve private material only in the fixture's restricted AC namespace;
	// never emit credential bytes, DSNs, or secret-bearing errors to receipts.
	for i := range key {
		key[i] = 0
	}

}
