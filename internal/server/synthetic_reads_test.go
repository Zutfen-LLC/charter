package server

import (
	"fmt"
	"net/http"
	"testing"

	"github.com/Zutfen-LLC/charter/internal/oidc"
	"github.com/Zutfen-LLC/charter/internal/records"
	"github.com/jackc/pgx/v5"
)

func readProjectionIntent(project, matter, reader, projection string, lifetime int) string {
	return fmt.Sprintf(`{"project_id":%q,"matter_id":%q,"reader_id":%q,"projection":%q,"purpose":"fictional governance exercise","lifetime_seconds":%d}`, project, matter, reader, projection, lifetime)
}

func readApprovePath(r records.SyntheticReadRequest) (string, string) {
	return protectedReadsBase + "requests/" + r.ID + "/approve", fmt.Sprintf(`{"intent_digest":%q}`, r.Digest)
}

func readRevokePath(g records.SyntheticReadGrant) string {
	return protectedReadsBase + "grants/" + g.ID + "/revoke"
}

func readPagePath(g records.SyntheticReadGrant, projection, project, matter, args string) string {
	return protectedReadsBase + "grants/" + g.ID + "/" + projection + "?project_id=" + project + "&matter_id=" + matter + args
}

func readRequest(t *testing.T, f *membershipHTTP, actor, project, matter, reader, projection string, lifetime int) records.SyntheticReadRequest {
	t.Helper()
	return decodeMembership[records.SyntheticReadRequest](t, f.call(t, actor, http.MethodPost, protectedReadsBase+"requests", readProjectionIntent(project, matter, reader, projection, lifetime), 201))
}

func readApprove(t *testing.T, f *membershipHTTP, owner string, request records.SyntheticReadRequest) records.SyntheticReadGrant {
	t.Helper()
	path, body := readApprovePath(request)
	return decodeMembership[records.SyntheticReadGrant](t, f.call(t, owner, http.MethodPost, path, body, 201))
}

func newReadsHTTP(t *testing.T) *membershipHTTP {
	t.Helper()
	f := newMembershipHTTP(t)
	e := f.e
	f.exec(t, `INSERT INTO synthetic_read_policies(tenant_id,project_id,matter_id,sponsors,owners,revokers,max_seconds) VALUES
 ($1,$2,$3,ARRAY[$4::uuid],ARRAY[$4::uuid,$5::uuid,$6::uuid],ARRAY[$7::uuid],90),
 ($1,$8,$9,ARRAY[$4::uuid],ARRAY[$10::uuid],ARRAY[]::uuid[],90),
 ($11,$12,$13,ARRAY[$14::uuid],ARRAY[$15::uuid],ARRAY[]::uuid[],30)`, e.tenant, e.p1, f.matter,
		e.users["dave"], e.users["alice"], e.users["erin"], e.users["bob"], e.p2, f.otherMatter, e.users["carol"],
		e.otherTen, f.foreignProject, f.foreignMatter, e.users["zed"], f.foreignOwner)
	role := pgx.Identifier{f.records.Config().ConnConfig.User}.Sanitize()
	f.exec(t, `GRANT SELECT ON synthetic_read_policies,synthetic_read_requests,synthetic_read_grants,synthetic_read_audit_source TO `+role+`;
 GRANT INSERT ON synthetic_read_requests,synthetic_read_grants,synthetic_read_decisions TO `+role+`;
 GRANT UPDATE(revoked_at) ON synthetic_read_grants TO `+role+`;
 GRANT USAGE ON SEQUENCE synthetic_read_decisions_id_seq TO `+role)
	var err error
	f.h, err = NewSyntheticProtectedReads(f.ctx, e.auth.Verifier, f.identity, f.service, f.fixture.readback)
	if err != nil {
		t.Fatal(err)
	}
	v, err := oidc.NewVerifier(oidc.Config{Issuer: e.idp.Issuer, Audience: audience, TenantID: "tenant-b", RequiredScope: e.idp.Scope,
		Keys: &oidc.JWKSFetcher{URL: e.idp.JWKSURL(), AllowLoopbackHTTP: true}})
	if err != nil {
		t.Fatal(err)
	}
	f.foreign, err = NewSyntheticProtectedReads(f.ctx, v, f.identity, f.service, f.fixture.readback)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestSyntheticProtectedReadsHTTP(t *testing.T) {
	f := newReadsHTTP(t)
	e := f.e
	for _, projection := range []string{"lifecycle", "audit"} {
		intent := readProjectionIntent(e.p1, f.matter, e.users["alice"], projection, 60)
		for _, actor := range []string{"carol", "frank", "B:zed"} {
			f.call(t, actor, "POST", protectedReadsBase+"requests", intent, 404)
		}
		f.call(t, "dave", "POST", protectedReadsBase+"requests", readProjectionIntent(e.p1, f.matter, f.foreignSubject, projection, 60), 404)
		f.call(t, "dave", "POST", protectedReadsBase+"requests", readProjectionIntent(e.p1, f.otherMatter, e.users["alice"], projection, 60), 404)
		r := readRequest(t, f, "dave", e.p1, f.matter, e.users["alice"], projection, 60)
		path, body := readApprovePath(r)
		for _, actor := range []string{"dave", "alice", "carol", "frank", "B:owner"} {
			f.call(t, actor, "POST", path, body, 404)
		}
		f.call(t, "erin", "POST", path, fmt.Sprintf(`{"intent_digest":%q}`, fmt.Sprintf("%064x", 1)), 404)
		f.call(t, "alice", "GET", readPagePath(records.SyntheticReadGrant{ID: r.ID}, projection, e.p1, f.matter, ""), "", 404)
		g := readApprove(t, f, "erin", r)
		if again := readApprove(t, f, "erin", r); again != g {
			t.Fatal("approval retry changed the grant")
		}
		page := readPagePath(g, projection, e.p1, f.matter, "")
		f.call(t, "alice", "GET", page, "", 200)
		f.call(t, "carol", "GET", page, "", 404)
		f.call(t, "dave", "GET", page, "", 404)
		f.call(t, "B:subject", "GET", page, "", 404)
	}
	b := readRequest(t, f, "B:zed", f.foreignProject, f.foreignMatter, f.foreignSubject, "audit", 20)
	path, body := readApprovePath(b)
	f.call(t, "erin", "POST", path, body, 404)
	g := readApprove(t, f, "B:owner", b)
	f.call(t, "B:subject", "GET", readPagePath(g, "audit", f.foreignProject, f.foreignMatter, ""), "", 200)
	f.call(t, "B:zed", "POST", protectedReadsBase+"requests", readProjectionIntent(f.foreignProject, f.foreignMatter, f.foreignSubject, "audit", 31), 404)
}
