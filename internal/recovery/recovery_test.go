// SPDX-License-Identifier: Apache-2.0
package recovery

import (
	"context"
	"encoding/json"
	"net"
	"path/filepath"
	"testing"

	"github.com/Zutfen-LLC/charter/internal/authority"
	"github.com/Zutfen-LLC/charter/internal/store"
	"github.com/Zutfen-LLC/charter/internal/testdb"
	"github.com/jackc/pgx/v5/pgxpool"
)

func startRecoveryAC(t *testing.T, tenant string) (*authority.Client, *authority.Client, authority.Digest) {
	t.Helper()
	dir := t.TempDir()
	op, err := authority.GenerateOperatorKey()
	if err != nil {
		t.Fatal(err)
	}
	g, err := authority.Provision(dir, "recovery-test", op.Public)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := authority.NewServer(dir)
	if err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(dir, "ac.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() { _ = srv.Serve(ln) }()
	pub, err := authority.ParseKey(g.VerifyingKey)
	if err != nil {
		t.Fatal(err)
	}
	operator := authority.NewClient("http://ac/", g.DeploymentID, g.GenesisDigest, pub, authority.UnixTransport(sock)).WithOperator(op)
	lineageKey, err := authority.GenerateLineageKey()
	if err != nil {
		t.Fatal(err)
	}
	lineage := authority.NewClient("http://ac/", g.DeploymentID, g.GenesisDigest, pub, authority.UnixTransport(sock)).WithLineage(lineageKey)
	// Bootstrap the required active lineage through the existing guarded handoff protocol.
	p1 := &authority.AppendRequest{Kind: authority.KindLineageFence, TenantID: tenant, ExpectedSlot: 2, ExpectedAuthorityHead: 0, Admission: &authority.AdmissionBinding{Kind: "handoff", ID: "boot", Generation: 1}, Payload: []byte(`{"handoff_id":"boot","generation":1,"prior_lineage":"0000000000000000000000000000000000000000000000000000000000000000"}`)}
	p0 := authority.FencePendingPayload{ControlClass: "handoff", OpID: "boot", Generation: 1, Request: *p1}
	if _, _, err = operator.Append(context.Background(), &authority.AppendRequest{Kind: authority.KindFencePending, TenantID: tenant, ExpectedSlot: 1, Payload: mustJSON(t, p0)}); err != nil {
		t.Fatal(err)
	}
	_, _, err = operator.Append(context.Background(), p1)
	if err != nil {
		t.Fatal(err)
	}
	grant, _, err := operator.Append(context.Background(), &authority.AppendRequest{Kind: authority.KindLineageGrant, TenantID: tenant, Position: 1, GoverningDigest: authority.Digest{1}, ExpectedSlot: 3, ExpectedAuthorityHead: 0, Admission: &authority.AdmissionBinding{Kind: "handoff", ID: "boot", Generation: 1}, Payload: mustJSON(t, authority.LineageGrantPayload{HandoffID: "boot", Generation: 1, NewLineage: lineageKey.Digest(), FencedLineage: authority.ZeroDigest})})
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = operator.Append(context.Background(), &authority.AppendRequest{Kind: authority.KindLineageHandoffComplete, TenantID: tenant, ExpectedSlot: 4, ExpectedAuthorityHead: 1, Admission: &authority.AdmissionBinding{Kind: "handoff", ID: "boot", Generation: 1}, Payload: mustJSON(t, authority.LineageHandoffCompletePayload{HandoffID: "boot", Generation: 1, GrantPosition: 1, GrantDigest: grant.Digest})})
	if err != nil {
		t.Fatal(err)
	}
	return operator, lineage, lineageKey.Digest()
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, e := json.Marshal(v)
	if e != nil {
		t.Fatal(e)
	}
	return b
}

func TestConstructorRequiresOperatorPeer(t *testing.T) {
	pool := testdb.New(t)
	tenant, err := (&store.Store{DB: pool}).CreateTenant(context.Background(), "https://fixture.invalid", "recovery-test", "recovery fixture")
	if err != nil {
		t.Fatal(err)
	}
	operator, lineage, _ := startRecoveryAC(t, tenant)
	if _, err := NewService(lineage, pool); err == nil {
		t.Fatal("lineage client accepted")
	}
	if _, err := NewService(operator, pool); err != nil {
		t.Fatalf("operator rejected: %v", err)
	}
}

func TestDrainRefusesLineageNotBoundByAdmission(t *testing.T) {
	ctx := context.Background()
	svc, ac, tenant := recoveryProtocolFixture(t)
	head, err := ac.Head(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	id, _, err := svc.Admission(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	wrong := authority.Digest{9}
	if wrong == head.ActiveLineage {
		t.Fatal("fixture lineage collided with mismatch control")
	}
	_, err = svc.Drain(ctx, tenant, id, DrainOptions{OldLineageDigest: wrong, EngineTerminated: true, TerminationVerified: true, Evidence: json.RawMessage(`{"custody_receipt":"wrong-lineage"}`)})
	if err == nil {
		t.Fatal("drain accepted proof naming a lineage other than the admitted prior lineage")
	}
	var n int
	if err = svc.PG.QueryRow(ctx, `SELECT count(*) FROM synthetic_recovery_audit WHERE tenant_id=$1 AND action='drain' AND outcome='allow' AND recovery_id=$2`, tenant, id).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("mismatched proof persisted as successful drain: rows=%d", n)
	}
}

func TestDrainRefusesUnprovenTermination(t *testing.T) {
	pool := testdb.New(t)
	tenant, err := (&store.Store{DB: pool}).CreateTenant(context.Background(), "https://fixture.invalid", "recovery-test", "recovery fixture")
	if err != nil {
		t.Fatal(err)
	}
	operator, _, lineage := startRecoveryAC(t, tenant)
	svc, err := NewService(operator, pool)
	if err != nil {
		t.Fatal(err)
	}
	id, _, err := svc.Admission(context.Background(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	_, err = svc.Drain(context.Background(), tenant, id, DrainOptions{OldLineageDigest: lineage, EngineTerminated: true})
	if err == nil {
		t.Fatal("unverified engine termination was accepted")
	}
	var n int
	if err = pool.QueryRow(context.Background(), `SELECT count(*) FROM synthetic_recovery_audit WHERE action='drain' AND outcome='deny'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("expected deny audit, got %d", n)
	}
}

func TestDrainAcceptsVerifiedAdmissionBarrierAlternative(t *testing.T) {
	ctx := context.Background()
	svc, ac, tenant := recoveryProtocolFixture(t)
	head, err := ac.Head(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	id, generation, err := svc.Admission(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	proof := json.RawMessage(`{"barrier":"old-login-no-login","backends_terminated":true,"prepared_resolved":true}`)
	if _, err = svc.Drain(ctx, tenant, id, DrainOptions{OldLineageDigest: head.ActiveLineage, AdmissionBarrierVerified: true, Evidence: proof}); err != nil {
		t.Fatalf("verified admission-barrier drain refused: %v", err)
	}
	if _, err = svc.CaptureAndFence(ctx, tenant, id, generation); err != nil {
		t.Fatalf("persisted admission-barrier proof did not survive capture validation: %v", err)
	}
}

// The unit suite uses the owner pool; guarded-login privilege separation is
// exercised only by the tagged qualification harness.
var _ *pgxpool.Pool
