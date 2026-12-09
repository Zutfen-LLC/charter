// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
)

func startAC(t *testing.T, dir string) (*Server, *Client, *Client, *OperatorKey, *LineageKey) {
	t.Helper()
	ctx := context.Background()
	op, err := GenerateOperatorKey()
	if err != nil {
		t.Fatal(err)
	}
	g, err := Provision(dir, "charter74-test", op.Public)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewServer(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	sock := filepath.Join(dir, "ac.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() { _ = srv.Serve(ln) }()

	verifyingKey, _ := ParseKey(g.VerifyingKey)
	opClient := NewClient("http://ac/", g.DeploymentID, g.GenesisDigest, verifyingKey, UnixTransport(sock)).WithOperator(op)
	lineage, err := GenerateLineageKey()
	if err != nil {
		t.Fatal(err)
	}
	svc := NewClient("http://ac/", g.DeploymentID, g.GenesisDigest, verifyingKey, UnixTransport(sock)).WithLineage(lineage)
	// Wait for the socket to serve.
	deadline := 50
	for i := 0; i < deadline; i++ {
		if _, err := opClient.Head(ctx, "t1"); err == nil || err.Error() != "" {
			break
		}
	}
	return srv, svc, opClient, op, lineage
}

func mustJSON(t *testing.T, v any) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// bootstrapHandoff performs the guarded bootstrap: fence (none) → drain →
// grant → target ack → completion, activating the serving lineage.
func bootstrapHandoff(t *testing.T, c *Client, tenant string, lineage Digest, generation uint64) {
	t.Helper()
	ctx := context.Background()
	fenceReq := &AppendRequest{
		Kind: KindLineageFence, TenantID: tenant, ExpectedSlot: 2, ExpectedAuthorityHead: 0,
		Admission: &AdmissionBinding{Kind: "handoff", ID: "h1", Generation: generation},
		Payload:   mustJSON(t, LineageFencePayload{HandoffID: "h1", Generation: generation}),
	}
	appendPendingFixture(t, c, fenceReq)
	fence, _, err := c.Append(ctx, fenceReq)
	if err != nil {
		t.Fatalf("fence: %v", err)
	}
	grant, _, err := c.Append(ctx, &AppendRequest{
		Kind: KindLineageGrant, TenantID: tenant, Position: 1, GoverningDigest: Digest{1},
		ExpectedSlot: 3, ExpectedAuthorityHead: 0,
		Admission: &AdmissionBinding{Kind: "handoff", ID: "h1", Generation: generation},
		Payload:   mustJSON(t, LineageGrantPayload{HandoffID: "h1", Generation: generation, NewLineage: lineage, FencedLineage: ZeroDigest}),
	})
	if err != nil {
		t.Fatalf("grant: %v", err)
	}
	_, _, err = c.Append(ctx, &AppendRequest{
		Kind: KindLineageHandoffComplete, TenantID: tenant, ExpectedSlot: 4, ExpectedAuthorityHead: 1,
		Admission: &AdmissionBinding{Kind: "handoff", ID: "h1", Generation: generation},
		Payload:   mustJSON(t, LineageHandoffCompletePayload{HandoffID: "h1", Generation: generation, GrantPosition: grant.Position, GrantDigest: grant.Digest}),
	})
	if err != nil {
		t.Fatalf("complete: %v", err)
	}
	_ = fence
}

func TestBootstrapIntentTransitionAcknowledge(t *testing.T) {
	dir := t.TempDir()
	_, svc, op, _, lineage := startAC(t, dir)
	const tenant = "t1"
	bootstrapHandoff(t, op, tenant, lineage.Digest(), 1)

	ctx := context.Background()
	head, err := svc.Head(ctx, tenant)
	if err != nil {
		t.Fatalf("head after bootstrap: %v", err)
	}
	if head.AuthorityHead != 1 || head.LineageStatus != "active" || head.ActiveLineage != lineage.Digest() {
		t.Fatalf("unexpected head: %+v", head)
	}

	// Phase 0: intent.
	_, _, err = svc.Append(ctx, &AppendRequest{
		Kind: KindIntent, TenantID: tenant, ExpectedSlot: 5, ExpectedAuthorityHead: 1,
		Payload: mustJSON(t, IntentPayload{IntentID: "i1", Transition: TransitionPayload{
			Kind: "revoke", GrantTable: "synthetic_read_grants", GrantID: "g1", ActorID: "u1"}}),
	})
	if err != nil {
		t.Fatalf("intent: %v", err)
	}
	head, err = svc.Head(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	if len(head.UnresolvedIntents) != 1 || head.UnresolvedIntents[0] != "i1" {
		t.Fatalf("intent unresolved set wrong: %v", head.UnresolvedIntents)
	}

	// Phase 2: authority record resolving the intent.
	rec, _, err := svc.Append(ctx, &AppendRequest{
		Kind: KindRevoke, TenantID: tenant, Position: 2, GoverningDigest: Digest{2},
		ExpectedSlot: 6, ExpectedAuthorityHead: 1,
		Payload: mustJSON(t, TransitionPayload{Kind: "revoke", GrantTable: "synthetic_read_grants", GrantID: "g1", ActorID: "u1", IntentID: "i1"}),
	})
	if err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if rec.CompletionRoot != ZeroDigest {
		t.Fatal("completion root should be carried unchanged")
	}
	head, err = svc.Head(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	if head.AuthorityHead != 2 || len(head.UnresolvedIntents) != 0 {
		t.Fatalf("head after revoke: %+v", head)
	}

	// A stale CAS (expected head behind) is rejected: Q-28-style delayed
	// pre-fence forwarding.
	_, _, err = svc.Append(ctx, &AppendRequest{
		Kind: KindRevoke, TenantID: tenant, Position: 3, GoverningDigest: Digest{3},
		ExpectedSlot: 7, ExpectedAuthorityHead: 1,
		Payload: mustJSON(t, TransitionPayload{Kind: "revoke", GrantTable: "synthetic_read_grants", GrantID: "g9", ActorID: "u1", IntentID: "i1"}),
	})
	if err == nil {
		t.Fatal("stale CAS append accepted")
	}
}

func TestRestartPersistenceAndTamperRefusal(t *testing.T) {
	dir := t.TempDir()
	srv, svc, op, _, lineage := startAC(t, dir)
	const tenant = "t2"
	bootstrapHandoff(t, op, tenant, lineage.Digest(), 1)
	ctx := context.Background()
	_, _, err := svc.Append(ctx, &AppendRequest{
		Kind: KindIntent, TenantID: tenant, ExpectedSlot: 5, ExpectedAuthorityHead: 1,
		Payload: mustJSON(t, IntentPayload{IntentID: "i2", Transition: TransitionPayload{Kind: "revoke", GrantTable: "t", GrantID: "g", ActorID: "u"}}),
	})
	if err != nil {
		t.Fatal(err)
	}

	// Restart from disk: state must be identical.
	if err := srv.Close(); err != nil {
		t.Fatal(err)
	}
	srv2, err := NewServer(dir)
	if err != nil {
		t.Fatal(err)
	}
	st := srv2.tenant(tenant)
	if st.authorityHead != 1 || len(st.intents) != 1 || st.activeLineage != lineage.Digest() {
		t.Fatalf("state not restored: %+v", st.headInfo(srv2))
	}

	// Tamper with the persisted chain: boot must refuse.
	path := filepath.Join(dir, "tenants", tenant+".jsonl")
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	tampered := []byte{}
	for _, line := range splitLines(body) {
		var r Record
		if json.Unmarshal(line, &r) == nil && r.Kind == KindIntent {
			r.Payload = json.RawMessage(`{"intent_id":"evil","transition":{"kind":"revoke","grant_table":"t","grant_id":"g","actor_id":"u"}}`)
			r.Digest = r.DigestOf() // recomputed, but signature is now invalid
			b, _ := json.Marshal(r)
			tampered = append(append(tampered, b...), '\n')
			continue
		}
		tampered = append(append(tampered, line...), '\n')
	}
	if err := os.WriteFile(path, tampered, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := srv2.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := NewServer(dir); err == nil {
		t.Fatal("tampered store booted")
	}
}

func splitLines(b []byte) [][]byte {
	var out [][]byte
	start := 0
	for i, c := range b {
		if c == '\n' {
			if i > start {
				out = append(out, b[start:i])
			}
			start = i + 1
		}
	}
	if start < len(b) {
		out = append(out, b[start:])
	}
	return out
}

func TestNeverGrantedLineageRejected(t *testing.T) {
	dir := t.TempDir()
	_, _, op, _, lineage := startAC(t, dir)
	const tenant = "t3"
	bootstrapHandoff(t, op, tenant, lineage.Digest(), 1)

	// A second lineage that was never granted cannot read the gated head.
	other, err := GenerateLineageKey()
	if err != nil {
		t.Fatal(err)
	}
	g := svc0Genesis(t, dir)
	verifyingKey, _ := ParseKey(g.VerifyingKey)
	svcOther := NewClient("http://ac/", g.DeploymentID, g.GenesisDigest, verifyingKey, UnixTransport(filepath.Join(dir, "ac.sock"))).WithLineage(other)
	_, err = svcOther.Head(context.Background(), tenant)
	if err == nil {
		t.Fatal("never-granted lineage read the gated head")
	}
	var api *APIError
	if !errors.As(err, &api) || api.Code != "forbidden" {
		t.Fatalf("expected forbidden, got %v", err)
	}
	// But the rejection carries the head snapshot for classification.
	if api.Head == nil || api.Head.AuthorityHead != 1 {
		t.Fatal("rejection missing head snapshot")
	}
}

func svc0Genesis(t *testing.T, dir string) Genesis {
	t.Helper()
	body, err := os.ReadFile(filepath.Join(dir, "genesis.json"))
	if err != nil {
		t.Fatal(err)
	}
	var g Genesis
	if err := json.Unmarshal(body, &g); err != nil {
		t.Fatal(err)
	}
	return g
}
