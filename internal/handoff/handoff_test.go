// SPDX-License-Identifier: Apache-2.0

package handoff

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"testing"

	"github.com/Zutfen-LLC/charter/internal/authority"
	"github.com/Zutfen-LLC/charter/internal/testdb"
	"github.com/jackc/pgx/v5/pgxpool"
)

func handoffAC(t *testing.T) (*authority.Client, *authority.Client, *authority.LineageKey, func(*authority.LineageKey) *authority.Client) {
	t.Helper()
	dir := t.TempDir()
	op, err := authority.GenerateOperatorKey()
	if err != nil {
		t.Fatal(err)
	}
	g, err := authority.Provision(dir, "charter74-handoff-test", op.Public)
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
	vk, err := authority.ParseKey(g.VerifyingKey)
	if err != nil {
		t.Fatal(err)
	}
	transport := authority.UnixTransport(sock)
	opClient := authority.NewClient("http://ac/", g.DeploymentID, g.GenesisDigest, vk, transport).WithOperator(op)
	lineage, err := authority.GenerateLineageKey()
	if err != nil {
		t.Fatal(err)
	}
	serving := authority.NewClient("http://ac/", g.DeploymentID, g.GenesisDigest, vk, transport).WithLineage(lineage)
	makeServing := func(k *authority.LineageKey) *authority.Client {
		return authority.NewClient("http://ac/", g.DeploymentID, g.GenesisDigest, vk, transport).WithLineage(k)
	}
	return opClient, serving, lineage, makeServing
}

func TestBootstrapActivatesLineage(t *testing.T) {
	pool := testdb.New(t)
	ctx := context.Background()
	tenant := seedTenant(t, pool)
	op, serving, lineage, _ := handoffAC(t)
	if _, err := NewService(serving, pool); err == nil {
		t.Fatal("serving-class AC client accepted as guarded operator")
	}
	s, err := NewService(op, pool)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Bootstrap(ctx, tenant, lineage.Digest()); err != nil {
		t.Fatal(err)
	}
	head, err := serving.Head(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	if head.LineageStatus != "active" || head.AuthorityHead != 1 {
		t.Fatalf("unexpected head: %+v", head)
	}
	var position, acked uint64
	var digest []byte
	if err := pool.QueryRow(ctx, `SELECT position,acked_position,acked_digest FROM synthetic_authority_position WHERE tenant_id=$1`, tenant).Scan(&position, &acked, &digest); err != nil {
		t.Fatal(err)
	}
	if position != 1 || acked != 1 || len(digest) != 32 {
		t.Fatalf("bad markers pos=%d ack=%d digest=%x", position, acked, digest)
	}
	head, err = s.Status(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	if head.ControlSlot.Kind != "" {
		t.Fatalf("control slot not cleared: %+v", head.ControlSlot)
	}
}

func TestInterruptedAfterGrantAcknowledgmentRetryIsIdempotent(t *testing.T) {
	pool := testdb.New(t)
	ctx := context.Background()
	tenant := seedTenant(t, pool)
	op, _, _, _ := handoffAC(t)
	s, err := NewService(op, pool)
	if err != nil {
		t.Fatal(err)
	}
	next, err := authority.GenerateLineageKey()
	if err != nil {
		t.Fatal(err)
	}
	head, err := op.Head(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	evidence := DrainEvidence{EngineTerminated: true, SystemIdentifier: "test-system-retry", NoPreparedXacts: true, OldLineageDigest: authority.ZeroDigest}
	fence := authority.LineageFencePayload{HandoffID: randomID(), Generation: 1, PriorLineage: authority.ZeroDigest, Reason: "bootstrap", ActorID: "guarded-operator"}
	fenceBytes, _ := json.Marshal(fence)
	p1 := &authority.AppendRequest{Kind: authority.KindLineageFence, TenantID: tenant, Payload: fenceBytes, ExpectedSlot: head.SlotHead + 2, ExpectedAuthorityHead: head.AuthorityHead, Admission: &authority.AdmissionBinding{Kind: "handoff", ID: fence.HandoffID, Generation: 1}}
	p0, _ := json.Marshal(authority.FencePendingPayload{ControlClass: "handoff", OpID: fence.HandoffID, Generation: 1, Request: *p1})
	if _, _, err = op.Append(ctx, &authority.AppendRequest{Kind: authority.KindFencePending, TenantID: tenant, Payload: p0, ExpectedSlot: head.SlotHead + 1, ExpectedAuthorityHead: head.AuthorityHead}); err != nil {
		t.Fatal(err)
	}
	if _, _, err = op.Append(ctx, p1); err != nil {
		t.Fatal(err)
	}
	if err = s.auditDrain(ctx, tenant, true, evidence); err != nil {
		t.Fatal(err)
	}
	gov, err := s.governingDigest(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	auditID, err := s.nextAuditID(ctx)
	if err != nil {
		t.Fatal(err)
	}
	grantPayload := authority.LineageGrantPayload{HandoffID: fence.HandoffID, Generation: 1, NewLineage: next.Digest(), FencedLineage: authority.ZeroDigest, TargetImage: evidence.SystemIdentifier, DrainEvidence: mustJSON(evidence), ReceiptDigest: receiptDigest(tenant, fence.HandoffID, 1, next.Digest(), gov, evidence, auditID), AuditID: fmt.Sprint(auditID)}
	grantBytes, _ := json.Marshal(grantPayload)
	current, err := op.Head(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = op.Append(ctx, &authority.AppendRequest{Kind: authority.KindLineageGrant, TenantID: tenant, Position: 1, GoverningDigest: gov, ExpectedSlot: current.SlotHead + 1, ExpectedAuthorityHead: 0, Admission: &authority.AdmissionBinding{Kind: "handoff", ID: fence.HandoffID, Generation: 1}, Payload: grantBytes}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if err = s.RetryAcknowledgment(ctx, tenant); err != nil {
			t.Fatalf("retry %d: %v", i+1, err)
		}
	}
	var count int
	if err = pool.QueryRow(ctx, `SELECT count(*) FROM synthetic_control_acknowledgments WHERE tenant_id=$1 AND kind='lineage_grant'`, tenant).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("expected exactly one acknowledgment, got %d", count)
	}
	completed, err := op.Head(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	if completed.ControlSlot.Kind != "" || completed.ActiveLineage != next.Digest() {
		t.Fatalf("handoff did not complete: %+v", completed)
	}
}

func TestHandoffDrainRefusalLeavesTenantFenced(t *testing.T) {
	pool := testdb.New(t)
	ctx := context.Background()
	tenant := seedTenant(t, pool)
	op, serving, lineage, _ := handoffAC(t)
	s, err := NewService(op, pool)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Bootstrap(ctx, tenant, lineage.Digest()); err != nil {
		t.Fatal(err)
	}
	next, err := authority.GenerateLineageKey()
	if err != nil {
		t.Fatal(err)
	}
	err = s.Handoff(ctx, tenant, lineage.Digest(), next.Digest(), DrainEvidence{})
	if err == nil {
		t.Fatal("handoff without positive drain evidence succeeded")
	}
	var api *authority.APIError
	if errors.As(err, &api) && api.Code == "" {
		t.Fatalf("unexpected API error: %v", err)
	}
	info, err := serving.Head(ctx, tenant)
	if err == nil || info.LineageStatus != "fenced" {
		t.Fatalf("old lineage not held closed: head=%+v err=%v", info, err)
	}
	var denied int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM synthetic_recovery_audit WHERE tenant_id=$1 AND action='drain' AND outcome='deny'`, tenant).Scan(&denied); err != nil {
		t.Fatal(err)
	}
	if denied != 1 {
		t.Fatalf("expected one drain denial, got %d", denied)
	}
}

func TestHandoffSupersedesPriorLineage(t *testing.T) {
	pool := testdb.New(t)
	ctx := context.Background()
	tenant := seedTenant(t, pool)
	op, first, firstKey, makeServing := handoffAC(t)
	s, err := NewService(op, pool)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Bootstrap(ctx, tenant, firstKey.Digest()); err != nil {
		t.Fatal(err)
	}
	secondKey, err := authority.GenerateLineageKey()
	if err != nil {
		t.Fatal(err)
	}
	evidence := DrainEvidence{EngineTerminated: true, SystemIdentifier: "test-system-1", NoPreparedXacts: true, OldLineageDigest: firstKey.Digest()}
	if err := s.Handoff(ctx, tenant, firstKey.Digest(), secondKey.Digest(), evidence); err != nil {
		t.Fatal(err)
	}
	old, err := first.Head(ctx, tenant)
	if err == nil || (old.LineageStatus != "superseded" && old.LineageStatus != "fenced") {
		t.Fatalf("old lineage remains active: %+v err=%v", old, err)
	}
	second := makeServing(secondKey)
	newHead, err := second.Head(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	if newHead.LineageStatus != "active" {
		t.Fatalf("new lineage not active: %+v", newHead)
	}
	head, err := s.Status(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	if head.AuthorityHead != 2 || head.ActiveLineage != secondKey.Digest() || head.ControlSlot.Kind != "" {
		t.Fatalf("bad completed handoff: %+v", head)
	}
	if err := s.Handoff(ctx, tenant, firstKey.Digest(), secondKey.Digest(), evidence); err != nil {
		t.Fatalf("completed retry: %v", err)
	}
}

func seedTenant(t *testing.T, pool *pgxpool.Pool) string {
	t.Helper()
	ctx := context.Background()
	var id string
	err := pool.QueryRow(ctx, `INSERT INTO tenants(issuer,idp_tenant_id,name) VALUES ('https://handoff.test','handoff-'||gen_random_uuid()::text,'handoff test') RETURNING id`).Scan(&id)
	if err != nil {
		t.Fatal(err)
	}
	return id
}
