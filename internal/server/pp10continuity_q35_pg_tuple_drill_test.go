//go:build pp10continuity && pp10drill

// SPDX-License-Identifier: Apache-2.0
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/Zutfen-LLC/charter/internal/authority"
	"github.com/Zutfen-LLC/charter/internal/handoff"
	"github.com/jackc/pgx/v5"
)

func init() {
	pp10DrillExtensions = append(pp10DrillExtensions, struct {
		id string
		fn func(*testing.T, *drillRig) string
	}{"Q-35-PG-TUPLE", drillQ35PGTuple})
}

// This barrier only holds the first handoff terminal, before dispatch. The
// parked request is deliberately abandoned after the mismatch control: that
// control consumes a later operator nonce, so replaying the parked request
// would not test the handoff binding. A fresh real retry supplies a new nonce.
type q35TerminalBarrier struct {
	base    http.RoundTripper
	once    sync.Once
	arrived chan authority.AppendRequest
	release chan struct{}
}

func (b *q35TerminalBarrier) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Path != "/append" {
		return b.base.RoundTrip(r)
	}
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, err
	}
	r.Body = io.NopCloser(bytes.NewReader(raw))
	var a authority.AppendRequest
	if json.Unmarshal(raw, &a) != nil || a.Kind != authority.KindLineageHandoffComplete {
		return b.base.RoundTrip(r)
	}
	first := false
	b.once.Do(func() { first = true })
	if !first {
		return b.base.RoundTrip(r)
	}
	select {
	case b.arrived <- a:
	case <-r.Context().Done():
		return nil, r.Context().Err()
	}
	select {
	case <-b.release:
		return nil, errors.New("q35: parked terminal intentionally not dispatched after control")
	case <-r.Context().Done():
		return nil, r.Context().Err()
	}
}

func q35ReadChain(t *testing.T, fx *pp10ContinuityFixture) (authority.HeadInfo, []authority.Record) {
	t.Helper()
	ctx, tenant := fx.http.ctx, fx.http.e.tenant
	h, err := fx.serving.Head(ctx, tenant)
	if err != nil {
		var api *authority.APIError
		// The old serving key is fenced both while H is active and after
		// handoff. Head deliberately returns a forbidden response carrying
		// the authenticated head snapshot; it is not an open-gate result.
		if !errors.As(err, &api) || api.Code != "forbidden" || api.Head == nil || (api.Detail != "lineage fenced" && api.Detail != "lineage superseded") {
			t.Fatal(err)
		}
	}
	c, err := fx.serving.Chain(ctx, tenant, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err = fx.serving.VerifyChain(c, h); err != nil {
		t.Fatal(err)
	}
	if len(c) == 0 || uint64(len(c)) != h.SlotHead || c[0].PrevDigest != h.GenesisDigest {
		t.Fatal("incomplete AC chain")
	}
	var d authority.Digest
	for i, r := range c {
		if r.TenantID != tenant || r.Slot != uint64(i+1) {
			t.Fatal("non-contiguous tenant chain")
		}
		if r.Kind.IsAuthority() {
			d = r.Digest
		}
	}
	if d != h.AuthorityHeadDigest {
		t.Fatal("authority head digest mismatch")
	}
	return h, c
}
func q35OwnedGrant(t *testing.T, h authority.HeadInfo, chain []authority.Record, prior, next authority.Digest) (authority.Record, authority.LineageGrantPayload) {
	t.Helper()
	if h.ControlSlot.Kind != "handoff" || h.ControlSlot.Stage != "granted" || h.ControlSlot.ID == "" || h.ControlSlot.Generation == 0 {
		t.Fatalf("not granted handoff: %+v", h.ControlSlot)
	}
	var grant authority.Record
	var gp authority.LineageGrantPayload
	n := 0
	for _, r := range chain {
		if r.Kind == authority.KindLineageGrant {
			var p authority.LineageGrantPayload
			if err := json.Unmarshal(r.Payload, &p); err != nil {
				t.Fatal(err)
			}
			if p.HandoffID == h.ControlSlot.ID && p.Generation == h.ControlSlot.Generation {
				grant, gp = r, p
				n++
			}
		}
	}
	if n != 1 || gp.FencedLineage != prior || gp.NewLineage != next || grant.Position != h.AuthorityHead || grant.Digest != h.AuthorityHeadDigest {
		t.Fatal("exact owned grant missing")
	}
	return grant, gp
}
func q35AuditCount(t *testing.T, fx *pp10ContinuityFixture) int {
	t.Helper()
	return pp10RowCount(t, fx, `SELECT count(*) FROM synthetic_recovery_audit WHERE tenant_id=$1 AND action='completion'`, fx.http.e.tenant)
}

// A single read-only REPEATABLE READ transaction on the independent audit
// pool observes the committed marker, acknowledgment and audit in one snapshot.
func q35ReadTuple(t *testing.T, fx *pp10ContinuityFixture, g authority.Record, p authority.LineageGrantPayload, expectedAudits int) {
	t.Helper()
	ctx, tenant := fx.http.ctx, fx.http.e.tenant
	tx, err := fx.audit.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	var position, marked, acked uint64
	var rec, receipt, root, detail, marker []byte
	var auditID int64
	var action, outcome string
	err = tx.QueryRow(ctx, `SELECT c.position,c.record_digest,c.receipt_digest,c.completion_root,c.audit_id,a.action,a.outcome,a.detail_digest,p.position,p.acked_position,p.acked_digest FROM synthetic_control_acknowledgments c JOIN synthetic_recovery_audit a ON a.tenant_id=c.tenant_id AND a.id=c.audit_id JOIN synthetic_authority_position p ON p.tenant_id=c.tenant_id WHERE c.tenant_id=$1 AND c.position=$2 AND c.kind='lineage_grant'`, tenant, g.Position).Scan(&position, &rec, &receipt, &root, &auditID, &action, &outcome, &detail, &marked, &acked, &marker)
	if err != nil || position != g.Position || marked != position || acked != position || !bytes.Equal(rec, g.Digest[:]) || !bytes.Equal(marker, rec) || !bytes.Equal(receipt, p.ReceiptDigest[:]) || !bytes.Equal(detail, receipt) || !bytes.Equal(root, g.CompletionRoot[:]) || fmt.Sprint(auditID) != p.AuditID || action != "completion" || outcome != "allow" {
		t.Fatalf("independent PG tuple mismatch: %v", err)
	}
	var audits, acks int
	if err = tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM synthetic_recovery_audit WHERE tenant_id=$1 AND action='completion'), (SELECT count(*) FROM synthetic_control_acknowledgments WHERE tenant_id=$1 AND position=$2 AND kind='lineage_grant')`, tenant, g.Position).Scan(&audits, &acks); err != nil || audits != expectedAudits || acks != 1 {
		t.Fatalf("snapshot counts audit=%d want=%d ack=%d err=%v", audits, expectedAudits, acks, err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}
func q35ExactTerminal(t *testing.T, h authority.HeadInfo, chain []authority.Record, owner authority.ControlSlot, g authority.Record, p authority.LineageGrantPayload, next authority.Digest) authority.Record {
	t.Helper()
	if h.ControlSlot.Kind != "" || h.ActiveLineage != next {
		t.Fatal("owner not cleared to exact target")
	}
	n := 0
	var terminal authority.Record
	for _, r := range chain {
		if r.Kind == authority.KindLineageHandoffComplete {
			var x authority.LineageHandoffCompletePayload
			if err := json.Unmarshal(r.Payload, &x); err != nil {
				t.Fatal(err)
			}
			if x.HandoffID == owner.ID && x.Generation == owner.Generation {
				n++
				terminal = r
				if x.GrantPosition != g.Position || x.GrantDigest != g.Digest || x.ReceiptDigest != p.ReceiptDigest || x.AuditID != p.AuditID || x.TargetImage != p.TargetImage {
					t.Fatal("terminal grant binding mismatch")
				}
			}
		}
	}
	if n != 1 {
		t.Fatalf("terminal count=%d", n)
	}
	return terminal
}

func drillQ35PGTuple(t *testing.T, rig *drillRig) string {
	fx := newPP10DrillFixture(t, rig, rig.lineage)
	ctx, tenant := fx.http.ctx, fx.http.e.tenant
	surfaces := pp10AllSurfaces(t, fx)
	next, err := authority.GenerateLineageKey()
	if err != nil {
		t.Fatal(err)
	}
	baseline := q35AuditCount(t, fx)
	// Start from a durable owned grant, then exercise the normal ackGrant commit.
	handoff.AckFault = func() bool { return true }
	defer func() { handoff.AckFault = nil }()
	err = fx.handoff.Handoff(ctx, tenant, fx.lineage.Digest(), next.Digest(), drillHandoffEvidence(t, fx))
	handoff.AckFault = nil
	if err == nil || err.Error() != "handoff: acknowledgment fault injected" {
		t.Fatalf("grant setup: %v", err)
	}
	owner, chain := q35ReadChain(t, fx)
	grant, gp := q35OwnedGrant(t, owner, chain, fx.lineage.Digest(), next.Digest())
	if n := pp10RowCount(t, fx, `SELECT count(*) FROM synthetic_control_acknowledgments WHERE tenant_id=$1 AND position=$2`, tenant, grant.Position); n != 0 || q35AuditCount(t, fx) != baseline {
		t.Fatal("precommit tuple unexpectedly exists")
	}
	b := &q35TerminalBarrier{base: rig.transport, arrived: make(chan authority.AppendRequest, 1), release: make(chan struct{})}
	fx.operatorTransport.Use(b)
	callCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	done := make(chan error, 1)
	released := false
	defer func() {
		cancel()
		if !released {
			close(b.release)
		}
		fx.operatorTransport.Use(rig.transport)
	}()
	go func() { done <- fx.handoff.RetryAcknowledgment(callCtx, tenant) }()
	var captured authority.AppendRequest
	select {
	case captured = <-b.arrived:
	case err := <-done:
		t.Fatalf("retry ended before barrier: %v", err)
	case <-callCtx.Done():
		t.Fatal("terminal did not reach barrier")
	}
	if captured.TenantID != tenant || captured.ExpectedSlot != owner.SlotHead+1 || captured.ExpectedAuthorityHead != owner.AuthorityHead || captured.Admission == nil || captured.Admission.Kind != "handoff" || captured.Admission.ID != owner.ControlSlot.ID || captured.Admission.Generation != owner.ControlSlot.Generation {
		t.Fatal("parked terminal CAS/owner mismatch")
	}
	var requested authority.LineageHandoffCompletePayload
	if json.Unmarshal(captured.Payload, &requested) != nil || requested.HandoffID != owner.ControlSlot.ID || requested.Generation != owner.ControlSlot.Generation || requested.GrantPosition != grant.Position || requested.GrantDigest != grant.Digest || requested.ReceiptDigest != gp.ReceiptDigest || requested.AuditID != gp.AuditID || requested.TargetImage != gp.TargetImage {
		t.Fatal("parked terminal does not carry the exact committed tuple")
	}
	t.Logf("Q35_PG_TUPLE tenant=%s owner=%s generation=%d expected_slot=%d expected_authority_head=%d completion_audit_baseline=%d", tenant, owner.ControlSlot.ID, owner.ControlSlot.Generation, captured.ExpectedSlot, captured.ExpectedAuthorityHead, baseline)
	h, c := q35ReadChain(t, fx)
	if !reflect.DeepEqual(h.ControlSlot, owner.ControlSlot) || h.SlotHead != owner.SlotHead || h.AuthorityHead != owner.AuthorityHead || len(c) != len(chain) {
		t.Fatal("owner or slot changed before terminal")
	}
	q35ReadTuple(t, fx, grant, gp, baseline+1)
	for _, s := range surfaces {
		drillRequireClosedRelease(t, fx, s)
	}
	// A real signed mismatch: preserve owner and CAS coordinates but alter the
	// grant digest; verify the server's exact grant-binding refusal.
	bad := authority.LineageHandoffCompletePayload{HandoffID: gp.HandoffID, Generation: gp.Generation, GrantPosition: grant.Position, GrantDigest: authority.ZeroDigest, TargetImage: gp.TargetImage, ReceiptDigest: gp.ReceiptDigest, AuditID: gp.AuditID}
	raw, _ := json.Marshal(bad)
	_, _, err = fx.operator.Append(ctx, &authority.AppendRequest{Kind: authority.KindLineageHandoffComplete, TenantID: tenant, Payload: raw, ExpectedSlot: captured.ExpectedSlot, ExpectedAuthorityHead: captured.ExpectedAuthorityHead, Admission: captured.Admission})
	var api *authority.APIError
	if !errors.As(err, &api) || api.Code != "illegal" || api.Detail != "completion grant binding mismatch" {
		t.Fatalf("mismatch control refusal=%v", err)
	}
	h, c = q35ReadChain(t, fx)
	if !reflect.DeepEqual(h.ControlSlot, owner.ControlSlot) || h.SlotHead != owner.SlotHead || h.AuthorityHead != owner.AuthorityHead || len(c) != len(chain) {
		t.Fatal("mismatch changed owner or chain")
	}
	q35ReadTuple(t, fx, grant, gp, baseline+1)
	close(b.release)
	released = true
	select {
	case err = <-done:
		if err == nil || !bytes.Contains([]byte(err.Error()), []byte("parked terminal intentionally not dispatched")) {
			t.Fatalf("parked request outcome=%v", err)
		}
	case <-callCtx.Done():
		t.Fatal("parked retry did not return")
	}
	fx.operatorTransport.Use(rig.transport)
	if err = fx.handoff.RetryAcknowledgment(ctx, tenant); err != nil {
		t.Fatal(err)
	}
	h, c = q35ReadChain(t, fx)
	terminal := q35ExactTerminal(t, h, c, owner.ControlSlot, grant, gp, next.Digest())
	if h.SlotHead != owner.SlotHead+1 || terminal.PrevDigest != chain[len(chain)-1].Digest {
		t.Fatal("terminal did not extend owner chain")
	}
	q35ReadTuple(t, fx, grant, gp, baseline+1)
	if err = fx.handoff.RetryAcknowledgment(ctx, tenant); err != nil {
		t.Fatal(err)
	}
	h2, c2 := q35ReadChain(t, fx)
	if h2.SlotHead != h.SlotHead || len(c2) != len(c) || c2[len(c2)-1].Digest != terminal.Digest {
		t.Fatal("duplicate completion")
	}
	q35ReadTuple(t, fx, grant, gp, baseline+1)
	return "post-commit/pre-terminal snapshot binds H, marker, receipt and audit; mismatched grant refused; fresh exact retry cleared H once"
}
