//go:build pp10continuity && pp10drill

// SPDX-License-Identifier: Apache-2.0
package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/Zutfen-LLC/charter/internal/authority"
	"github.com/Zutfen-LLC/charter/internal/handoff"
	"github.com/Zutfen-LLC/charter/internal/records"
)

func init() {
	pp10DrillExtensions = append(pp10DrillExtensions, struct {
		id string
		fn func(*testing.T, *drillRig) string
	}{"Q-FX-GOV-REFUSAL", f10Row})
}

type f10ContextKey struct{}
type f10Request struct {
	kind          string
	heads, chains int
	before        int64
	head          authority.HeadInfo
	chain         []authority.Record
	auditID       int64
	fault         bool
}
type f10Transport struct {
	base            http.RoundTripper
	mu              sync.Mutex // serializes delivered serving traffic, but never the held response
	fx              *pp10ContinuityFixture
	inspection      *records.SyntheticInspection
	arrived         chan authority.HeadInfo
	release         chan struct{}
	intentDelivered bool
	cancelDelivered bool
	lastNonce       uint64
	events          []string
}

func (x *f10Transport) RoundTrip(r *http.Request) (*http.Response, error) {
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, err
	}
	r.Body = io.NopCloser(bytes.NewReader(raw))
	var wire struct {
		Peer   authority.PeerAuth `json:"peer"`
		Tenant string             `json:"tenant_id"`
		Kind   authority.Kind     `json:"kind"`
	}
	if err := json.Unmarshal(raw, &wire); err != nil || wire.Peer.Lineage == nil || wire.Tenant != x.fx.http.e.tenant {
		return nil, errors.New("f10: serving identity or tenant mismatch")
	}
	req, _ := r.Context().Value(f10ContextKey{}).(*f10Request)
	x.mu.Lock()
	if req != nil && req.kind == "surface" && r.URL.Path == "/head" {
		req.heads++
		if req.heads == 2 {
			var count int
			var id int64
			var detail []byte
			err := x.fx.audit.QueryRow(r.Context(), `SELECT count(*),coalesce(max(id),0) FROM synthetic_recovery_audit WHERE tenant_id=$1 AND id>$2`, wire.Tenant, req.before).Scan(&count, &id)
			if err == nil && count == 1 {
				err = x.fx.audit.QueryRow(r.Context(), `SELECT detail_digest FROM synthetic_recovery_audit WHERE tenant_id=$1 AND id=$2 AND action='refusal' AND outcome='unknown'`, wire.Tenant, id).Scan(&detail)
			}
			b, _ := json.Marshal([]any{string(records.GateClosedTransition), req.head.AuthorityHead, req.head.AuthorityHeadDigest.String()})
			want := sha256.Sum256(b)
			if err != nil || count != 1 || !bytes.Equal(detail, want[:]) {
				x.mu.Unlock()
				return nil, fmt.Errorf("f10: resolver reached without exact committed refusal: count=%d err=%v", count, err)
			}
			req.auditID = id
			req.fault = true
			x.events = append(x.events, fmt.Sprintf("surface resolver-head local-fault nonce=%d audit=%d", wire.Peer.Lineage.Nonce, id))
			x.mu.Unlock()
			return nil, errors.New("f10: post-audit resolver head fault")
		}
		if req.heads != 1 {
			x.mu.Unlock()
			return nil, errors.New("f10: unexpected surface head")
		}
	}
	if req != nil && req.kind == "surface" && r.URL.Path == "/chain" {
		req.chains++
	}
	nonce := wire.Peer.Lineage.Nonce
	if nonce <= x.lastNonce {
		x.mu.Unlock()
		return nil, errors.New("f10: non-monotonic serving delivery")
	}
	resp, err := x.base.RoundTrip(r)
	if err != nil {
		x.mu.Unlock()
		return nil, err
	}
	b, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		x.mu.Unlock()
		return nil, err
	}
	resp.Body = io.NopCloser(bytes.NewReader(b))
	x.lastNonce = nonce
	phase := "observer"
	if req != nil {
		phase = req.kind
	}
	x.events = append(x.events, fmt.Sprintf("%s %s delivered nonce=%d status=%d", phase, r.URL.Path, nonce, resp.StatusCode))
	if resp.StatusCode != http.StatusOK {
		x.mu.Unlock()
		return nil, fmt.Errorf("f10: serving AC response %d for %s", resp.StatusCode, r.URL.Path)
	}
	hold := false
	if req != nil && req.kind == "governance" {
		if r.URL.Path == "/append" && wire.Kind == authority.KindIntent {
			x.intentDelivered = true
		}
		if r.URL.Path == "/append" && wire.Kind == authority.KindCancel {
			if !x.intentDelivered {
				x.mu.Unlock()
				return nil, errors.New("f10: unexpected cancel")
			}
			x.cancelDelivered = true
		}
		if r.URL.Path == "/head" && x.intentDelivered && !x.cancelDelivered {
			hold = true
		}
	}
	if req != nil && req.kind == "surface" && r.URL.Path == "/head" {
		if err = json.Unmarshal(b, &req.head); err != nil {
			x.mu.Unlock()
			return nil, err
		}
	}
	if req != nil && req.kind == "surface" && r.URL.Path == "/chain" {
		var out struct {
			Records []authority.Record `json:"records"`
		}
		if err = json.Unmarshal(b, &out); err != nil {
			x.mu.Unlock()
			return nil, err
		}
		req.chain = out.Records
	}
	if hold {
		var h authority.HeadInfo
		if err = json.Unmarshal(b, &h); err != nil {
			x.mu.Unlock()
			return nil, err
		}
		x.mu.Unlock()
		select {
		case x.arrived <- h:
		case <-r.Context().Done():
			return nil, r.Context().Err()
		}
		select {
		case <-x.release:
			return resp, nil
		case <-r.Context().Done():
			return nil, r.Context().Err()
		}
	}
	x.mu.Unlock()
	return resp, nil
}

func f10Fixture(t *testing.T, r *drillRig) (*pp10ContinuityFixture, *f10Transport) {
	t.Helper()
	lineage, err := authority.GenerateLineageKey()
	if err != nil {
		t.Fatal(err)
	}
	f := newReadsHTTP(t)
	sw := &pp10TransportSwitch{delegate: r.transport}
	operatorSwitch := &pp10TransportSwitch{delegate: r.transport}
	operator := authority.NewClient(r.acURL, r.genesis.DeploymentID, r.genesis.GenesisDigest, r.vk, operatorSwitch).WithOperator(r.op)
	serving := authority.NewClient(r.acURL, r.genesis.DeploymentID, r.genesis.GenesisDigest, r.vk, sw).WithLineage(lineage)
	guarded := guardedWriterPool(t, f)
	hs, err := handoff.NewService(operator, guarded)
	if err != nil {
		t.Fatal(err)
	}
	if err = hs.Bootstrap(f.ctx, f.e.tenant, lineage.Digest()); err != nil {
		t.Fatal(err)
	}
	gate := records.NewAuthorityGate(serving)
	drillStartup(t, gate, f.ctx)
	gated, readStore := drillGatedStack(t, f.ctx, f, gate)
	f.h, f.foreign = gated, gated
	fx := &pp10ContinuityFixture{http: f, serving: serving, operator: operator, operatorTransport: operatorSwitch, lineage: lineage, handoff: hs, pool: f.records, guarded: guarded, audit: f.e.st.DB, genesis: r.genesis, vk: r.vk, readStore: readStore}
	fx.counts = func() pp10AuditCounts { return pp10FixtureCounts(t, f) }
	inspection, err := records.NewGatedSyntheticInspectionStore(f.ctx, f.service, f.fixture.readback, gate)
	if err != nil {
		t.Fatal(err)
	}
	x := &f10Transport{base: r.transport, fx: fx, inspection: inspection, arrived: make(chan authority.HeadInfo, 1), release: make(chan struct{})}
	sw.Use(x)
	t.Cleanup(func() {
		sw.Use(r.transport)
		x.mu.Lock()
		defer x.mu.Unlock()
		for _, event := range x.events {
			t.Logf("F10_TRANSPORT %s", event)
		}
	})
	return fx, x
}

func f10Chain(t *testing.T, fx *pp10ContinuityFixture) (authority.HeadInfo, []authority.Record) {
	t.Helper()
	ctx, tenant := fx.http.ctx, fx.http.e.tenant
	h, err := fx.operator.Head(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	c, err := fx.operator.Chain(ctx, tenant, 0)
	if err != nil {
		t.Fatal(err)
	}
	h2, err := fx.operator.Head(ctx, tenant)
	if err != nil || !reflect.DeepEqual(h, h2) {
		t.Fatalf("operator head bracket: %v", err)
	}
	if h.GenesisDigest != fx.genesis.GenesisDigest || uint64(len(c)) != h.SlotHead || fx.operator.VerifyChain(c, h) != nil {
		t.Fatal("incomplete operator signed chain")
	}
	if h.CompletionCount != 0 || h.CompletionRoot != (authority.Digest{}) || h.AttestationHead || h.PostRecoveryDigest != (authority.Digest{}) {
		t.Fatal("fresh fixture unexpectedly has recovery history")
	}
	var last authority.Digest = h.GenesisDigest
	var pos uint64
	for i, rec := range c {
		if rec.Kind == authority.KindRecoveryComplete {
			t.Fatal("unexpected signed recovery completion")
		}
		if rec.TenantID != tenant || rec.Slot != uint64(i+1) || rec.PrevDigest != last {
			t.Fatal("signed chain tenant/slot/link mismatch")
		}
		last = rec.Digest
		if rec.Kind.IsAuthority() {
			pos = rec.Position
			if rec.Digest != h.AuthorityHeadDigest && rec.Position == h.AuthorityHead {
				t.Fatal("positioned digest mismatch")
			}
		}
	}
	if pos != h.AuthorityHead || (pos == 0 && h.AuthorityHeadDigest != (authority.Digest{})) {
		t.Fatal("head authority mismatch")
	}
	headJSON, _ := json.Marshal(h)
	chainJSON, _ := json.Marshal(c)
	t.Logf("F10_OPERATOR_BOUNDARY head=%s signed_chain=%s", headJSON, chainJSON)
	return h, c
}
func f10Same(t *testing.T, a authority.HeadInfo, ac []authority.Record, b authority.HeadInfo, bc []authority.Record) {
	t.Helper()
	if !reflect.DeepEqual(a, b) || !reflect.DeepEqual(ac, bc) {
		t.Fatal("operator head or signed chain changed")
	}
}
func f10Intent(t *testing.T, h authority.HeadInfo, c []authority.Record, kind, actor, target string) authority.IntentPayload {
	t.Helper()
	if len(h.UnresolvedIntents) != 1 || h.ControlSlot.Kind != "" || h.RecoveryActive {
		t.Fatal("wrong unresolved owner")
	}
	for _, r := range c {
		if r.Kind == authority.KindIntent {
			var p authority.IntentPayload
			if json.Unmarshal(r.Payload, &p) == nil && p.IntentID == h.UnresolvedIntents[0] {
				if p.Transition.Kind != kind || p.Transition.ActorID != actor || p.Transition.RequestedBy != actor || (target != "" && p.Transition.GrantID != target) {
					t.Fatal("wrong intent target/actor")
				}
				return p
			}
		}
	}
	t.Fatal("intent not in signed chain")
	return authority.IntentPayload{}
}
func f10MaxAudit(t *testing.T, fx *pp10ContinuityFixture) int64 {
	t.Helper()
	var id int64
	if err := fx.audit.QueryRow(fx.http.ctx, `SELECT coalesce(max(id),0) FROM synthetic_recovery_audit WHERE tenant_id=$1`, fx.http.e.tenant).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}
func f10Read(t *testing.T, fx *pp10ContinuityFixture, s pp10Surface, h authority.HeadInfo, chain []authority.Record, wantChains int) {
	t.Helper()
	beforeAllow := pp10SurfaceAllows(t, fx, s)
	req := &f10Request{kind: "surface", before: f10MaxAudit(t, fx)}
	ctx := context.WithValue(fx.http.ctx, f10ContextKey{}, req)
	rec := fx.http.send(ctx, "alice", http.MethodGet, s.Path, "")
	if rec.Code != 503 || rec.Body.String() != "{\"error\":\"unavailable\"}\n" || rec.Header().Get("Cache-Control") != "no-store" || req.heads != 2 || req.chains != wantChains || !req.fault || req.auditID <= req.before || pp10SurfaceAllows(t, fx, s) != beforeAllow {
		t.Fatalf("%s refusal status=%d heads=%d chains=%d audit=%d fault=%t", s.ID, rec.Code, req.heads, req.chains, req.auditID, req.fault)
	}
	if req.head.GenesisDigest != h.GenesisDigest || req.head.AuthorityHead != h.AuthorityHead || req.head.AuthorityHeadDigest != h.AuthorityHeadDigest || !reflect.DeepEqual(req.head.UnresolvedIntents, h.UnresolvedIntents) {
		t.Fatal("gate head did not match independently observed authority")
	}
	if wantChains == 1 && (!reflect.DeepEqual(req.chain, chain) || fx.serving.VerifyChain(req.chain, req.head) != nil) {
		t.Fatal("gate-origin chain did not match the complete verified operator chain")
	}
	var audit string
	if err := fx.audit.QueryRow(fx.http.ctx, `SELECT to_jsonb(a)::text FROM synthetic_recovery_audit a WHERE tenant_id=$1 AND id=$2`, fx.http.e.tenant, req.auditID).Scan(&audit); err != nil {
		t.Fatal(err)
	}
	t.Logf("F10_REQUEST surface=%s tenant=%s audit_id=%d audit=%s gate_head=1 gate_chain=%d resolver_failed_after_commit=true", s.ID, fx.http.e.tenant, req.auditID, audit, req.chains)
}
func f10Gate(t *testing.T, fx *pp10ContinuityFixture, want records.GateState) {
	t.Helper()
	ctx := fx.http.ctx
	if err := fx.http.records.Ping(ctx); err != nil {
		t.Fatalf("serving pool unusable: %v", err)
	}
	var db1, schema1, db2, schema2 string
	if err := fx.http.records.QueryRow(ctx, `SELECT current_database(),current_schema()`).Scan(&db1, &schema1); err != nil {
		t.Fatal(err)
	}
	if err := fx.guarded.QueryRow(ctx, `SELECT current_database(),current_schema()`).Scan(&db2, &schema2); err != nil || db1 != db2 || schema1 != schema2 {
		t.Fatalf("guarded pool image mismatch: %v", err)
	}
	state := records.NewAuthorityGate(fx.serving).GateStateFor(ctx, fx.guarded, fx.http.e.tenant)
	if state != want {
		t.Fatalf("guarded gate=%s want=%s", state, want)
	}
}
func f10Pending(t *testing.T, fx *pp10ContinuityFixture, want int) {
	t.Helper()
	var n int
	if err := fx.audit.QueryRow(fx.http.ctx, `SELECT count(*) FROM synthetic_authority_pending WHERE tenant_id=$1`, fx.http.e.tenant).Scan(&n); err != nil || n != want {
		t.Fatalf("pending=%d want=%d err=%v", n, want, err)
	}
}
func f10Denial(t *testing.T, fx *pp10ContinuityFixture, actor, action, reason string) int {
	t.Helper()
	var n int
	if err := fx.audit.QueryRow(fx.http.ctx, `SELECT count(*) FROM synthetic_membership_audit WHERE tenant_id=$1 AND actor_id=$2 AND action=$3 AND outcome='deny' AND reason=$4`, fx.http.e.tenant, actor, action, reason).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func f10Calibration(t *testing.T, r *drillRig) {
	fx, x := f10Fixture(t, r)
	surfaces := pp10AllSurfaces(t, fx)
	for _, s := range surfaces {
		pp10SurfaceRead(t, fx, s, 200)
	}
	grantID := surfaces[0].Grant
	records.TransitionFault = func(p int) bool { return p == 1 }
	defer func() { records.TransitionFault = nil }()
	fx.http.call(t, "erin", http.MethodPost, membershipRevokePath(grantID), "", 503)
	records.TransitionFault = nil
	h, c := f10Chain(t, fx)
	pos, ack := drillMarkers(t, fx)
	if pos != ack+1 || h.AuthorityHead != ack {
		t.Fatal("control not at real Phase 1")
	}
	f10Pending(t, fx, 1)
	p := f10Intent(t, h, c, "revoke", fx.http.e.users["erin"], grantID)
	var id, binding, pendingKind, pendingGrant, pendingActor, pendingTable string
	var stored []byte
	var revoked bool
	if err := fx.audit.QueryRow(fx.http.ctx, `SELECT intent_id,db_binding,governing_digest,kind,grant_table,coalesce(grant_id::text,''),coalesce(actor_id::text,'') FROM synthetic_authority_pending WHERE tenant_id=$1`, fx.http.e.tenant).Scan(&id, &binding, &stored, &pendingKind, &pendingTable, &pendingGrant, &pendingActor); err != nil {
		t.Fatal(err)
	}
	digest, err := records.GoverningDigest(fx.http.ctx, fx.audit, fx.http.e.tenant)
	if err != nil || id != p.IntentID || binding == "" || !bytes.Equal(stored, digest[:]) || pendingKind != p.Transition.Kind || pendingTable != p.Transition.GrantTable || pendingGrant != p.Transition.GrantID || pendingActor != p.Transition.ActorID {
		t.Fatal("pending binding/digest mismatch")
	}
	if err = fx.audit.QueryRow(fx.http.ctx, `SELECT revoked_at IS NOT NULL FROM synthetic_membership_grants WHERE tenant_id=$1 AND id=$2`, fx.http.e.tenant, grantID).Scan(&revoked); err != nil || !revoked {
		t.Fatal("target not revoked")
	}
	f10Gate(t, fx, records.GateClosedTransition)
	f10Read(t, fx, surfaces[0], h, c, 1)
	h2, c2 := f10Chain(t, fx)
	f10Same(t, h, c, h2, c2)
	x.inspection.ResolveOutstanding(fx.http.ctx, fx.http.e.tenant)
	h3, c3 := f10Chain(t, fx)
	if len(h3.UnresolvedIntents) != 0 || len(c3) != len(c)+1 || !reflect.DeepEqual(c3[:len(c)], c) || c3[len(c)].Kind != authority.KindRevoke {
		t.Fatal("control resolver did not append real terminal")
	}
	var terminal authority.TransitionPayload
	if json.Unmarshal(c3[len(c3)-1].Payload, &terminal) != nil || terminal.IntentID != p.IntentID || terminal.Kind != "revoke" || terminal.GrantID != grantID || terminal.ActorID != fx.http.e.users["erin"] || c3[len(c3)-1].Position != pos || c3[len(c3)-1].GoverningDigest != digest {
		t.Fatal("control terminal not bound to the actual pending revoke")
	}
	f10Pending(t, fx, 0)
	f10Gate(t, fx, records.GateOpenCurrent)
	pp10RequireGateState(t, fx, records.GateOpenCurrent)
}

func f10Case(t *testing.T, r *drillRig, kind string) {
	fx, x := f10Fixture(t, r)
	surfaces := pp10AllSurfaces(t, fx)
	f10Gate(t, fx, records.GateOpenCurrent)
	pp10RequireGateState(t, fx, records.GateOpenCurrent)
	for _, s := range surfaces {
		pp10SurfaceRead(t, fx, s, 200)
	}
	request := fx.http.propose(t)
	path, body := approveMembershipRequest(request)
	actor, reason := "carol", "independence"
	target := ""
	action := "approve"
	prior := map[string]bool{}
	rows, err := fx.audit.Query(fx.http.ctx, `SELECT id::text FROM synthetic_membership_grants WHERE tenant_id=$1`, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		prior[id] = true
	}
	if rows.Err() != nil {
		t.Fatal(rows.Err())
	}
	rows.Close()
	if kind == "revoke" {
		g := fx.http.grant(t, request)
		target = g.ID
		path = membershipRevokePath(target)
		body = ""
		actor = "bob"
		reason = "authority"
		action = "revoke"
	}
	var targetBefore string
	if kind == "revoke" {
		if err := fx.audit.QueryRow(fx.http.ctx, `SELECT to_jsonb(g)::text FROM synthetic_membership_grants g WHERE tenant_id=$1 AND id=$2`, fx.http.e.tenant, target).Scan(&targetBefore); err != nil {
			t.Fatal(err)
		}
	}
	beforeCount := f10Denial(t, fx, fx.http.e.users[actor], action, reason)
	base, chain := f10Chain(t, fx)
	pos, ack := drillMarkers(t, fx)
	if pos != ack || base.AuthorityHead != ack {
		t.Fatal("baseline not open")
	}
	req := &f10Request{kind: "governance"}
	ctx, cancel := context.WithCancel(context.WithValue(fx.http.ctx, f10ContextKey{}, req))
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- fx.http.send(ctx, actor, http.MethodPost, path, body) }()
	released, consumed := false, false
	defer func() {
		cancel()
		if !released {
			close(x.release)
		}
		if !consumed {
			select {
			case <-done:
			case <-time.After(6 * time.Second):
				t.Error("governance goroutine did not exit")
			}
		}
	}()
	var held authority.HeadInfo
	select {
	case held = <-x.arrived:
	case response := <-done:
		consumed = true
		t.Fatalf("governance returned before hold: %d", response.Code)
	case <-time.After(5 * time.Second):
		t.Fatal("governance hold deadline exceeded")
	}
	if f10Denial(t, fx, fx.http.e.users[actor], action, reason) != beforeCount+1 {
		t.Fatal("correct governance denial not committed")
	}
	h, c := f10Chain(t, fx)
	if h.SlotHead != base.SlotHead+1 || !reflect.DeepEqual(c[:len(chain)], chain) || held.GenesisDigest != h.GenesisDigest || held.SlotHead != h.SlotHead || held.AuthorityHead != h.AuthorityHead || held.AuthorityHeadDigest != h.AuthorityHeadDigest || !reflect.DeepEqual(held.UnresolvedIntents, h.UnresolvedIntents) {
		t.Fatal("held head not bound to exact intent")
	}
	intent := f10Intent(t, h, c, kind, fx.http.e.users[actor], target)
	if kind == "approve" {
		target = intent.Transition.GrantID
		if target == "" || prior[target] {
			t.Fatal("approval target not fresh")
		}
	}
	f10Pending(t, fx, 0)
	pos, ack = drillMarkers(t, fx)
	if pos != ack || ack != h.AuthorityHead {
		t.Fatal("denied governance tuple changed")
	}
	for _, s := range surfaces {
		f10Gate(t, fx, records.GateClosedTransition)
		hb, cb := f10Chain(t, fx)
		f10Same(t, h, c, hb, cb)
		f10Read(t, fx, s, h, c, 0)
		ha, ca := f10Chain(t, fx)
		f10Same(t, h, c, ha, ca)
		f10Pending(t, fx, 0)
		p, a := drillMarkers(t, fx)
		if p != pos || a != ack {
			t.Fatal("governance image markers changed during refusal")
		}
	}
	end, ec := f10Chain(t, fx)
	f10Same(t, h, c, end, ec)
	select {
	case premature := <-done:
		consumed = true
		t.Fatalf("original governance returned before release: status=%d", premature.Code)
	default:
	}
	x.mu.Lock()
	alreadyCancelled := x.cancelDelivered
	x.mu.Unlock()
	if alreadyCancelled {
		t.Fatal("cancel was delivered before held head release")
	}
	close(x.release)
	released = true
	var response *httptest.ResponseRecorder
	select {
	case response = <-done:
		consumed = true
	case <-time.After(5 * time.Second):
		t.Fatal("original governance call timed out")
	}
	if response.Code != 404 || response.Body.String() != "{\"error\":\"not found\"}\n" || response.Header().Get("Cache-Control") != "no-store" || !x.cancelDelivered {
		t.Fatal("real governance cancel/response missing")
	}
	after, final := f10Chain(t, fx)
	if len(final) != len(chain)+2 || !reflect.DeepEqual(final[:len(chain)], chain) || after.AuthorityHead != base.AuthorityHead || len(after.UnresolvedIntents) != 0 {
		t.Fatal("wrong governance suffix")
	}
	suffix := final[len(chain):]
	if kind == "approve" {
		_, got, err := pp10FreshApprovalRefusalPair(suffix, base.SlotHead, fx.http.e.tenant, fx.http.e.users[actor], prior)
		if err != nil || got != target {
			t.Fatalf("approval pair %v", err)
		}
	} else {
		if _, err := pp10GovernanceRefusalPair(suffix, base.SlotHead, fx.http.e.tenant, kind, fx.http.e.users[actor], target); err != nil {
			t.Fatal(err)
		}
	}
	var count int
	if kind == "approve" {
		err = fx.audit.QueryRow(fx.http.ctx, `SELECT count(*) FROM synthetic_membership_grants WHERE tenant_id=$1 AND (request_id=$2 OR id=$3)`, fx.http.e.tenant, request.ID, target).Scan(&count)
		if err != nil || count != 0 {
			t.Fatal("refused approval created grant")
		}
	} else {
		var targetAfter string
		err = fx.audit.QueryRow(fx.http.ctx, `SELECT to_jsonb(g)::text FROM synthetic_membership_grants g WHERE tenant_id=$1 AND id=$2`, fx.http.e.tenant, target).Scan(&targetAfter)
		if err != nil || targetAfter != targetBefore {
			t.Fatal("refused revoke changed grant")
		}
	}
	if f10Denial(t, fx, fx.http.e.users[actor], action, reason) != beforeCount+1 {
		t.Fatal("denial audit delta")
	}
	f10Pending(t, fx, 0)
	f10Gate(t, fx, records.GateOpenCurrent)
	pp10RequireGateState(t, fx, records.GateOpenCurrent)
	for _, s := range surfaces {
		pp10SurfaceRead(t, fx, s, 200)
	}
}

// F10's future launching controller must bind its execution SOP to
// lanes/fb4-impl/F10-CONTROLLER-CLEANUP-CONTRACT.md (SHA-256
// 88699ee895f4d99169105e44b091bec7bfe293a3d115f28fef12858d33e6176c).
// The contract captures each attempt's owned resources, including its four
// host paths, and binds teardown and absence readback on all outcomes, even
// partial setup. Evidence is retained outside work; ambiguous ownership is
// never deleted. This test does not verify or claim runtime cleanup.
func f10Row(t *testing.T, r *drillRig) string {
	if !t.Run("phase1-chain-calibration", func(t *testing.T) { f10Calibration(t, r) }) {
		t.Fatal("phase-1 calibration failed; timed cases not started")
	}
	t.Run("approve", func(t *testing.T) { f10Case(t, r, "approve") })
	t.Run("revoke", func(t *testing.T) { f10Case(t, r, "revoke") })
	return "governance denial Head-only windows and independent real Phase-1 gate Chain sensitivity"
}
