//go:build pp10continuity && pp10drill

// SPDX-License-Identifier: Apache-2.0
package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/Zutfen-LLC/charter/internal/authority"
	"github.com/Zutfen-LLC/charter/internal/evidence"
	"github.com/Zutfen-LLC/charter/internal/oidc"
	"github.com/Zutfen-LLC/charter/internal/records"
	"github.com/Zutfen-LLC/charter/internal/store"
)

func init() {
	pp10DrillExtensions = append(pp10DrillExtensions, struct {
		id string
		fn func(*testing.T, *drillRig) string
	}{"Q-FX-ORDINARY-COMPAT", drillFXOrdinaryCompat})
}

type fxOrdinaryAudit struct {
	ID             int64
	Tenant         string
	Actor          *string
	Action, Detail string
}

func fxOrdinaryAudits(t *testing.T, fx *pp10ContinuityFixture) []fxOrdinaryAudit {
	t.Helper()
	rows, err := fx.http.e.st.DB.Query(fx.http.ctx, `SELECT id,tenant_id::text,actor_id::text,action,detail::text FROM audit_log ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := []fxOrdinaryAudit{}
	for rows.Next() {
		var r fxOrdinaryAudit
		if err := rows.Scan(&r.ID, &r.Tenant, &r.Actor, &r.Action, &r.Detail); err != nil {
			t.Fatal(err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

type fxProfileFixture struct {
	Name    string            `json:"name"`
	Expect  string            `json:"expect_code"`
	Events  []json.RawMessage `json:"events"`
	Objects map[string]string `json:"objects"`
}

func fxProfileRead(t *testing.T, name string) []byte {
	t.Helper()
	b, e := os.ReadFile(filepath.Join("..", "..", "fixtures", "contracts", name))
	if e != nil {
		t.Fatal(e)
	}
	return b
}
func fxProfileDecode(t *testing.T, raw []json.RawMessage, objects map[string]string) ([]evidence.Event, map[string][]byte) {
	t.Helper()
	evs := make([]evidence.Event, 0, len(raw))
	var previous any
	for i, b := range raw {
		e, err := evidence.ParseEvent(b)
		if err != nil {
			t.Fatal(err)
		}
		h, err := evidence.EventHash(e)
		if err != nil || e["event_hash"] != h || e["prev_hash"] != previous {
			t.Fatalf("fixture chain mismatch at %d", i)
		}
		previous = h
		evs = append(evs, e)
	}
	o := map[string][]byte{}
	for k, v := range objects {
		o[k] = []byte(v)
	}
	return evs, o
}
func fxProfileGolden(t *testing.T, name string) ([]evidence.Event, map[string][]byte) {
	t.Helper()
	var f struct {
		Events  []json.RawMessage `json:"events"`
		Objects map[string]string `json:"objects"`
	}
	if err := json.Unmarshal(fxProfileRead(t, name), &f); err != nil {
		t.Fatal(err)
	}
	return fxProfileDecode(t, f.Events, f.Objects)
}
func fxProfileRechain(t *testing.T, ev []evidence.Event) {
	t.Helper()
	var prev any
	for i, e := range ev {
		e["seq"], e["prev_hash"] = i, prev
		if e["type"] == "evidence_ack" {
			p, ok := e["payload"].(map[string]any)
			if !ok {
				t.Fatal("ack payload malformed")
			}
			n, ok := p["acked_seq"].(json.Number)
			if !ok {
				t.Fatal("ack sequence malformed")
			}
			a, err := n.Int64()
			if err != nil || a < 0 {
				t.Fatal("ack sequence invalid")
			}
			if int(a) >= i {
				a = int64(i - 1)
			}
			p["acked_seq"], p["acked_event_hash"] = int(a), ev[a]["event_hash"]
		}
		if err := evidence.Seal(e); err != nil {
			t.Fatal(err)
		}
		prev = e["event_hash"]
	}
}
func fxProfileIndex(t *testing.T, ev []evidence.Event, typ string) int {
	t.Helper()
	for i := len(ev) - 1; i >= 0; i-- {
		if ev[i]["type"] == typ {
			return i
		}
	}
	t.Fatalf("event %s absent", typ)
	return -1
}
func fxProfilePayload(t *testing.T, e evidence.Event) map[string]any {
	t.Helper()
	p, ok := e["payload"].(map[string]any)
	if !ok {
		t.Fatal("event payload malformed")
	}
	return p
}

// Each invocation separately checks the calibrated serving-transport counter.
func fxProfileControls(t *testing.T, c *pp10CountTransport) map[string][]string {
	t.Helper()
	out := map[string][]string{}
	call := func(name string, fn func() []string, want string) {
		before := c.calls.Load()
		got := fn()
		if c.calls.Load() != before {
			t.Fatalf("offline verifier %s consulted AC", name)
		}
		if want == "" && len(got) != 0 {
			t.Fatalf("%s unexpectedly failed: %v", name, got)
		}
		if want != "" && !strings.Contains(strings.Join(got, "\n"), want) {
			t.Fatalf("%s lacks %q: %v", name, want, got)
		}
		sorted := append([]string{}, got...)
		sort.Strings(sorted)
		out[name] = sorted
	}
	events, objs := fxProfileGolden(t, "complete-turn.json")
	call("legacy-structure", func() []string { return evidence.VerifyStructure(events) }, "")
	call("legacy-full", func() []string { return evidence.VerifyFull(events, objs) }, "")
	call("legacy-current-refused", func() []string { return evidence.VerifyCurrentFull(events, objs) }, "current evidence profile")
	for _, spec := range []struct {
		file     string
		size     int
		retained bool
	}{{"current-profile.json", 24, false}, {"retained-profile.json", 11, true}} {
		var cases []fxProfileFixture
		if err := json.Unmarshal(fxProfileRead(t, spec.file), &cases); err != nil || len(cases) != spec.size {
			t.Fatalf("%s census=%d err=%v", spec.file, len(cases), err)
		}
		for _, v := range cases {
			ev, o := fxProfileDecode(t, v.Events, v.Objects)
			prefix := spec.file + ":" + v.Name
			if spec.retained {
				want := ""
				if v.Expect != "" {
					want = "[" + v.Expect + "]"
				}
				call(prefix, func() []string { return evidence.VerifyRetentionFull(ev, o) }, want)
				if v.Expect == "" {
					call(prefix+":structure", func() []string { return evidence.VerifyStructure(ev) }, "")
					call(prefix+":nil", func() []string { return evidence.VerifyRetentionFull(ev, nil) }, "[OBJECT]")
					call(prefix+":wrong-current", func() []string { return evidence.VerifyCurrentFull(ev, o) }, "current evidence profile")
				}
			}
			if !spec.retained && v.Expect == "" {
				call(prefix, func() []string { return evidence.VerifyCurrentFull(ev, o) }, "")
				call(prefix+":nil", func() []string { return evidence.VerifyCurrentFull(ev, nil) }, "[OBJECT]")
			}
			if !spec.retained && v.Name == "invalid-receipt" {
				if v.Expect != "REFS" {
					t.Fatal("invalid receipt fixture expected-code mismatch")
				}
				call(prefix, func() []string { return evidence.Verify(ev, o) }, "[REFS]")
			}
		}
	}
	// Recompute hashes after semantic edits, as the verifier's source controls do.
	semantic := []struct {
		name, file, typ, want string
		edit                  func([]evidence.Event)
	}{
		{"ack-requires-receipt", "complete-turn.json", "evidence_ack", "receipt", func(e []evidence.Event) {
			delete(fxProfilePayload(t, e[fxProfileIndex(t, e, "evidence_ack")]), "receipt")
		}},
		{"ack-nonempty", "complete-turn.json", "evidence_ack", "receipt", func(e []evidence.Event) { fxProfilePayload(t, e[fxProfileIndex(t, e, "evidence_ack")])["receipt"] = "" }},
		{"destination-intent", "complete-turn.json", "disclosure_intent", "destination", func(e []evidence.Event) {
			fxProfilePayload(t, e[1])["destination"] = map[string]any{"provider": "test-a", "endpoint_id": "ep-1", "model_id": "test-model"}
			fxProfilePayload(t, e[fxProfileIndex(t, e, "disclosure_intent")])["provider"] = "other"
		}},
		{"destination-acceptance", "complete-turn.json", "provider_accepted", "destination", func(e []evidence.Event) {
			fxProfilePayload(t, e[fxProfileIndex(t, e, "provider_accepted")])["endpoint_id"] = "other"
		}},
		{"settlement-order", "complete-turn.json", "usage_settled", "usage_settled", func(e []evidence.Event) { i := fxProfileIndex(t, e, "usage_settled"); e[i], e[i+1] = e[i+1], e[i] }},
		{"unknown-reservation", "unknown-disclosure.json", "usage_settled", "reserved", func(e []evidence.Event) { fxProfilePayload(t, e[fxProfileIndex(t, e, "usage_settled")])["units"] = 1 }},
		{"first-actor", "complete-turn.json", "", "actor", func(e []evidence.Event) {
			e[0]["actor"] = map[string]any{"kind": "service", "id": "charter-control-plane"}
		}},
		{"recovery-actor", "unknown-disclosure.json", evidence.TypeTurnInterrupted, "actor", func(e []evidence.Event) {
			e[fxProfileIndex(t, e, evidence.TypeTurnInterrupted)]["actor"] = map[string]any{"kind": "user", "id": "u-custodian-1"}
		}},
	}
	if len(semantic) != 8 {
		t.Fatal("semantic negative census")
	}
	for _, s := range semantic {
		ev, o := fxProfileGolden(t, s.file)
		s.edit(ev)
		fxProfileRechain(t, ev)
		call("semantic:"+s.name, func() []string { return evidence.Verify(ev, o) }, s.want)
	}
	ev, o := fxProfileGolden(t, "complete-turn.json")
	ev[1]["event_hash"] = "changed"
	call("changed-hash", func() []string { return evidence.Verify(ev, o) }, "hash")
	ev, o = fxProfileGolden(t, "complete-turn.json")
	for h := range o {
		o[h] = append(o[h], '!')
	}
	call("changed-object", func() []string { return evidence.Verify(ev, o) }, "changed object")
	return out
}

type fxOrdinaryRequest struct {
	name, actor, path  string
	code               int
	contains, excludes []string
}
type fxOrdinaryResult struct {
	code int
	body string
}

func fxOrdinaryMatrix(t *testing.T, fx *pp10ContinuityFixture, c *pp10CountTransport, phase string, requests []fxOrdinaryRequest) map[string]fxOrdinaryResult {
	t.Helper()
	e := fx.http.e
	out := map[string]fxOrdinaryResult{}
	for _, r := range requests {
		beforeAudit := fxOrdinaryAudits(t, fx)
		before := c.calls.Load()
		var code int
		var body string
		if r.actor == "" {
			code, body = e.do("GET", r.path, "")
		} else {
			code, body = e.as(r.actor, "GET", r.path)
		}
		if c.calls.Load() != before {
			t.Fatalf("ordinary route %s consulted AC", r.name)
		}
		afterAudit := fxOrdinaryAudits(t, fx)
		if !reflect.DeepEqual(beforeAudit, afterAudit) {
			t.Fatalf("ordinary route %s produced unaccounted audit", r.name)
		}
		if code != r.code {
			t.Fatalf("%s status %d want %d", r.name, code, r.code)
		}
		for _, x := range r.contains {
			if !strings.Contains(body, x) {
				t.Fatalf("%s missing %q", r.name, x)
			}
		}
		for _, x := range r.excludes {
			if strings.Contains(body, x) {
				t.Fatalf("%s leaked %q", r.name, x)
			}
		}
		observation, err := json.Marshal(map[string]any{"phase": phase, "name": r.name, "actor": r.actor, "path": r.path, "status": code, "body": body, "ac_before": before, "ac_after": c.calls.Load(), "audit_before": beforeAudit, "audit_after": afterAudit})
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("FX_ORDINARY_REQUEST %s", observation)
		out[r.name] = fxOrdinaryResult{code, body}
	}
	return out
}

// Bind each operator Head to an independently verified complete tenant chain.
// Head/chain/Head are sequential same-operator observations, not an atomic
// snapshot or a separately signed Head. This fresh fixture has exactly one
// completed bootstrap handoff, no recovery history and no unresolved intent.
func fxOrdinaryVerifiedHead(t *testing.T, fx *pp10ContinuityFixture, rig *drillRig) fxReadyChain {
	t.Helper()
	ctx, tenant := fx.http.ctx, fx.http.e.tenant
	first, err := fx.operator.Head(ctx, tenant)
	if err != nil {
		t.Fatalf("ordinary operator first Head: %v", err)
	}
	chain, err := fx.operator.Chain(ctx, tenant, 0)
	if err != nil {
		t.Fatalf("ordinary operator chain: %v", err)
	}
	last, err := fx.operator.Head(ctx, tenant)
	if err != nil {
		t.Fatalf("ordinary operator second Head: %v", err)
	}
	first, last = fxReadyHead(first), fxReadyHead(last)
	if !reflect.DeepEqual(first, last) || first.GenesisDigest != rig.genesis.GenesisDigest || fx.genesis.GenesisDigest != rig.genesis.GenesisDigest || fx.genesis.DeploymentID != rig.genesis.DeploymentID || len(chain) == 0 || uint64(len(chain)) != first.SlotHead {
		t.Fatal("ordinary operator Head changed or signed-chain census/genesis mismatch")
	}
	if err := fx.operator.VerifyChain(chain, first); err != nil {
		t.Fatalf("ordinary signed chain verification: %v", err)
	}
	previous := rig.genesis.GenesisDigest
	var position uint64
	var positioned authority.Digest
	var fence authority.LineageFencePayload
	var pendingControl authority.FencePendingPayload
	var pendingSlot uint64
	var grant authority.LineageGrantPayload
	var grantRecord authority.Record
	var completed bool
	pending := map[string]bool{}
	for i, rec := range chain {
		if rec.Slot != uint64(i+1) || rec.TenantID != tenant || rec.DeploymentID != rig.genesis.DeploymentID || rec.PrevDigest != previous || rec.DigestOf() != rec.Digest || !rec.VerifySignature(rig.vk) {
			t.Fatalf("ordinary chain record/link invalid at %d", i+1)
		}
		previous = rec.Digest
		if rec.Kind.IsAuthority() {
			position, positioned = rec.Position, rec.Digest
		}
		switch rec.Kind {
		case authority.KindIntent:
			var p authority.IntentPayload
			if json.Unmarshal(rec.Payload, &p) != nil || p.IntentID == "" || pending[p.IntentID] {
				t.Fatal("ordinary invalid signed intent")
			}
			pending[p.IntentID] = true
		case authority.KindCancel:
			var p authority.CancelPayload
			if json.Unmarshal(rec.Payload, &p) != nil || !pending[p.IntentID] {
				t.Fatal("ordinary invalid signed cancel")
			}
			delete(pending, p.IntentID)
		case authority.KindApprove, authority.KindRevoke, authority.KindEpochAdvance:
			var p authority.TransitionPayload
			if json.Unmarshal(rec.Payload, &p) != nil || !pending[p.IntentID] {
				t.Fatal("ordinary invalid signed terminal")
			}
			delete(pending, p.IntentID)
		case authority.KindLineageFence:
			if fence.HandoffID != "" || json.Unmarshal(rec.Payload, &fence) != nil || fence.HandoffID == "" || fence.Generation == 0 || fence.PriorLineage != authority.ZeroDigest || pendingSlot+1 != rec.Slot || pendingControl.OpID != fence.HandoffID || pendingControl.Generation != fence.Generation || pendingControl.Request.Kind != authority.KindLineageFence || pendingControl.Request.TenantID != tenant || pendingControl.Request.ExpectedSlot != rec.Slot || !bytes.Equal(pendingControl.Request.Payload, rec.Payload) {
				t.Fatal("ordinary bootstrap fence mismatch")
			}
		case authority.KindLineageGrant:
			if fence.HandoffID == "" || grant.HandoffID != "" || json.Unmarshal(rec.Payload, &grant) != nil || grant.HandoffID != fence.HandoffID || grant.Generation != fence.Generation || grant.NewLineage != fx.lineage.Digest() || grant.FencedLineage != authority.ZeroDigest {
				t.Fatal("ordinary bootstrap grant mismatch")
			}
			grantRecord = rec
		case authority.KindLineageHandoffComplete:
			var p authority.LineageHandoffCompletePayload
			if completed || grant.HandoffID == "" || json.Unmarshal(rec.Payload, &p) != nil || p.HandoffID != grant.HandoffID || p.Generation != grant.Generation || p.GrantPosition != grantRecord.Position || p.GrantDigest != grantRecord.Digest {
				t.Fatal("ordinary bootstrap completion mismatch")
			}
			completed = true
		case authority.KindRecoveryAdmission, authority.KindRecoveryFence, authority.KindReplayPrepare, authority.KindReplayProgress, authority.KindRecoveryAttestation, authority.KindRecoveryComplete, authority.KindFencePendingClear:
			t.Fatal("unexpected recovery or pending-clear history in ordinary fixture")
		case authority.KindFencePending:
			if pendingSlot != 0 || completed || fence.HandoffID != "" || json.Unmarshal(rec.Payload, &pendingControl) != nil || pendingControl.ControlClass != "handoff" || pendingControl.OpID == "" || pendingControl.Generation == 0 {
				t.Fatal("unexpected ordinary pending control")
			}
			pendingSlot = rec.Slot
		}
	}
	if position == 0 || first.AuthorityHead != position || first.AuthorityHeadDigest != positioned || len(pending) != 0 || len(first.UnresolvedIntents) != 0 || !completed || first.ControlSlot != (authority.ControlSlot{}) || first.RecoveryActive || first.ActiveLineage != fx.lineage.Digest() || first.PendingLineage != authority.ZeroDigest || first.AttestationHead || first.PostRecoveryDigest != authority.ZeroDigest || first.CompletionCount != 0 || first.CompletionRoot != authority.ZeroDigest {
		t.Fatal("ordinary authenticated Head is not bound to its signed chain")
	}
	return fxReadyChain{head: first, records: chain}
}

func drillFXOrdinaryCompat(t *testing.T, rig *drillRig) string {
	custody := fxStartCustody(t, rig, "Q-FX-ORDINARY-COMPAT")
	fx := fxScopedDrillFixture(t, rig, rig.lineage, custody, "ordinary-target")
	f, e := fx.http, fx.http.e
	count := &pp10CountTransport{base: rig.transport}
	fx.serving = authority.NewClient(rig.acURL, rig.genesis.DeploymentID, rig.genesis.GenesisDigest, rig.vk, count).WithLineage(fx.lineage)
	h, err := NewSyntheticProtectedReadsGated(f.ctx, e.auth.Verifier, f.identity, f.service, f.fixture.readback, records.NewAuthorityGate(fx.serving))
	if err != nil || h == nil {
		t.Fatalf("healthy gated constructor: %v", err)
	}
	f.h = h
	alias, err := NewSyntheticProtectedReads(f.ctx, e.auth.Verifier, f.records, f.service, f.fixture.readback)
	if alias != nil || err == nil {
		t.Fatal("aliased records/identity pool composed")
	}
	key, err := authority.GenerateLineageKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := fx.handoff.Bootstrap(f.ctx, e.otherTen, key.Digest()); err != nil {
		t.Fatal(err)
	}
	bclient := authority.NewClient(rig.acURL, rig.genesis.DeploymentID, rig.genesis.GenesisDigest, rig.vk, rig.transport).WithLineage(key)
	bv, err := oidc.NewVerifier(oidc.Config{Issuer: e.idp.Issuer, Audience: audience, TenantID: "tenant-b", RequiredScope: e.idp.Scope, Keys: &oidc.JWKSFetcher{URL: e.idp.JWKSURL(), AllowLoopbackHTTP: true}})
	if err != nil {
		t.Fatal(err)
	}
	f.foreign, err = NewSyntheticProtectedReadsGated(f.ctx, bv, f.identity, f.service, f.fixture.readback, records.NewAuthorityGate(bclient))
	if err != nil {
		t.Fatal(err)
	}
	ga := readApprove(t, f, "erin", readRequest(t, f, "dave", e.p1, f.matter, e.users["alice"], "lifecycle", 60))
	gb := readApprove(t, f, "B:owner", readRequest(t, f, "B:zed", f.foreignProject, f.foreignMatter, f.foreignSubject, "audit", 30))
	apath := readPagePath(ga, "lifecycle", e.p1, f.matter, "")
	bpath := readPagePath(gb, "audit", f.foreignProject, f.foreignMatter, "")
	beforeCount := count.calls.Load()
	f.call(t, "alice", "GET", apath, "", 200)
	if count.calls.Load() <= beforeCount {
		t.Fatal("protected open call failed AC calibration")
	}
	f.call(t, "B:subject", "GET", bpath, "", 200)
	nonexist := strings.Replace(apath, ga.ID, "00000000-0000-0000-0000-000000000000", 1)
	a404 := f.call(t, "carol", "GET", apath, "", 404)
	if f.call(t, "carol", "GET", nonexist, "", 404) != a404 || f.call(t, "B:subject", "GET", apath, "", 404) != a404 {
		t.Fatal("protected ACL existence/cross-tenant oracle")
	}
	e.auth.Records = &records.Service{Store: &records.Store{DB: e.st.DB}, Backend: e.auth.Evidence.Backend, Logf: func(string, ...any) {}}
	e.auth.Evidence.Lifecycle = e.auth.Records
	re := &recordsEnv{env: e, rs: e.auth.Records.Store, svc: e.auth.Records}
	held := re.admitTurn("bob", e.p2, "fx-held")
	unheld := re.admitTurn("alice", e.p1, "fx-unheld")
	var matter string
	if err := e.st.DB.QueryRow(f.ctx, `SELECT matter_id::text FROM projects WHERE id=$1`, e.p2).Scan(&matter); err != nil {
		t.Fatal(err)
	}
	code, _ := re.postJSON("dave", "POST", "/v1/holds", fmt.Sprintf(`{"matter_id":%q,"reason":"fx ordinary fixture"}`, matter), "Idempotency-Key", "fx-ordinary")
	if code != 200 {
		t.Fatalf("hold setup %d", code)
	}
	events, err := e.auth.Evidence.Backend.Load(f.ctx, e.tenant, held)
	if err != nil || len(events) == 0 {
		t.Fatal("held event backend unavailable")
	}
	heldBody, err := json.Marshal(map[string]any{"events": events})
	if err != nil {
		t.Fatal(err)
	}
	heldBody = append(heldBody, '\n')
	// Calibrate audit observation with genuine administrative writes, outside measured GET windows.
	a0 := fxOrdinaryAudits(t, fx)
	e.want("carol", "PUT", "/v1/projects/"+e.p1+"/members/"+e.users["bob"], 204)
	e.want("carol", "PUT", "/v1/users/"+e.users["bob"]+"/roles/operator", 204)
	e.want("carol", "DELETE", "/v1/users/"+e.users["bob"]+"/roles/operator", 204)
	a1 := fxOrdinaryAudits(t, fx)
	if len(a1) != len(a0)+3 || !reflect.DeepEqual(a0, a1[:len(a0)]) {
		t.Fatal("audit observer calibration census")
	}
	for i, action := range []string{"project_member.add", "tenant_role.grant", "tenant_role.revoke"} {
		r := a1[len(a0)+i]
		if r.Action != action || r.Actor == nil || *r.Actor != e.users["carol"] || r.Tenant != e.tenant || r.Detail == "" {
			t.Fatal("audit calibration actor/action/tenant/detail")
		}
	}
	e.want("alice", "PUT", "/v1/users/"+e.users["alice"]+"/roles/records_officer", 403)
	has, err := e.st.HasRole(f.ctx, store.Principal{UserID: e.users["alice"], TenantID: e.tenant}, store.RoleRecordsOfficer)
	if err != nil || has || !reflect.DeepEqual(a1, fxOrdinaryAudits(t, fx)) {
		t.Fatal("denied admin grant changed audit or role")
	}
	absent := "00000000-0000-0000-0000-000000000000"
	matrix := []fxOrdinaryRequest{
		{"me", "alice", "/v1/me", 200, []string{e.users["alice"], e.tenant}, []string{e.users["bob"]}},
		{"no-token", "", "/v1/me", 401, nil, nil},
		{"projects-alice", "alice", "/v1/projects", 200, []string{e.p1}, []string{e.p2}},
		{"projects-carol", "carol", "/v1/projects", 200, nil, []string{e.p1}},
		{"artifact-bob", "bob", "/v1/artifacts/" + e.a2, 200, []string{e.a2}, nil},
		{"artifact-alice", "alice", "/v1/artifacts/" + e.a2, 404, nil, nil},
		{"artifact-absent", "alice", "/v1/artifacts/" + absent, 404, nil, nil},
		{"content-bob", "bob", "/v1/artifacts/" + e.a2 + "/content", 200, []string{e.a2}, nil},
		{"content-alice", "alice", "/v1/artifacts/" + e.a2 + "/content", 404, nil, nil},
		{"content-absent", "alice", "/v1/artifacts/" + absent + "/content", 404, nil, nil},
		{"search-bob", "bob", "/v1/search?q=needle-two", 200, []string{e.a2}, nil},
		{"search-alice", "alice", "/v1/search?q=needle-two", 200, nil, []string{e.a2}},
		{"search-foreign-content", "alice", "/v1/search?q=secret-beta", 200, nil, []string{e.a2}},
		{"held-dave", "dave", "/v1/retention/items/" + held + "/events", 200, nil, nil},
		{"held-alice", "alice", "/v1/retention/items/" + held + "/events", 403, nil, nil},
		// An officer probing an item they do not hold is denied with 404
		// ("same as nonexistent" — non-revelation semantics, internal/server/api.go),
		// mirroring the artifact/content rows above; 403 is the role gate only.
		{"unheld-dave", "dave", "/v1/retention/items/" + unheld + "/events", 404, nil, nil},
	}
	pp10RequireGateState(t, fx, records.GateOpenCurrent)
	imageBefore := fxReadyReadImage(t, fx)
	verifiedBefore := fxOrdinaryVerifiedHead(t, fx, rig)
	headBefore := verifiedBefore.head
	if len(headBefore.UnresolvedIntents) != 0 {
		t.Fatal("open head/intent state")
	}
	readyCode, readyBody := e.do("GET", "/readyz", "")
	if readyCode != 200 || !strings.Contains(readyBody, `"status":"ready"`) {
		t.Fatal("ordinary ready positive")
	}
	fail := get(t, New(fakeDB{err: errors.New("pinger offline")}, TestFixtureBackend()), "/readyz")
	if fail.Code != 503 || !strings.Contains(fail.Body.String(), `"status":"unavailable"`) {
		t.Fatal("failing pinger sensitivity")
	}
	open := fxOrdinaryMatrix(t, fx, count, "open", matrix)
	var identity struct {
		User   string   `json:"user_id"`
		Tenant string   `json:"tenant_id"`
		Roles  []string `json:"roles"`
	}
	if err := json.Unmarshal([]byte(open["me"].body), &identity); err != nil || identity.User != e.users["alice"] || identity.Tenant != e.tenant || identity.Roles == nil || len(identity.Roles) != 0 {
		t.Fatal("ordinary me did not return Alice's exact tenant and fixture roles")
	}
	if open["artifact-alice"].body != open["artifact-absent"].body || open["content-alice"].body != open["content-absent"].body || !bytes.Equal([]byte(open["held-dave"].body), heldBody) {
		t.Fatal("ordinary non-oracle or held bytes mismatch")
	}
	profilesOpen := fxProfileControls(t, count)
	f.exec(t, `UPDATE synthetic_authority_position SET position=position+1,acked_position=acked_position+1 WHERE tenant_id=$1`, e.tenant)
	imageClosed := fxReadyReadImage(t, fx)
	verifiedClosed := fxOrdinaryVerifiedHead(t, fx, rig)
	if !reflect.DeepEqual(verifiedBefore, verifiedClosed) || !reflect.DeepEqual(headBefore, verifiedClosed.head) || imageClosed.position != imageBefore.position+1 || imageClosed.acked != imageBefore.acked+1 || !bytes.Equal(imageClosed.digest, imageBefore.digest) {
		t.Fatal("fixture conflict image not independently established")
	}
	pp10RequireGateState(t, fx, records.GateClosedConflict)
	beforeCount = count.calls.Load()
	f.call(t, "alice", "GET", apath, "", 503)
	if count.calls.Load() <= beforeCount {
		t.Fatal("protected closed AC calibration failed")
	}
	f.call(t, "B:subject", "GET", bpath, "", 200)
	closed := fxOrdinaryMatrix(t, fx, count, "closed", matrix)
	if !reflect.DeepEqual(open, closed) {
		t.Fatal("ordinary status/body changed across gate closure")
	}
	profilesClosed := fxProfileControls(t, count)
	if !reflect.DeepEqual(profilesOpen, profilesClosed) {
		t.Fatal("offline verifier results changed across gate closure")
	}
	c, b := e.do("GET", "/readyz", "")
	if c != readyCode || b != readyBody {
		t.Fatal("ordinary readiness changed across conflict")
	}
	return "ordinary ACL/readiness and each audit/counter observation unchanged across conflict; verifier profiles and protected cross-tenant controls exercised; aliased pools refused; separate AC-startup refusal transferred from J2-Q09"
}
