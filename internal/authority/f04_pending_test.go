// SPDX-License-Identifier: Apache-2.0
package authority

import (
	"context"
	"encoding/json"
	"testing"
)

func TestF04AdmissionRequiresPendingBinding(t *testing.T) {
	_, _, operator, _, _ := startAC(t, t.TempDir())
	_, _, err := operator.Append(context.Background(), &AppendRequest{Kind: KindRecoveryAdmission, TenantID: "f04-no-binding", ExpectedSlot: 1, Payload: mustJSON(t, RecoveryAdmissionPayload{RecoveryID: "r", Generation: 1})})
	if err == nil {
		t.Fatal("binding-less admission was accepted")
	}
}

func TestF04HistoricalAdmissionReingest(t *testing.T) {
	dir := t.TempDir()
	srv, _, _, _, _ := startAC(t, dir)
	tenant := "f04-historical"
	r := &Record{Slot: 1, Kind: KindRecoveryAdmission, DeploymentID: srv.genesis.DeploymentID, TenantID: tenant, PrevDigest: srv.genesis.GenesisDigest, Payload: mustJSON(t, RecoveryAdmissionPayload{RecoveryID: "old", Generation: 1})}
	r.Sign(srv.priv)
	srv.mu.Lock()
	err := srv.ingest(srv.tenant(tenant), r)
	if err == nil {
		body, _ := json.Marshal(r)
		err = srv.appendLine(tenant, body)
	}
	srv.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Close(); err != nil {
		t.Fatal(err)
	}
	restarted, err := NewServer(dir)
	if err != nil || restarted.tenants[tenant].slot.Stage != "admitted" {
		t.Fatalf("historical replay: %v", err)
	}
}

func TestF04PendingRequiresOperatorPeer(t *testing.T) {
	srv, serving, _, _, lineage := startAC(t, t.TempDir())
	tenant := "f04-peer"
	srv.mu.Lock()
	srv.tenant(tenant).activeLineage = lineage.Digest()
	srv.mu.Unlock()
	p1 := AppendRequest{Kind: KindRecoveryAdmission, TenantID: tenant, ExpectedSlot: 2, Admission: &AdmissionBinding{Kind: "recovery", ID: "r", Generation: 1}, Payload: mustJSON(t, RecoveryAdmissionPayload{RecoveryID: "r", Generation: 1, PriorLineage: lineage.Digest()})}
	p0 := FencePendingPayload{ControlClass: "recovery", OpID: "r", Generation: 1, Request: p1}
	if _, _, err := serving.Append(context.Background(), &AppendRequest{Kind: KindFencePending, TenantID: tenant, ExpectedSlot: 1, Payload: mustJSON(t, p0)}); err == nil {
		t.Fatal("serving peer acquired pending control slot")
	}
}

func TestF04PendingClearAndDisplacement(t *testing.T) {
	for _, mode := range []string{"clear", "displace"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			srv, _, op, _, _ := startAC(t, dir)
			ctx := context.Background()
			tenant := "f04-" + mode
			b := &AdmissionBinding{Kind: "recovery", ID: "r", Generation: 1}
			p1 := &AppendRequest{Kind: KindRecoveryAdmission, TenantID: tenant, ExpectedSlot: 2, Admission: b, Payload: mustJSON(t, RecoveryAdmissionPayload{RecoveryID: "r", Generation: 1})}
			p0 := FencePendingPayload{ControlClass: "recovery", OpID: "r", Generation: 1, Request: *p1}
			if _, _, err := op.Append(ctx, &AppendRequest{Kind: KindFencePending, TenantID: tenant, ExpectedSlot: 1, Payload: mustJSON(t, p0)}); err != nil {
				t.Fatal(err)
			}
			if mode == "clear" {
				bad := FencePendingClearPayload{ControlClass: "handoff", OpID: "r", Generation: 1, Reason: "abandoned"}
				if _, _, err := op.Append(ctx, &AppendRequest{Kind: KindFencePendingClear, TenantID: tenant, ExpectedSlot: 2, Admission: b, Payload: mustJSON(t, bad)}); err == nil {
					t.Fatal("foreign clear accepted")
				}
				good := FencePendingClearPayload{ControlClass: "recovery", OpID: "r", Generation: 1, Reason: "abandoned"}
				if _, _, err := op.Append(ctx, &AppendRequest{Kind: KindFencePendingClear, TenantID: tenant, ExpectedSlot: 2, Admission: b, Payload: mustJSON(t, good)}); err != nil {
					t.Fatal(err)
				}
			} else {
				intent := IntentPayload{IntentID: "i", Transition: TransitionPayload{Kind: "revoke", GrantTable: "synthetic_read_grants", GrantID: "g", ActorID: "u"}}
				if _, _, err := op.Append(ctx, &AppendRequest{Kind: KindIntent, TenantID: tenant, ExpectedSlot: 2, Payload: mustJSON(t, intent)}); err != nil {
					t.Fatalf("ordinary displacement: %v", err)
				}
			}
			if _, _, err := op.Append(ctx, p1); err == nil {
				t.Fatal("displaced admission accepted")
			}
			h, err := op.Head(ctx, tenant)
			if err != nil || h.ControlSlot.Kind != "" {
				t.Fatalf("slot after exit: %+v %v", h.ControlSlot, err)
			}
			if err := srv.Close(); err != nil {
				t.Fatal(err)
			}
			restarted, err := NewServer(dir)
			if err != nil || restarted.tenants[tenant].slot.Kind != "" {
				t.Fatalf("restart after exit: %v", err)
			}
			_ = restarted.Close()
		})
	}
}

func TestF04PendingRecordContentAndRestart(t *testing.T) {
	dir := t.TempDir()
	srv, _, op, _, _ := startAC(t, dir)
	ctx := context.Background()
	tenant := "f04-content"
	binding := &AdmissionBinding{Kind: "recovery", ID: "r", Generation: 1}
	p1 := &AppendRequest{Kind: KindRecoveryAdmission, TenantID: tenant, ExpectedSlot: 2, Admission: binding, Payload: mustJSON(t, RecoveryAdmissionPayload{RecoveryID: "r", Generation: 1})}
	raw, _ := json.Marshal(map[string]any{"control_class": "recovery", "op_id": "r", "generation": 1, "request": p1})
	p0req := &AppendRequest{Kind: KindFencePending, TenantID: tenant, ExpectedSlot: 1, Payload: raw}
	first, _, err := op.Append(ctx, p0req)
	if err != nil {
		t.Fatalf("pending: %v", err)
	}
	retry, _, err := op.Append(ctx, p0req)
	if err != nil || retry.Digest != first.Digest || retry.Slot != first.Slot {
		t.Fatalf("idempotent pending: %v", err)
	}
	if err := srv.Close(); err != nil {
		t.Fatal(err)
	}
	restarted, err := NewServer(dir)
	if err != nil {
		t.Fatalf("restart: %v", err)
	}
	if restarted.tenants[tenant].slot.Stage != "pending" {
		t.Fatal("pending state not restored")
	}
	_ = restarted.Close()
}

func TestF04PendingRecordContentVariants(t *testing.T) {
	dir := t.TempDir()
	srv, _, op, _, _ := startAC(t, dir)
	ctx := context.Background()
	tenant := "f04-content-variants"
	binding := &AdmissionBinding{Kind: "recovery", ID: "r", Generation: 1}
	p1 := &AppendRequest{Kind: KindRecoveryAdmission, TenantID: tenant, ExpectedSlot: 2, Admission: binding, Payload: mustJSON(t, RecoveryAdmissionPayload{RecoveryID: "r", Generation: 1})}
	raw, _ := json.Marshal(map[string]any{"control_class": "recovery", "op_id": "r", "generation": 1, "request": p1})
	if _, _, err := op.Append(ctx, &AppendRequest{Kind: KindFencePending, TenantID: tenant, ExpectedSlot: 1, Payload: raw}); err != nil {
		t.Fatalf("pending: %v", err)
	}
	variants := []struct {
		name   string
		change func(*AppendRequest)
	}{
		{"payload", func(r *AppendRequest) { r.Payload = json.RawMessage(`{}`) }},
		{"position", func(r *AppendRequest) { r.Position = 1 }},
		{"governing", func(r *AppendRequest) { r.GoverningDigest = Digest{1} }},
		{"database", func(r *AppendRequest) { r.DBBinding = "other" }},
		{"head", func(r *AppendRequest) { r.ExpectedAuthorityHead = 1 }},
		{"slot", func(r *AppendRequest) { r.ExpectedSlot = 3 }},
		{"binding", func(r *AppendRequest) { r.Admission = &AdmissionBinding{Kind: "recovery", ID: "other", Generation: 1} }},
	}
	for _, v := range variants {
		t.Run(v.name, func(t *testing.T) {
			r := *p1
			v.change(&r)
			if _, _, err := op.Append(ctx, &r); err == nil {
				t.Fatal("changed request accepted")
			}
		})
	}
	if _, _, err := op.Append(ctx, p1); err != nil {
		t.Fatalf("exact admission: %v", err)
	}
	if err := srv.Close(); err != nil {
		t.Fatal(err)
	}
	restarted, err := NewServer(dir)
	if err != nil || restarted.tenants[tenant].slot.Stage != "admitted" {
		t.Fatalf("admission restart: %v", err)
	}
	_ = restarted.Close()
}
