//go:build pp10continuity && pp10drill

// SPDX-License-Identifier: Apache-2.0
package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"testing"

	"github.com/Zutfen-LLC/charter/internal/authority"
	"github.com/Zutfen-LLC/charter/internal/handoff"
)

func init() {
	pp10DrillExtensions = append(pp10DrillExtensions, struct {
		id string
		fn func(*testing.T, *drillRig) string
	}{"Q-35-HANDOFF-TERMINAL-ACK", drillQ35TerminalACK})
}

type q35DropHandoffTerminal struct {
	base  http.RoundTripper
	drops int
}

func (p *q35DropHandoffTerminal) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Path != "/append" {
		return p.base.RoundTrip(req)
	}
	b, err := io.ReadAll(req.Body)
	if err != nil {
		return nil, err
	}
	req.Body = io.NopCloser(bytes.NewReader(b))
	var ar authority.AppendRequest
	if json.Unmarshal(b, &ar) != nil || ar.Kind != authority.KindLineageHandoffComplete {
		return p.base.RoundTrip(req)
	}
	resp, err := p.base.RoundTrip(req)
	if err == nil && resp != nil && resp.StatusCode >= 200 && resp.StatusCode < 300 {
		p.drops++
		_ = resp.Body.Close()
		return nil, errors.New("q35: dropped handoff terminal response after 2xx")
	}
	return resp, err
}

// The initial injected error establishes an H-owned grant; the separate fault
// under test drops only a successful terminal response after real PG commit.
func drillQ35TerminalACK(t *testing.T, rig *drillRig) string {
	fx := newPP10DrillFixture(t, rig, rig.lineage)
	ctx, tenant := fx.http.ctx, fx.http.e.tenant
	surfaces := pp10AllSurfaces(t, fx)
	next, err := authority.GenerateLineageKey()
	if err != nil {
		t.Fatal(err)
	}
	auditCount := func() int {
		return pp10RowCount(t, fx, `SELECT count(*) FROM synthetic_recovery_audit WHERE tenant_id=$1 AND action='completion'`, tenant)
	}
	baseline := auditCount()
	handoff.AckFault = func() bool { return true }
	defer func() { handoff.AckFault = nil }()
	err = fx.handoff.Handoff(ctx, tenant, fx.lineage.Digest(), next.Digest(), drillHandoffEvidence(t, fx))
	handoff.AckFault = nil
	if err == nil {
		t.Fatal("pre-PG setup fault did not fire")
	}
	owned, err := fx.serving.Head(ctx, tenant)
	if err != nil || owned.ControlSlot.Kind != "handoff" || owned.ControlSlot.ID == "" {
		t.Fatalf("missing H owner: %+v %v", owned.ControlSlot, err)
	}
	for _, surface := range surfaces {
		drillRequireClosedRelease(t, fx, surface)
	}
	fx.operatorTransport.mu.RLock()
	base := fx.operatorTransport.delegate
	fx.operatorTransport.mu.RUnlock()
	drop := &q35DropHandoffTerminal{base: base}
	fx.operatorTransport.Use(drop)
	defer fx.operatorTransport.Use(base)
	err = fx.handoff.RetryAcknowledgment(ctx, tenant)
	fx.operatorTransport.Use(base)
	if err == nil || drop.drops != 1 {
		t.Fatalf("terminal drop not observed: drops=%d err=%v", drop.drops, err)
	}
	// Independent authenticated chain observation; the retry itself does not
	// read back the terminal when the control slot is already empty.
	read := func() (authority.HeadInfo, []authority.Record) {
		h, e := fx.serving.Head(ctx, tenant)
		if e != nil {
			t.Fatal(e)
		}
		c, e := fx.serving.Chain(ctx, tenant, 0)
		if e != nil {
			t.Fatal(e)
		}
		if e = fx.serving.VerifyChain(c, h); e != nil {
			t.Fatal(e)
		}
		if len(c) == 0 || uint64(len(c)) != h.SlotHead || c[0].PrevDigest != h.GenesisDigest {
			t.Fatal("incomplete signed chain")
		}
		for i, rec := range c {
			if rec.Slot != uint64(i+1) || rec.TenantID != tenant {
				t.Fatal("noncontiguous chain")
			}
		}
		return h, c
	}
	h, chain := read()
	if h.ControlSlot.Kind != "" || h.ActiveLineage != next.Digest() {
		t.Fatal("terminal did not clear H and activate target")
	}
	var grant authority.Record
	var gp authority.LineageGrantPayload
	grants, terminals := 0, 0
	var terminal authority.Record
	for _, rec := range chain {
		if rec.Kind == authority.KindLineageGrant {
			var p authority.LineageGrantPayload
			if json.Unmarshal(rec.Payload, &p) != nil {
				t.Fatal("bad grant")
			}
			if p.HandoffID == owned.ControlSlot.ID && p.Generation == owned.ControlSlot.Generation {
				grants++
				grant = rec
				gp = p
			}
		}
	}
	for _, rec := range chain {
		if rec.Kind == authority.KindLineageHandoffComplete {
			var p authority.LineageHandoffCompletePayload
			if json.Unmarshal(rec.Payload, &p) != nil {
				t.Fatal("bad terminal")
			}
			if p.HandoffID == owned.ControlSlot.ID && p.Generation == owned.ControlSlot.Generation {
				terminals++
				terminal = rec
				if p.GrantPosition != grant.Position || p.GrantDigest != grant.Digest || p.ReceiptDigest != gp.ReceiptDigest || p.AuditID != gp.AuditID || p.TargetImage != gp.TargetImage {
					t.Fatal("terminal tuple mismatch")
				}
			}
		}
	}
	if grants != 1 || terminals != 1 || gp.FencedLineage != fx.lineage.Digest() || gp.NewLineage != next.Digest() {
		t.Fatal("grant/terminal identity mismatch")
	}
	var pos, marked, acked uint64
	var record, receipt, root, detail, marker []byte
	var aid int64
	var action, outcome string
	err = fx.audit.QueryRow(ctx, `SELECT c.position,c.record_digest,c.receipt_digest,c.completion_root,c.audit_id,a.action,a.outcome,a.detail_digest,p.position,p.acked_position,p.acked_digest FROM synthetic_control_acknowledgments c JOIN synthetic_recovery_audit a ON a.tenant_id=c.tenant_id AND a.id=c.audit_id JOIN synthetic_authority_position p ON p.tenant_id=c.tenant_id WHERE c.tenant_id=$1 AND c.position=$2 AND c.kind='lineage_grant'`, tenant, grant.Position).Scan(&pos, &record, &receipt, &root, &aid, &action, &outcome, &detail, &marked, &acked, &marker)
	if err != nil || pos != grant.Position || marked != pos || acked != pos || !bytes.Equal(record, grant.Digest[:]) || !bytes.Equal(marker, record) || !bytes.Equal(receipt, gp.ReceiptDigest[:]) || !bytes.Equal(detail, receipt) || !bytes.Equal(root, grant.CompletionRoot[:]) || fmt.Sprint(aid) != gp.AuditID || action != "completion" || outcome != "allow" || auditCount() != baseline+1 {
		t.Fatalf("independent PG tuple/audit mismatch: %v", err)
	}
	for i := 0; i < 2; i++ {
		if err := fx.handoff.RetryAcknowledgment(ctx, tenant); err != nil {
			t.Fatal(err)
		}
		h2, c2 := read()
		if h2.SlotHead != h.SlotHead || len(c2) != len(chain) || c2[len(c2)-1].Digest != terminal.Digest || auditCount() != baseline+1 {
			t.Fatal("retry duplicated terminal or audit")
		}
	}
	newFx := drillRetarget(t, rig, fx, next)
	for _, surface := range surfaces {
		pp10SurfaceRead(t, newFx, surface, 200)
	}
	return "post-2xx handoff terminal reply dropped; independent signed chain and PG tuple observed; empty-slot retries made no duplicates; successor served"
}
