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
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/jackc/pgx/v5"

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
	base       http.RoundTripper
	drops      int
	beforeSend func()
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
	if p.beforeSend != nil {
		p.beforeSend()
	}
	resp, err := p.base.RoundTrip(req)
	if err == nil && resp != nil && resp.StatusCode >= 200 && resp.StatusCode < 300 {
		p.drops++
		_ = resp.Body.Close()
		return nil, errors.New("q35: dropped handoff terminal response after 2xx")
	}
	return resp, err
}

type q35TerminalPGSnapshot struct {
	acknowledgment string
	audit          string
	marker         string
	ackCount       int
}

// Read every column of each joined row from one fresh independent PG
// snapshot. JSON preserves bytea values and nullable fields as stored; the
// exact row strings are compared again after each retry.
func q35TerminalReadPG(t *testing.T, fx *pp10ContinuityFixture, position uint64) q35TerminalPGSnapshot {
	t.Helper()
	ctx, tenant := fx.http.ctx, fx.http.e.tenant
	tx, err := fx.audit.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	var snapshot q35TerminalPGSnapshot
	err = tx.QueryRow(ctx, `SELECT row_to_json(c)::text,row_to_json(a)::text,row_to_json(p)::text,
		(SELECT count(*) FROM synthetic_control_acknowledgments x WHERE x.tenant_id=c.tenant_id AND x.position=c.position)
		FROM synthetic_control_acknowledgments c JOIN synthetic_recovery_audit a ON a.tenant_id=c.tenant_id AND a.id=c.audit_id
		JOIN synthetic_authority_position p ON p.tenant_id=c.tenant_id
		WHERE c.tenant_id=$1 AND c.position=$2 AND c.kind='lineage_grant'`, tenant, position).Scan(&snapshot.acknowledgment, &snapshot.audit, &snapshot.marker, &snapshot.ackCount)
	if err != nil || snapshot.ackCount != 1 {
		t.Fatalf("complete PG snapshot or acknowledgment count: %+v err=%v", snapshot, err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	return snapshot
}

// Reuse one lineage client for both the HTTP handler and readiness probes.
// Independently constructed clients for the same lineage have separate nonce
// counters: a probe from the newer client fences the older handler's proofs.
func q35RetargetServing(t *testing.T, rig *drillRig, fx *pp10ContinuityFixture, next *authority.LineageKey) *pp10ContinuityFixture {
	t.Helper()
	fx.serving = rig.servingClient(next)
	lineageDrillStart(t, fx, next)
	return fx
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
	keyPath := filepath.Join(t.TempDir(), "lineage.key")
	if err := next.Save(keyPath); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(keyPath)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("successor key custody mode: %v", err)
	}
	loaded, err := authority.LoadLineageKey(keyPath)
	if err != nil || loaded.Digest() != next.Digest() || next.Digest() == fx.lineage.Digest() {
		t.Fatal("successor lineage custody readback mismatch")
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
	owned, setupChain := q35ReadChain(t, fx)
	if owned.ControlSlot.Kind != "handoff" || owned.ControlSlot.ID == "" {
		t.Fatalf("missing H owner: %+v", owned.ControlSlot)
	}
	for _, surface := range surfaces {
		drillRequireClosedRelease(t, fx, surface)
	}
	fx.operatorTransport.mu.RLock()
	base := fx.operatorTransport.delegate
	fx.operatorTransport.mu.RUnlock()
	setupGrant, setupPayload := q35OwnedGrant(t, owned, setupChain, fx.lineage.Digest(), next.Digest())
	var preHead authority.HeadInfo
	var preChain []authority.Record
	observations := 0
	drop := &q35DropHandoffTerminal{base: base, beforeSend: func() {
		observations++
		preHead, preChain = q35ReadChain(t, fx)
		if !reflect.DeepEqual(preHead.ControlSlot, owned.ControlSlot) || preHead.SlotHead != owned.SlotHead || preHead.AuthorityHead != owned.AuthorityHead || !reflect.DeepEqual(preChain, setupChain) {
			t.Fatal("pre-dispatch H or signed prefix changed")
		}
		if len(preChain) == 0 || preChain[len(preChain)-1].Digest != setupGrant.Digest {
			t.Fatal("exact owned grant is not the pre-terminal predecessor")
		}
		q35ReadTuple(t, fx, setupGrant, setupPayload, baseline+1)
	}}
	fx.operatorTransport.Use(drop)
	defer fx.operatorTransport.Use(base)
	err = fx.handoff.RetryAcknowledgment(ctx, tenant)
	fx.operatorTransport.Use(base)
	if err == nil || drop.drops != 1 || observations != 1 {
		t.Fatalf("terminal drop/boundary not observed: drops=%d observations=%d err=%v", drop.drops, observations, err)
	}
	// Independent authenticated chain observation; the retry itself does not
	// read back the terminal when the control slot is already empty.
	read := func() (authority.HeadInfo, []authority.Record) { return q35ReadChain(t, fx) }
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
	if grant.Digest != setupGrant.Digest || terminal.Slot != preHead.SlotHead+1 || terminal.PrevDigest != setupGrant.Digest || len(chain) != len(preChain)+1 || !reflect.DeepEqual(chain[:len(preChain)], preChain) || chain[len(chain)-1].Digest != terminal.Digest {
		t.Fatal("terminal did not extend exact independently observed H-grant prefix")
	}
	var pos, marked, acked uint64
	var record, receipt, root, detail, marker []byte
	var aid int64
	var action, outcome string
	err = fx.audit.QueryRow(ctx, `SELECT c.position,c.record_digest,c.receipt_digest,c.completion_root,c.audit_id,a.action,a.outcome,a.detail_digest,p.position,p.acked_position,p.acked_digest FROM synthetic_control_acknowledgments c JOIN synthetic_recovery_audit a ON a.tenant_id=c.tenant_id AND a.id=c.audit_id JOIN synthetic_authority_position p ON p.tenant_id=c.tenant_id WHERE c.tenant_id=$1 AND c.position=$2 AND c.kind='lineage_grant'`, tenant, grant.Position).Scan(&pos, &record, &receipt, &root, &aid, &action, &outcome, &detail, &marked, &acked, &marker)
	if err != nil || pos != grant.Position || marked != pos || acked != pos || !bytes.Equal(record, grant.Digest[:]) || !bytes.Equal(marker, record) || !bytes.Equal(receipt, gp.ReceiptDigest[:]) || !bytes.Equal(detail, receipt) || !bytes.Equal(root, grant.CompletionRoot[:]) || fmt.Sprint(aid) != gp.AuditID || action != "completion" || outcome != "allow" || auditCount() != baseline+1 {
		t.Fatalf("independent PG tuple/audit mismatch: %v", err)
	}
	initialPG := q35TerminalReadPG(t, fx, grant.Position)
	for i := 0; i < 2; i++ {
		if err := fx.handoff.RetryAcknowledgment(ctx, tenant); err != nil {
			t.Fatal(err)
		}
		h2, c2 := read()
		if h2.SlotHead != h.SlotHead || len(c2) != len(chain) || c2[len(c2)-1].Digest != terminal.Digest || auditCount() != baseline+1 {
			t.Fatal("retry duplicated terminal or audit")
		}
		if got := q35TerminalReadPG(t, fx, grant.Position); got != initialPG {
			t.Fatalf("retry %d changed committed acknowledgment/audit/marker snapshot", i+1)
		}
	}
	newFx := q35RetargetServing(t, rig, fx, next)
	for _, surface := range surfaces {
		pp10SurfaceRead(t, newFx, surface, 200)
	}
	return "post-2xx handoff terminal reply dropped; independent signed chain and PG tuple observed; empty-slot retries made no duplicates; successor served"
}
