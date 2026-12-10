//go:build pp10continuity && pp10drill

// SPDX-License-Identifier: Apache-2.0
package server

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/Zutfen-LLC/charter/internal/authority"
	"github.com/Zutfen-LLC/charter/internal/handoff"
	"github.com/Zutfen-LLC/charter/internal/records"
	"github.com/Zutfen-LLC/charter/internal/recovery"
)

func init() {
	pp10DrillExtensions = append(pp10DrillExtensions, struct {
		id string
		fn func(*testing.T, *drillRig) string
	}{"Q-35-SOURCE-OVERLAY", drillQ35SourceOverlay})
}

// This independently executes the successor scenario, not the old row. The
// fault is pre-PG and is not a process crash or a dropped terminal reply.
func drillQ35SourceOverlay(t *testing.T, rig *drillRig) string {
	fx := newPP10DrillFixture(t, rig, rig.lineage)
	ctx, tenant := fx.http.ctx, fx.http.e.tenant
	surfaces := pp10AllSurfaces(t, fx)
	next, err := authority.GenerateLineageKey()
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(t.TempDir(), "lineage.key")
	if err = next.Save(keyPath); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(keyPath)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("lineage custody mode: %v", err)
	}
	loaded, err := authority.LoadLineageKey(keyPath)
	if err != nil || loaded.Digest() != next.Digest() || next.Digest() == fx.lineage.Digest() {
		t.Fatal("lineage custody binding mismatch")
	}
	ev := drillHandoffEvidence(t, fx)
	baseline := q35AuditCount(t, fx)
	handoff.AckFault = func() bool { return true }
	defer func() { handoff.AckFault = nil }()
	err = fx.handoff.Handoff(ctx, tenant, fx.lineage.Digest(), next.Digest(), ev)
	handoff.AckFault = nil
	if err == nil || err.Error() != "handoff: acknowledgment fault injected" {
		t.Fatalf("expected pre-PG grant fault: %v", err)
	}
	owned, chain := q35ReadChain(t, fx)
	grant, gp := q35OwnedGrant(t, owned, chain, fx.lineage.Digest(), next.Digest())
	if n := pp10RowCount(t, fx, `SELECT count(*) FROM synthetic_control_acknowledgments WHERE tenant_id=$1 AND position=$2`, tenant, grant.Position); n != 0 || q35AuditCount(t, fx) != baseline {
		t.Fatal("grant acknowledgment or completion audit exists before retry")
	}
	drillSignal(t, rig, "restart-ac", "")
	drillWait(t, rig, "restart-ac")
	h, c := q35ReadChain(t, fx)
	if !reflect.DeepEqual(h.ControlSlot, owned.ControlSlot) || h.SlotHead != owned.SlotHead || h.AuthorityHead != owned.AuthorityHead || len(c) != len(chain) || c[len(c)-1].Digest != chain[len(chain)-1].Digest {
		t.Fatal("AC restart changed owned grant or signed chain")
	}
	for _, surface := range surfaces {
		drillRequireClosedRelease(t, fx, surface)
	}
	successor, err := authority.GenerateLineageKey()
	if err != nil {
		t.Fatal(err)
	}
	err = fx.handoff.Handoff(ctx, tenant, fx.lineage.Digest(), successor.Digest(), ev)
	if err == nil || err.Error() != "handoff: retry lineage differs from owned handoff" {
		t.Fatalf("successor handoff refusal=%v", err)
	}
	svc, err := recovery.NewService(fx.operator, fx.guarded)
	if err != nil {
		t.Fatal(err)
	}
	id, gen, err := svc.Admission(ctx, tenant)
	var api *authority.APIError
	detail := fmt.Sprintf("control slot owned by handoff %s gen %d stage granted", owned.ControlSlot.ID, owned.ControlSlot.Generation)
	if id != "" || gen != 0 || !errors.Is(err, records.ErrControlSlotOwned) || !errors.As(err, &api) || api.Code != "cas_stale" || api.Detail != detail {
		t.Fatalf("successor recovery refusal id=%q gen=%d err=%v", id, gen, err)
	}
	h, c = q35ReadChain(t, fx)
	if !reflect.DeepEqual(h.ControlSlot, owned.ControlSlot) || h.SlotHead != owned.SlotHead || h.AuthorityHead != owned.AuthorityHead || len(c) != len(chain) || c[len(c)-1].Digest != chain[len(chain)-1].Digest {
		t.Fatal("successor refusal changed H or chain")
	}
	if n := pp10RowCount(t, fx, `SELECT count(*) FROM synthetic_control_acknowledgments WHERE tenant_id=$1 AND position=$2`, tenant, grant.Position); n != 0 || q35AuditCount(t, fx) != baseline {
		t.Fatal("successor changed PG grant acknowledgment")
	}
	if err = fx.handoff.RetryAcknowledgment(ctx, tenant); err != nil {
		t.Fatalf("exact retry: %v", err)
	}
	h, c = q35ReadChain(t, fx)
	terminal := q35ExactTerminal(t, h, c, owned.ControlSlot, grant, gp, next.Digest())
	if h.SlotHead != owned.SlotHead+1 || terminal.PrevDigest != chain[len(chain)-1].Digest {
		t.Fatal("terminal ancestry mismatch")
	}
	q35ReadTuple(t, fx, grant, gp, baseline+1)
	if err = fx.handoff.RetryAcknowledgment(ctx, tenant); err != nil {
		t.Fatalf("repeat retry: %v", err)
	}
	h2, c2 := q35ReadChain(t, fx)
	if h2.SlotHead != h.SlotHead || len(c2) != len(c) || c2[len(c2)-1].Digest != terminal.Digest {
		t.Fatal("repeat retry changed terminal")
	}
	q35ReadTuple(t, fx, grant, gp, baseline+1)
	newFx := q35RetargetServing(t, rig, fx, next)
	for _, surface := range surfaces {
		pp10SurfaceRead(t, newFx, surface, 200)
	}
	return "pre-PG grant fault; AC restart retained exact owner; successor handoff and recovery refused; independent PG audit/tuple and repeat bound one terminal; all four qualified surfaces served"
}
