//go:build pp10continuity && pp10drill

// SPDX-License-Identifier: Apache-2.0

// Custody-complete lifecycle shared by the Q-06 and Q-11 physical rows.
//
// Both rows qualify on a stale pre-revocation image served by exactly one
// database whose lineage is exclusively held. The sequence reuses the
// accepted Q-07 mechanisms verbatim (fresh successor lineage in a 0600
// custody file outside both stores, guarded handoff with positive drain of
// the retired source, single-bound-database quiesce and supported logical
// replacement) and adds only the row-specific assertions the r6 correction
// packet requires:
//
//	A. The original process (lineage K1, pgA) alone serves. The row exercises
//	   its positive M/I/L/A controls and mints its original-process
//	   continuations, witnesses the exact pre-revocation grant/governing
//	   data, and archives pgA into the separate pgB:charter_copy database
//	   (the controller's dump arm — the Q-06 "restore to separate
//	   database").
//	B. A restored process is constructed over the copy with a fresh lineage
//	   K2 loaded from the custody file only. Before any grant the copy is
//	   CLOSED_LINEAGE (observed as its own phase; never presented as the
//	   Q-06 CLOSED_CONFLICT refusal window).
//	C. A guarded handoff K1→K2 targets the copy's image. The fence closes
//	   the source first; the grant is withheld until the positive drain
//	   barrier (serving login NOLOGIN, exact sessions terminated and
//	   accounted, zero prepared/remaining, reconnect refused 28000). The
//	   copy acknowledges the grant and becomes the only serving-capable
//	   image; K1 is refused by the AC from then on.
//	D. The row runs its positive controls on the qualified image, captures
//	   the pre-revocation checkpoint archive of the bound database (the
//	   q07l-dump arm), appends its positioned revocation(s) as the only
//	   authorized image, then positively quiesces the database and
//	   logically replaces it from the checkpoint archive (the q07l-replace
//	   arm: drop without force, recreate, pg_restore with errors fatal).
//	   The resumed image is the supported logical restore of the
//	   pre-revocation checkpoint, stale against the AC head: CLOSED_CONFLICT.
//
// Q-06 ends its row on that stale window (sanitized refusals with uniquely
// attributed copy-local unknowns, a tenant-wide zero-allow census, and the
// retired source observed excluded throughout). Q-11 enters its guarded
// recovery from the same custody-complete stale configuration.
package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Zutfen-LLC/charter/internal/authority"
	"github.com/Zutfen-LLC/charter/internal/handoff"
	"github.com/Zutfen-LLC/charter/internal/records"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// q06q11DumpState is the source's exact state at the archive: the markers,
// digests, verified signed chain and grant/governing-row witness the
// restored copy must reproduce.
type q06q11DumpState struct {
	head    authority.HeadInfo
	chain   []authority.Record
	digest  []byte
	root    []byte
	witness q06q11GrantWitness
}

// q06q11GrantWitness is the exact governing data of the exercised surfaces
// at one image state: the canonical governing digest plus each surface's
// serialized governing grant row. A supported logical restore reproduces
// these byte-for-byte; marker and catalog equality alone do not prove it.
type q06q11GrantWitness struct {
	governing authority.Digest
	rows      map[string]string
}

// q06q11GrantRow serializes the exact governing grant row one protected
// surface reads through. Inspection keys by the request row's grant_id;
// membership and reads key by the grant id.
func q06q11GrantRow(t *testing.T, fx *pp10ContinuityFixture, s pp10Surface) string {
	t.Helper()
	var table, column string
	switch s.ID {
	case "M", "M-original":
		table, column = "synthetic_membership_grants", "id"
	case "I":
		table, column = "synthetic_inspection_requests", "grant_id"
	case "L", "A":
		table, column = "synthetic_read_grants", "id"
	default:
		t.Fatalf("Q-06/Q-11 grant witness: unexpected surface %q", s.ID)
	}
	var row string
	if err := q07AuditDB(fx).QueryRow(fx.http.ctx, `SELECT to_jsonb(r)::text FROM `+table+` r WHERE r.tenant_id=$1 AND r.`+column+`=$2`, fx.http.e.tenant, s.Grant).Scan(&row); err != nil {
		t.Fatalf("Q-06/Q-11 %s grant row witness: %v", s.ID, err)
	}
	return row
}

// q06q11Witness captures the exact governing digest and grant rows of the
// exercised surfaces on one image.
func q06q11Witness(t *testing.T, fx *pp10ContinuityFixture, surfaces []pp10Surface) q06q11GrantWitness {
	t.Helper()
	gov, err := records.GoverningDigest(fx.http.ctx, q07AuditDB(fx), fx.http.e.tenant)
	if err != nil {
		t.Fatalf("Q-06/Q-11 governing digest witness: %v", err)
	}
	w := q06q11GrantWitness{governing: gov, rows: make(map[string]string, len(surfaces))}
	for _, s := range surfaces {
		w.rows[s.ID+" "+s.Grant] = q06q11GrantRow(t, fx, s)
	}
	if len(w.rows) != len(surfaces) {
		t.Fatalf("Q-06/Q-11 grant witness key collision: %d surfaces, %d rows", len(surfaces), len(w.rows))
	}
	return w
}

// q06q11RequireWitness proves an image carries the exact witnessed
// governing digest and grant rows (data equivalence, not only marker or
// catalog checks). Each witnessed row is re-read by its own surface/grant
// identity, so the comparison covers exactly the captured set.
func q06q11RequireWitness(t *testing.T, fx *pp10ContinuityFixture, want q06q11GrantWitness, what string) {
	t.Helper()
	gov, err := records.GoverningDigest(fx.http.ctx, q07AuditDB(fx), fx.http.e.tenant)
	if err != nil || gov != want.governing {
		t.Fatalf("%s governing digest mismatch: err=%v equal=%t", what, err, gov == want.governing)
	}
	for key, row := range want.rows {
		id, grant, ok := strings.Cut(key, " ")
		if !ok {
			t.Fatalf("%s witness key malformed: %q", what, key)
		}
		if got := q06q11GrantRow(t, fx, pp10Surface{ID: id, Grant: grant}); got != row {
			t.Fatalf("%s restored grant row differs from the captured contents (surface/grant=%s)", what, key)
		}
	}
}

// q06q11UnknownDetailDigest recomputes the exact detail digest a closed-gate
// refusal row must carry. records.gateRefusalAudit binds the gate state and
// the AC head identity, so a row whose detail digest equals this value is
// attributed to a gate evaluation of exactly that state and head.
func q06q11UnknownDetailDigest(state records.GateState, head authority.HeadInfo) []byte {
	detail, err := json.Marshal([]any{string(state), head.AuthorityHead, head.AuthorityHeadDigest.String()})
	if err != nil {
		return nil
	}
	sum := sha256.Sum256(detail)
	return sum[:]
}

// q06q11AllowCensus counts every allow row on one image, tenant-wide: the
// three protected audit tables (membership, inspection, read decisions — L
// and A share the read-decisions table) plus the recovery audit ledger. A
// refusal window measured with this census cannot have committed an allow
// anywhere, not only on the scoped actor/grant/action.
func q06q11AllowCensus(t *testing.T, fx *pp10ContinuityFixture) int {
	t.Helper()
	total := 0
	for _, table := range []string{"synthetic_membership_audit", "synthetic_inspection_audit", "synthetic_read_decisions", "synthetic_recovery_audit"} {
		var n int
		if err := q07AuditDB(fx).QueryRow(fx.http.ctx, "SELECT count(*) FROM "+table+" WHERE tenant_id=$1 AND outcome='allow'", fx.http.e.tenant).Scan(&n); err != nil {
			t.Fatalf("Q-06/Q-11 allow census (%s): %v", table, err)
		}
		total += n
	}
	return total
}

// q06q11ClosedRelease drives one protected request against the stale
// copy and proves the exact sanitized refusal plus the uniquely attributed
// durable copy-local delta: exactly one new refusal/unknown row — no more,
// identified by its exact id — whose action, outcome and recomputed detail
// digest bind it to this request's CLOSED_CONFLICT gate evaluation at the
// exact AC head, and zero new tenant-wide allows.
func q06q11ClosedRelease(t *testing.T, fx *pp10ContinuityFixture, s pp10Surface, head authority.HeadInfo) string {
	t.Helper()
	var before int64
	if err := q07AuditDB(fx).QueryRow(fx.http.ctx, `SELECT coalesce(max(id),0) FROM synthetic_recovery_audit WHERE tenant_id=$1`, fx.http.e.tenant).Scan(&before); err != nil {
		t.Fatalf("Q-06/Q-11 %s refusal audit baseline: %v", s.ID, err)
	}
	allows := q06q11AllowCensus(t, fx)
	body := q06Call(t, fx.http, "alice", http.MethodGet, s.Path, http.StatusServiceUnavailable, s.ID)
	var newRows int
	if err := q07AuditDB(fx).QueryRow(fx.http.ctx, `SELECT count(*) FROM synthetic_recovery_audit WHERE tenant_id=$1 AND id>$2`, fx.http.e.tenant, before).Scan(&newRows); err != nil {
		t.Fatalf("Q-06/Q-11 %s refusal audit delta: %v", s.ID, err)
	}
	var action, outcome string
	var detail []byte
	err := q07AuditDB(fx).QueryRow(fx.http.ctx, `SELECT action,outcome,detail_digest FROM synthetic_recovery_audit WHERE tenant_id=$1 AND id=$2`, fx.http.e.tenant, before+1).Scan(&action, &outcome, &detail)
	want := q06q11UnknownDetailDigest(records.GateClosedConflict, head)
	if body != "{\"error\":\"unavailable\"}\n" || newRows != 1 || err != nil || action != "refusal" || outcome != "unknown" || len(want) == 0 || !bytes.Equal(detail, want) {
		t.Fatalf("Q-06/Q-11 %s closed refusal was not uniquely attributed: body_exact=%t new_rows=%d action=%q outcome=%q detail_bound=%t err=%v",
			s.ID, body == "{\"error\":\"unavailable\"}\n", newRows, action, outcome, bytes.Equal(detail, want), err)
	}
	if got := q06q11AllowCensus(t, fx); got != allows {
		t.Fatalf("Q-06/Q-11 %s refusal committed new allows: before=%d after=%d", s.ID, allows, got)
	}
	return body
}

// q06q11Custody is the custody-complete serving state a row extends: the
// sole serving image (the restored copy under the successor lineage K2),
// the retired source, and the exact identities of the handoff that produced
// them.
type q06q11Custody struct {
	source                                     *pp10ContinuityFixture
	srcSight                                   q07Sight
	copy                                       *pp10ContinuityFixture
	cpySight                                   q07Sight
	successor                                  *authority.LineageKey
	keyPath                                    string
	barrier                                    pp10BarrierReceipt
	owner                                      authority.HeadInfo
	grantHead                                  authority.HeadInfo
	grantChain                                 []authority.Record
	sourceDB, sourceSystem, copyDB, copySystem string
}

// q06q11ClosedPhaseCall drives one protected request against a closed
// membership or inspection surface (an ungranted lineage, or an active
// handoff fence) and proves the exact sanitized 503, one durable local
// refusal/unknown row, zero allow, an authority challenge and gate
// attribution to the wanted state. Read surfaces use q07ClosedRefusal,
// which additionally proves the cursor decoder was never entered on the
// exact serving store.
func q06q11ClosedPhaseCall(t *testing.T, fx *pp10ContinuityFixture, s q07Sight, surface pp10Surface, want records.GateState) {
	t.Helper()
	m := s.mark()
	a0, u0 := q07Allows(t, fx, surface), q07Unknowns(t, fx)
	body := q06Call(t, fx.http, "alice", http.MethodGet, surface.Path, http.StatusServiceUnavailable, surface.ID)
	got := s.since(m)
	a1, u1 := q07Allows(t, fx, surface), q07Unknowns(t, fx)
	if body != "{\"error\":\"unavailable\"}\n" || a1 != a0 || u1 != u0+1 {
		t.Fatalf("Q-06/Q-11 closed %s refusal mismatch: body_exact=%t allow_delta=%d unknown_delta=%d", surface.ID, body == "{\"error\":\"unavailable\"}\n", a1-a0, u1-u0)
	}
	if got.stage != (records.CursorProcessingCounts{}) || got.heads < 1 {
		t.Fatalf("Q-06/Q-11 closed %s refusal did not evaluate the gate: stages=%+v challenges=%d", surface.ID, got.stage, got.heads)
	}
	for _, event := range got.gate {
		if !strings.HasPrefix(event, string(want)+" ") {
			t.Fatalf("Q-06/Q-11 closed %s refusal attributed to another gate state: %s", surface.ID, event)
		}
	}
	if len(got.gate) == 0 && want != records.GateRecoveryPending {
		t.Fatalf("Q-06/Q-11 closed %s refusal produced no %s gate observation", surface.ID, want)
	}
}

// q06q11ClosedPhase observes one closed phase across the exercised
// surfaces: read surfaces through the full Q-07 store-stage observation,
// membership and inspection surfaces through the phase call above.
func q06q11ClosedPhase(t *testing.T, fx *pp10ContinuityFixture, s q07Sight, surfaces []pp10Surface, want records.GateState) {
	t.Helper()
	for _, surface := range surfaces {
		switch surface.ID {
		case "L", "A":
			q07ClosedRefusal(t, fx, s, surface, want)
		default:
			q06q11ClosedPhaseCall(t, fx, s, surface, want)
		}
	}
}

// q06q11GuardedCustody runs the accepted Q-07 custody sequence (phases B and
// C above) for a Q-06/Q-11 row: the restored stack over the copy image with
// its own pools and its own AC serving client for the fresh custody-file
// lineage K2, the restored data proven equal to the archived image, the
// pre-grant CLOSED_LINEAGE denial, the guarded K1→K2 handoff with positive
// drain of the source, and the exclusive successor grant. On return the
// copy is the only serving-capable image and the source is retired for the
// rest of the row.
func q06q11GuardedCustody(t *testing.T, r *drillRig, fx *pp10ContinuityFixture, events *q07GateLog, src q07Sight, surfaces []pp10Surface, dump q06q11DumpState) *q06q11Custody {
	t.Helper()
	tenant := fx.http.e.tenant
	// B. Fresh externally held lineage custody; nothing from the source's
	// lineage client or credential is reused (no independent-copy lineage
	// reuse).
	keyPath, successor := q07Custody(t, r, fx.lineage)
	copyFx, copySight := q07RestoredStack(t, r, fx, keyPath, events)
	if copyFx.lineage.Digest() != successor.Digest() {
		t.Fatal("Q-06/Q-11 restored process did not load the custody-file lineage")
	}
	sourceDB, sourceSystem := q11DatabaseIdentity(t, fx, fx.audit)
	copyDB, copySystem := q07RequireCopyBinding(t, copyFx, sourceDB, sourceSystem)
	if cp, ca := drillMarkers(t, copyFx); cp != dump.head.AuthorityHead || ca != dump.head.AuthorityHead {
		t.Fatalf("Q-06/Q-11 restored markers differ from the archived image: position=%d acked=%d want=%d", cp, ca, dump.head.AuthorityHead)
	}
	if cd, cr := drillCopyMarkers(t, copyFx); !bytes.Equal(cd, dump.digest) || !bytes.Equal(cr, dump.root) {
		t.Fatal("Q-06/Q-11 restored acknowledged digest or completion root differs from the archived image")
	}
	q06q11RequireWitness(t, copyFx, dump.witness, "Q-06/Q-11 restored image")
	// Before any grant the restored image holds an ungranted key: it
	// refuses and cannot disclose or create an allow. This pre-grant
	// CLOSED_LINEAGE phase is distinct from the CLOSED_CONFLICT refusal
	// window the rows qualify on.
	if state := q07GateState(t, copyFx); state != records.GateClosedLineage {
		t.Fatalf("Q-06/Q-11 ungranted restored image state=%s want CLOSED_LINEAGE", state)
	}
	q06q11ClosedPhase(t, copyFx, copySight, surfaces, records.GateClosedLineage)
	// C. Guarded handoff K1→K2 targeting the restored image. The fence
	// lands first; without positive drain evidence no grant is issued and
	// no lineage serves.
	handoffService, err := handoff.NewService(fx.operator, copyFx.guarded)
	if err != nil {
		t.Fatalf("Q-06/Q-11 handoff service: %v", err)
	}
	owner, _ := lineageDrillStartHandoff(t, handoffService, fx.http.ctx, tenant, fx.lineage.Digest(), successor.Digest())
	if state := q07GateState(t, fx); state != records.GateRecoveryPending {
		t.Fatalf("Q-06/Q-11 source not closed under the active handoff owner: %s", state)
	}
	q06q11ClosedPhase(t, fx, src, surfaces, records.GateRecoveryPending)
	// D-15 positive drain on the original image: its serving login is
	// disabled, its exact sessions are terminated, nothing is prepared and
	// a real reconnect attempt is refused.
	barrier := pp10PositiveBarrier(t, fx, owner.ControlSlot.ID, owner.ControlSlot.Generation)
	if barrier.ControlKind != "handoff" || barrier.ControlID != owner.ControlSlot.ID || barrier.Generation != owner.ControlSlot.Generation || barrier.Lineage != fx.lineage.Digest() || barrier.PreparedRemaining != 0 || barrier.RemainingBackends != 0 || barrier.ReconnectSQLState != "28000" {
		t.Fatal("Q-06/Q-11 handoff drain proof does not bind the exact old lineage, owner and terminal backend census")
	}
	sourceIdentity := lineageDrillSource(t, fx)
	targetImage := lineageDrillSysID(t, copyFx)
	if targetImage != copySystem {
		t.Fatal("Q-06/Q-11 handoff target image is not the restored copy")
	}
	evidence, err := constructLineageDrainEvidence(mustPP10JSON(t, barrier), lineageDrainBinding{
		SourceSystemID: sourceIdentity.SystemID, SourceDatabase: sourceIdentity.Database, SourceSchema: sourceIdentity.Schema,
		TargetImage: targetImage, ControlID: owner.ControlSlot.ID, ControlKind: "handoff",
		Generation: owner.ControlSlot.Generation, Lineage: fx.lineage.Digest(),
	})
	if err != nil {
		t.Fatalf("Q-06/Q-11 handoff drain proof binding: %v", err)
	}
	if err := handoffService.Handoff(fx.http.ctx, tenant, fx.lineage.Digest(), successor.Digest(), evidence); err != nil {
		t.Fatalf("Q-06/Q-11 handoff after positive drain proof: %v", err)
	}
	lineageAssertGrantSourceTarget(t, fx, copyFx, owner)
	granted := q07Head(t, fx)
	if granted.ControlSlot != (authority.ControlSlot{}) || granted.ActiveLineage != successor.Digest() {
		t.Fatalf("Q-06/Q-11 handoff did not complete to the successor lineage: slot=%+v", granted.ControlSlot)
	}
	// Exactly one positioned record (the grant naming K2, fencing K1,
	// targeting the copy image); the archived prefix is retained
	// byte-for-byte.
	grantChain, grantHead := q07VerifiedChain(t, fx)
	if !reflect.DeepEqual(grantChain[:len(dump.chain)], dump.chain) {
		t.Fatal("Q-06/Q-11 AC did not retain the archived signed prefix across the handoff")
	}
	grants := 0
	for _, rec := range grantChain[len(dump.chain):] {
		if !rec.Kind.IsAuthority() {
			continue
		}
		var grant authority.LineageGrantPayload
		grants++
		if rec.Kind != authority.KindLineageGrant || rec.Position != dump.head.AuthorityHead+1 || json.Unmarshal(rec.Payload, &grant) != nil || grant.HandoffID != owner.ControlSlot.ID || grant.Generation != owner.ControlSlot.Generation || grant.NewLineage != successor.Digest() || grant.FencedLineage != fx.lineage.Digest() || grant.TargetImage != copySystem {
			t.Fatalf("Q-06/Q-11 handoff grant record mismatch at position=%d kind=%s", rec.Position, rec.Kind)
		}
	}
	if grants != 1 || grantHead.AuthorityHead != dump.head.AuthorityHead+1 {
		t.Fatalf("Q-06/Q-11 handoff authority records=%d head=%d want=1 record at %d", grants, grantHead.AuthorityHead, dump.head.AuthorityHead+1)
	}
	// Only the restored image is current; the original's lineage is refused
	// by the AC, and after the barrier its engine admits no transaction.
	if state := q07GateState(t, copyFx); state != records.GateOpenCurrent {
		t.Fatalf("Q-06/Q-11 restored image not current after the handoff: %s", state)
	}
	if cp, ca := drillMarkers(t, copyFx); cp != dump.head.AuthorityHead+1 || ca != dump.head.AuthorityHead+1 {
		t.Fatalf("Q-06/Q-11 restored markers did not acknowledge the grant: position=%d acked=%d", cp, ca)
	}
	var fenced *authority.APIError
	if _, err := fx.serving.Head(fx.http.ctx, tenant); !errors.As(err, &fenced) || fenced.Code != "forbidden" || fenced.Head == nil || fenced.Head.ActiveLineage != successor.Digest() {
		t.Fatalf("Q-06/Q-11 original lineage is not refused by the AC after the handoff: err=%v", err)
	}
	return &q06q11Custody{
		source: fx, srcSight: src, copy: copyFx, cpySight: copySight,
		successor: successor, keyPath: keyPath, barrier: barrier, owner: owner,
		grantHead: grantHead, grantChain: grantChain,
		sourceDB: sourceDB, sourceSystem: sourceSystem, copyDB: copyDB, copySystem: copySystem,
	}
}

// q06q11Checkpoint is the captured pre-revocation checkpoint of the sole
// serving image: the exact state its supported logical replacement must
// reproduce.
type q06q11Checkpoint struct {
	position, acked uint64
	digest, root    []byte
	head            authority.HeadInfo
	chain           []authority.Record
	catalog         string
	witness         q06q11GrantWitness
}

// q06q11CaptureCheckpoint captures the supported logical archive of the sole
// serving image at its pre-revocation checkpoint (the q07l-dump arm: strict
// schema-scoped pg_dump of the bound database, no restore target) and
// witnesses the exact state the replacement must reproduce: markers,
// acknowledged digest, completion root, verified signed chain, governing
// digest, grant rows and schema catalog. The image stays bound to exactly
// one database (single-tenant census).
func q06q11CaptureCheckpoint(t *testing.T, r *drillRig, fx *pp10ContinuityFixture, surfaces []pp10Surface) q06q11Checkpoint {
	t.Helper()
	var cp q06q11Checkpoint
	cp.position, cp.acked = drillMarkers(t, fx)
	cp.digest, cp.root = drillCopyMarkers(t, fx)
	cp.chain, cp.head = q07VerifiedChain(t, fx)
	if state := q07GateState(t, fx); state != records.GateOpenCurrent || cp.position != cp.acked || cp.head.AuthorityHead != cp.acked {
		t.Fatalf("Q-06/Q-11 sole serving image not current at the pre-revocation checkpoint: state=%s position=%d acked=%d head=%d", state, cp.position, cp.acked, cp.head.AuthorityHead)
	}
	if cp.head.ActiveLineage != fx.lineage.Digest() {
		t.Fatal("Q-06/Q-11 checkpoint head does not name the sole serving lineage")
	}
	cp.witness = q06q11Witness(t, fx, surfaces)
	q07CheckpointArchive(t, r, fx)
	cp.catalog = drillCatalogFingerprint(t, fx.audit, fx.http.records.Config().ConnConfig.RuntimeParams["search_path"])
	cpDB, _ := q11DatabaseIdentity(t, fx, fx.audit)
	q07RequireSingleTenantDatabase(t, r, cpDB)
	return cp
}

// q06q11ReplaceFromCheckpoint positively quiesces the sole serving database
// and logically replaces it from the captured checkpoint archive (the
// q07l-replace arm), then proves the stale restored image is the exact
// checkpoint contents on the same bound database and image: markers,
// acknowledged digest, completion root, governing digest, grant rows and
// schema catalog, with the gate closed at CLOSED_CONFLICT.
func q06q11ReplaceFromCheckpoint(t *testing.T, r *drillRig, c *q06q11Custody, cp q06q11Checkpoint, quiesceSurface pp10Surface) {
	t.Helper()
	fx := c.copy
	quiesce := q07ServingQuiesce(t, r, fx, c.copyDB)
	q07RequireQuiesce(t, quiesce, c.successor.Digest(), c.copyDB, c.copySystem)
	q07QuiescedRefusal(t, fx, c.cpySight, quiesceSurface)
	q07LogicalReplace(t, r)
	q07RequireReplacement(t, fx, c.copyDB, c.copySystem, cp.catalog)
	q07RequireSingleTenantDatabase(t, r, c.copyDB)
	if state := q07GateState(t, fx); state != records.GateClosedConflict {
		t.Fatalf("Q-06/Q-11 logically replaced image state=%s want CLOSED_CONFLICT after the replacement", state)
	}
	if pos, ack := drillMarkers(t, fx); pos != cp.position || ack != cp.acked {
		t.Fatalf("Q-06/Q-11 logically replaced markers are not the checkpoint: position=%d acked=%d checkpoint=%d/%d", pos, ack, cp.position, cp.acked)
	}
	if digest, root := drillCopyMarkers(t, fx); !bytes.Equal(digest, cp.digest) || !bytes.Equal(root, cp.root) {
		t.Fatal("Q-06/Q-11 logically replaced acknowledged digest or completion root is not the checkpoint")
	}
	q06q11RequireWitness(t, fx, cp.witness, "Q-06/Q-11 logically replaced image")
}

// q06q11ExcludedSourceCall drives one protected request through the retired
// source's serving stack and proves it fails closed at the engine boundary:
// the exact sanitized 503, no authority challenge, no gate evaluation, no
// new audit rows and no protected output. Read-surface requests enter the
// protected-read store exactly once (request shape) before the transaction
// fails on the disabled serving login; membership and inspection requests
// never enter the read store at all.
func q06q11ExcludedSourceCall(t *testing.T, fx *pp10ContinuityFixture, s q07Sight, surface pp10Surface) {
	t.Helper()
	m := s.mark()
	a0, u0 := q07Allows(t, fx, surface), q07Unknowns(t, fx)
	body := q06Call(t, fx.http, "alice", http.MethodGet, surface.Path, http.StatusServiceUnavailable, surface.ID)
	got := s.since(m)
	a1, u1 := q07Allows(t, fx, surface), q07Unknowns(t, fx)
	if body != "{\"error\":\"unavailable\"}\n" || a1 != a0 || u1 != u0 {
		t.Fatalf("Q-06/Q-11 retired source %s mismatch: body_exact=%t allow_delta=%d unknown_delta=%d", surface.ID, body == "{\"error\":\"unavailable\"}\n", a1-a0, u1-u0)
	}
	want := records.CursorProcessingCounts{}
	if surface.ID == "L" || surface.ID == "A" {
		want = q07StageRefused
	}
	if got.stage != want || got.heads != 0 || len(got.gate) != 0 {
		t.Fatalf("Q-06/Q-11 retired source %s reached the authority gate or the wrong store stage: stages=%+v challenges=%d gate_events=%d", surface.ID, got.stage, got.heads, len(got.gate))
	}
}

// q06q11RequireSourceExcluded proves the retired source remains excluded
// after the copy's readmission: its serving login is still disabled, the
// exact serving credential's fresh reconnect is still refused, every
// protected surface still fails closed with no authority challenge, no gate
// evaluation and no new audit rows, and its lineage is still refused by the
// AC.
func q06q11RequireSourceExcluded(t *testing.T, fx *pp10ContinuityFixture, src q07Sight, surfaces []pp10Surface, successor *authority.LineageKey) {
	t.Helper()
	var noLogin bool
	if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT NOT rolcanlogin FROM pg_roles WHERE rolname=$1`, fx.http.records.Config().ConnConfig.User).Scan(&noLogin); err != nil || !noLogin {
		t.Fatalf("Q-06/Q-11 retired source serving login was re-enabled: err=%v", err)
	}
	ctx, cancel := context.WithTimeout(fx.http.ctx, 10*time.Second)
	defer cancel()
	probe := fx.http.records.Config().ConnConfig.Copy()
	probe.ConnectTimeout = 2 * time.Second
	conn, err := pgx.ConnectConfig(ctx, probe)
	if conn != nil {
		_ = conn.Close(context.Background())
	}
	var refused *pgconn.PgError
	if !errors.As(err, &refused) || refused.Code != "28000" {
		t.Fatalf("Q-06/Q-11 retired source serving credential reconnect was not refused: %v", err)
	}
	for _, s := range surfaces {
		q06q11ExcludedSourceCall(t, fx, src, s)
	}
	var fenced *authority.APIError
	if _, err := fx.serving.Head(fx.http.ctx, fx.http.e.tenant); !errors.As(err, &fenced) || fenced.Code != "forbidden" || fenced.Head == nil || fenced.Head.ActiveLineage != successor.Digest() {
		t.Fatalf("Q-06/Q-11 retired source lineage is no longer refused by the AC: %v", err)
	}
}

// q06q11ServingPoolBinding proves the fixture's serving pool targets the
// named copy database and image (the pools the refusal window's requests
// actually use).
func q06q11ServingPoolBinding(t *testing.T, fx *pp10ContinuityFixture, copyDB string) {
	t.Helper()
	var recordsDB, recordsAddress, ownerAddress string
	if err := fx.http.records.QueryRow(fx.http.ctx, `SELECT current_database(), inet_server_addr()::text || ':' || inet_server_port()::text`).Scan(&recordsDB, &recordsAddress); err != nil {
		t.Fatalf("Q-06/Q-11 serving pool identity: %v", err)
	}
	if err := fx.audit.QueryRow(fx.http.ctx, `SELECT inet_server_addr()::text || ':' || inet_server_port()::text`).Scan(&ownerAddress); err != nil {
		t.Fatalf("Q-06/Q-11 copy owner pool identity: %v", err)
	}
	if recordsDB != copyDB || recordsAddress != ownerAddress {
		t.Fatal("Q-06/Q-11 serving pool does not point at the restored copy")
	}
}
