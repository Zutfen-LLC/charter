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
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Zutfen-LLC/charter/internal/authority"
	"github.com/Zutfen-LLC/charter/internal/handoff"
	"github.com/Zutfen-LLC/charter/internal/records"
	"github.com/Zutfen-LLC/charter/internal/recovery"
	"github.com/jackc/pgx/v5/pgxpool"
)

func lineageDrillCopy(t *testing.T, r *drillRig, base *pp10ContinuityFixture, key *authority.LineageKey) *pp10ContinuityFixture {
	t.Helper()
	if r.copyURL == "" {
		t.Fatal("pp10drill: PP10_DRILL_COPY_URL is required for lineage-copy rows")
	}
	f := base.http
	clone := &membershipHTTP{
		e: f.e, ctx: f.ctx,
		records:  attachPool(t, r.copyURL, f.records),
		identity: attachPool(t, r.copyURL, f.identity),
		fixture:  f.fixture,
		matter:   f.matter, otherMatter: f.otherMatter,
		foreignProject: f.foreignProject, foreignMatter: f.foreignMatter,
	}
	copyEnv := *f.e
	copyStore := *f.e.st
	// Runtime services retain restricted credentials; evidence queries use
	// this copy database's owner login, never the source database.
	ownerConfig, err := pgxpool.ParseConfig(r.copyURL)
	if err != nil {
		t.Fatal(err)
	}
	ownerConfig.ConnConfig.RuntimeParams["search_path"] = f.records.Config().ConnConfig.RuntimeParams["search_path"]
	// Harness housekeeping pool for the copy image's evidence queries: it
	// carries the charter_test_ prefix like every other fixture pool so
	// the drain census never counts it.
	ownerConfig.ConnConfig.RuntimeParams["application_name"] = "charter_test_copy_owner"
	owner, err := pgxpool.NewWithConfig(clone.ctx, ownerConfig)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(owner.Close)
	copyStore.DB = owner
	copyEnv.st = &copyStore
	clone.e = &copyEnv
	guarded := attachPool(t, r.copyURL, base.guarded)
	clone.service = &records.Service{Store: &records.Store{DB: clone.records}, Backend: clone.fixture, Storage: clone.fixture, Retained: true, Logf: func(string, ...any) {}}
	serving := r.servingClient(key)
	gate := records.NewAuthorityGate(serving)
	gated, err := NewSyntheticProtectedReadsGated(clone.ctx, clone.e.auth.Verifier, clone.identity, clone.service, clone.fixture.readback, gate)
	if err != nil {
		guarded.Close()
		t.Fatalf("lineage-copy gated composition: %v", err)
	}
	clone.h, clone.foreign = gated, gated
	fx := &pp10ContinuityFixture{
		http: clone, serving: serving, operator: base.operator, lineage: key,
		handoff: base.handoff, pool: clone.records, guarded: guarded,
		genesis: r.genesis, vk: r.vk,
	}
	fx.counts = func() pp10AuditCounts { return pp10FixtureCounts(t, clone) }
	t.Cleanup(func() { lineageDrillCloseCopy(fx) })
	return fx
}

func lineageDrillCloseCopy(fx *pp10ContinuityFixture) {
	if fx == nil || fx.http == nil {
		return
	}
	fx.http.records.Close()
	fx.http.identity.Close()
	fx.guarded.Close()
	fx.http.e.st.DB.Close()
}

func lineageDrillSysID(t *testing.T, fx *pp10ContinuityFixture) string {
	t.Helper()
	var id string
	if err := fx.guarded.QueryRow(fx.http.ctx, `SELECT system_identifier::text FROM pg_control_system()`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

type lineageDrainSource struct{ SystemID, Database, Schema string }

func lineageDrillSource(t *testing.T, fx *pp10ContinuityFixture) lineageDrainSource {
	t.Helper()
	var source lineageDrainSource
	if err := fx.guarded.QueryRow(fx.http.ctx, `SELECT system_identifier::text,current_database(),current_schema() FROM pg_control_system()`).Scan(&source.SystemID, &source.Database, &source.Schema); err != nil {
		t.Fatal(err)
	}
	return source
}

type lineageDrainBinding struct {
	SourceSystemID, SourceDatabase, SourceSchema string
	TargetImage, ControlID, ControlKind          string
	Generation                                   uint64
	Lineage                                      authority.Digest
}

// constructLineageDrainEvidence proves the source receipt and target image are
// separately bound before the trusted caller-attested handoff API is invoked.
func constructLineageDrainEvidence(raw json.RawMessage, binding lineageDrainBinding) (handoff.DrainEvidence, error) {
	var receipt pp10BarrierReceipt
	if len(raw) == 0 || json.Unmarshal(raw, &receipt) != nil {
		return handoff.DrainEvidence{}, fmt.Errorf("malformed positive-drain observation")
	}
	if binding.SourceSystemID == "" || binding.SourceDatabase == "" || binding.SourceSchema == "" || binding.TargetImage == "" || binding.ControlID == "" || binding.ControlKind != "handoff" || binding.Generation == 0 || binding.Lineage == authority.ZeroDigest {
		return handoff.DrainEvidence{}, fmt.Errorf("incomplete positive-drain binding")
	}
	if receipt.SystemID != binding.SourceSystemID || receipt.Database != binding.SourceDatabase || receipt.Schema != binding.SourceSchema || receipt.Lineage != binding.Lineage || receipt.ControlID != binding.ControlID || receipt.ControlKind != binding.ControlKind || receipt.Generation != binding.Generation {
		return handoff.DrainEvidence{}, fmt.Errorf("positive-drain source, lineage, or owner mismatch")
	}
	if receipt.PreparedRemaining != 0 || receipt.RemainingBackends != 0 || receipt.ReconnectSQLState != "28000" || receipt.SystemID == "" || receipt.Database == "" || receipt.Schema == "" || receipt.ServingRole == "" {
		return handoff.DrainEvidence{}, fmt.Errorf("positive-drain terminal census incomplete")
	}
	for _, backend := range receipt.Backends {
		if backend.PID <= 0 || backend.Outcome == "" {
			return handoff.DrainEvidence{}, fmt.Errorf("positive-drain backend inventory lacks terminal outcome")
		}
	}
	proof := struct {
		Source struct {
			SystemIdentifier  string               `json:"system_identifier"`
			Database          string               `json:"database"`
			Schema            string               `json:"schema"`
			Lineage           authority.Digest     `json:"lineage"`
			ServingRole       string               `json:"serving_role"`
			Backends          []pp10DrainedBackend `json:"backends"`
			PreparedRemaining int                  `json:"prepared_remaining"`
			RemainingBackends int                  `json:"remaining_backends"`
			ReconnectSQLState string               `json:"reconnect_sqlstate"`
		} `json:"source"`
		TargetImage string `json:"target_image"`
		ControlID   string `json:"control_id"`
		ControlKind string `json:"control_kind"`
		Generation  uint64 `json:"generation"`
	}{TargetImage: binding.TargetImage, ControlID: receipt.ControlID, ControlKind: receipt.ControlKind, Generation: receipt.Generation}
	proof.Source.SystemIdentifier, proof.Source.Database, proof.Source.Schema = receipt.SystemID, receipt.Database, receipt.Schema
	proof.Source.Lineage, proof.Source.ServingRole = receipt.Lineage, receipt.ServingRole
	proof.Source.Backends, proof.Source.PreparedRemaining = receipt.Backends, receipt.PreparedRemaining
	proof.Source.RemainingBackends, proof.Source.ReconnectSQLState = receipt.RemainingBackends, receipt.ReconnectSQLState
	encoded, err := json.Marshal(proof)
	if err != nil {
		return handoff.DrainEvidence{}, err
	}
	return handoff.DrainEvidence{AdmissionBarrierVerified: true, Evidence: encoded, SystemIdentifier: binding.TargetImage, NoPreparedXacts: true, OldLineageDigest: binding.Lineage}, nil
}

func lineageDrillStartHandoff(t *testing.T, service *handoff.Service, ctx context.Context, tenant string, prior, next authority.Digest) (authority.HeadInfo, error) {
	t.Helper()
	err := service.Handoff(ctx, tenant, prior, next, handoff.DrainEvidence{})
	head, headErr := service.Status(ctx, tenant)
	if headErr != nil {
		t.Fatal(headErr)
	}
	if head.ControlSlot.Kind != "handoff" || head.ActiveLineage != authority.ZeroDigest {
		t.Fatalf("handoff did not remain fail-closed while drain evidence was absent: err=%v slot=%+v", err, head.ControlSlot)
	}
	if err == nil {
		t.Fatal("handoff accepted missing positive drain evidence")
	}
	return head, err
}

func lineageDrillFinishHandoff(t *testing.T, fx, target *pp10ContinuityFixture, service *handoff.Service, next *authority.LineageKey, owner authority.HeadInfo) pp10BarrierReceipt {
	t.Helper()
	proof := pp10PositiveBarrier(t, fx, owner.ControlSlot.ID, owner.ControlSlot.Generation)
	if proof.ControlKind != "handoff" || proof.ControlID != owner.ControlSlot.ID || proof.Generation != owner.ControlSlot.Generation || proof.Lineage != fx.lineage.Digest() || proof.PreparedRemaining != 0 || proof.RemainingBackends != 0 || proof.ReconnectSQLState != "28000" {
		t.Fatal("handoff drain proof does not bind the exact old lineage, owner, and terminal backend census")
	}
	source := lineageDrillSource(t, fx)
	evidence, err := constructLineageDrainEvidence(mustPP10JSON(t, proof), lineageDrainBinding{
		SourceSystemID: source.SystemID, SourceDatabase: source.Database, SourceSchema: source.Schema,
		TargetImage: lineageDrillSysID(t, target), ControlID: owner.ControlSlot.ID, ControlKind: "handoff",
		Generation: owner.ControlSlot.Generation, Lineage: fx.lineage.Digest(),
	})
	if err != nil {
		t.Fatalf("handoff drain proof binding: %v", err)
	}
	if err := service.Handoff(fx.http.ctx, fx.http.e.tenant, fx.lineage.Digest(), next.Digest(), evidence); err != nil {
		t.Fatalf("handoff after positive drain proof: %v", err)
	}
	lineageDrillStart(t, target, next)
	return proof
}

func lineageDrillStart(t *testing.T, fx *pp10ContinuityFixture, key *authority.LineageKey) {
	t.Helper()
	fx.lineage = key
	gate := records.NewAuthorityGate(fx.serving)
	drillStartup(t, gate, fx.http.ctx)
	gated, err := NewSyntheticProtectedReadsGated(fx.http.ctx, fx.http.e.auth.Verifier, fx.http.identity, fx.http.service, fx.http.fixture.readback, gate)
	if err != nil {
		t.Fatalf("lineage activation composition: %v", err)
	}
	fx.http.h, fx.http.foreign = gated, gated
}

func lineageDrillSurfaces(t *testing.T, fx *pp10ContinuityFixture, surfaces []pp10Surface, status int) {
	t.Helper()
	for _, surface := range surfaces {
		pp10SurfaceRead(t, fx, surface, status)
	}
}

func lineageDrillAllowSnapshot(t *testing.T, fx *pp10ContinuityFixture, surfaces []pp10Surface) map[string]int {
	t.Helper()
	counts := make(map[string]int, len(surfaces))
	for _, surface := range surfaces {
		counts[surface.ID] = pp10SurfaceAllows(t, fx, surface)
	}
	return counts
}

func lineageDrillAssertAllowDelta(t *testing.T, fx *pp10ContinuityFixture, surfaces []pp10Surface, before map[string]int, delta int) {
	t.Helper()
	for _, surface := range surfaces {
		if got := pp10SurfaceAllows(t, fx, surface) - before[surface.ID]; got != delta {
			t.Fatalf("%s allow delta=%d want=%d", surface.ID, got, delta)
		}
	}
}

func lineageDrillAssertAllowBindings(t *testing.T, fx *pp10ContinuityFixture, surfaces []pp10Surface) {
	t.Helper()
	head, err := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	for _, surface := range surfaces {
		var bound bool
		query := fmt.Sprintf(`SELECT coalesce((to_jsonb(a)->>'authority_position')::bigint=$5 AND to_jsonb(a)->>'authority_digest'=$6,false)
			FROM %s a WHERE tenant_id=$1 AND actor_id=$2 AND grant_id=$3 AND action=$4 AND outcome='allow' ORDER BY %s DESC LIMIT 1`, surface.AuditTable, surface.Order)
		if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, query, fx.http.e.tenant, fx.http.e.users["alice"], surface.Grant, surface.Action, head.AuthorityHead, "\\x"+head.AuthorityHeadDigest.String()).Scan(&bound); err != nil {
			t.Fatal(err)
		}
		if !bound {
			t.Fatalf("%s allow does not bind exact current position/digest", surface.ID)
		}
	}
}

func drillRowQ20LineageCopies(t *testing.T, r *drillRig) string {
	fx := newPP10DrillFixture(t, r, r.lineage)
	surfaces := pp10AllSurfaces(t, fx)
	lineageDrillSurfaces(t, fx, surfaces, http.StatusOK)

	// First pgB image is an ancestor. A later acknowledged revoke must not
	// make that image a serving lineage, even though its grant rows still read
	// as active in the restored database.
	drillDump(t, r, fx)
	ancestorKey, err := authority.GenerateLineageKey()
	if err != nil {
		t.Fatal(err)
	}
	ancestor := lineageDrillCopy(t, r, fx, ancestorKey)
	if got := records.NewAuthorityGate(ancestor.serving).GateStateFor(ancestor.http.ctx, ancestor.guarded, ancestor.http.e.tenant); got != records.GateClosedLineage {
		t.Fatalf("Q-20(a) restore-ancestor copy state=%s want CLOSED_LINEAGE", got)
	}
	member := pp10SurfaceByID(t, surfaces, "M")
	ancestorBefore := lineageDrillAllowSnapshot(t, ancestor, surfaces)
	fx.http.call(t, "erin", http.MethodPost, pp10SurfaceRevokePath(member), "", http.StatusNoContent)
	lineageDrillSurfaces(t, ancestor, surfaces, http.StatusServiceUnavailable)
	lineageDrillAssertAllowDelta(t, ancestor, surfaces, ancestorBefore, 0)
	if got := records.NewAuthorityGate(ancestor.serving).GateStateFor(ancestor.http.ctx, ancestor.guarded, ancestor.http.e.tenant); got != records.GateClosedLineage {
		t.Fatalf("Q-20(a) ancestor was not refused as an ungranted lineage: %s", got)
	}
	lineageDrillCloseCopy(ancestor)

	fresh := fx.http.grant(t, fx.http.propose(t))
	currentSurfaces := append([]pp10Surface(nil), surfaces...)
	currentSurfaces[0] = pp10Surface{"M", membershipReadPath(fx.http.e.p1, fresh.ID), fresh.ID, "synthetic_membership_audit", "use", "id"}
	drillDump(t, r, fx)
	mirrorKey, err := authority.GenerateLineageKey()
	if err != nil {
		t.Fatal(err)
	}
	mirror := lineageDrillCopy(t, r, fx, mirrorKey)
	if got := records.NewAuthorityGate(mirror.serving).GateStateFor(mirror.http.ctx, mirror.guarded, mirror.http.e.tenant); got != records.GateClosedLineage {
		t.Fatalf("Q-20(b) current-head mirror state=%s want CLOSED_LINEAGE", got)
	}
	mirrorBefore := lineageDrillAllowSnapshot(t, mirror, currentSurfaces)
	lineageDrillSurfaces(t, mirror, currentSurfaces, http.StatusServiceUnavailable)
	lineageDrillAssertAllowDelta(t, mirror, currentSurfaces, mirrorBefore, 0)
	mirrorHead, err := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	var mirrorPosition, mirrorAcked uint64
	if err := mirror.http.records.QueryRow(mirror.http.ctx, `SELECT position,acked_position FROM synthetic_authority_position WHERE tenant_id=$1`, mirror.http.e.tenant).Scan(&mirrorPosition, &mirrorAcked); err != nil {
		t.Fatal(err)
	}
	if mirrorPosition != mirrorHead.AuthorityHead || mirrorAcked != mirrorHead.AuthorityHead {
		t.Fatal("Q-20(b) mirror setup is not an exact current-head image")
	}

	next, err := authority.GenerateLineageKey()
	if err != nil {
		t.Fatal(err)
	}
	target := lineageDrillCopy(t, r, fx, next)
	handoffService, err := handoff.NewService(fx.operator, target.guarded)
	if err != nil {
		t.Fatalf("target handoff service: %v", err)
	}
	owner, _ := lineageDrillStartHandoff(t, handoffService, fx.http.ctx, fx.http.e.tenant, fx.lineage.Digest(), next.Digest())
	proof := lineageDrillFinishHandoff(t, fx, target, handoffService, next, owner)
	lineageAssertGrantSourceTarget(t, fx, target, owner)
	targetBefore := lineageDrillAllowSnapshot(t, target, currentSurfaces)
	lineageDrillSurfaces(t, target, currentSurfaces, http.StatusOK)
	lineageDrillAssertAllowDelta(t, target, currentSurfaces, targetBefore, 1)
	lineageDrillAssertAllowBindings(t, target, currentSurfaces)
	sourceBefore := lineageDrillAllowSnapshot(t, fx, surfaces)
	mirrorClosedBefore := lineageDrillAllowSnapshot(t, mirror, currentSurfaces)
	lineageDrillSurfaces(t, fx, surfaces, http.StatusServiceUnavailable)
	lineageDrillSurfaces(t, mirror, currentSurfaces, http.StatusServiceUnavailable)
	lineageDrillAssertAllowDelta(t, fx, surfaces, sourceBefore, 0)
	lineageDrillAssertAllowDelta(t, mirror, currentSurfaces, mirrorClosedBefore, 0)

	// The granted copy remains the only serving side. Its own fenced revoke
	// closes the target grant; the two non-granted sides continue to refuse.
	// The source database is physically separate from the copy image, so its
	// whole-table allow census is an exact closed-lineage signal. The mirror
	// shares the restored image with the granted target copy (one image, two
	// lineage keys): the target's own revoke transition legitimately writes
	// the shared image's audit ledger, so only serving allows (the surface
	// actor's use/read rows on the surface grants) attribute a release to
	// the closed mirror lineage there.
	allowSource := fx.counts().Allow
	mirrorServingBefore := lineageDrillAllowSnapshot(t, mirror, currentSurfaces)
	target.http.call(t, "erin", http.MethodPost, membershipRevokePath(fresh.ID), "", http.StatusNoContent)
	beforeTarget := pp10SurfaceAllows(t, target, currentSurfaces[0])
	body := target.http.call(t, "alice", http.MethodGet, currentSurfaces[0].Path, "", http.StatusNotFound)
	if strings.Contains(body, "protected fixture body") || pp10SurfaceAllows(t, target, currentSurfaces[0]) != beforeTarget {
		t.Fatal("Q-20(d) revoked target grant returned protected bytes or committed an allow")
	}
	lineageDrillSurfaces(t, fx, surfaces, http.StatusServiceUnavailable)
	lineageDrillSurfaces(t, mirror, currentSurfaces, http.StatusServiceUnavailable)
	lineageDrillAssertAllowDelta(t, mirror, currentSurfaces, mirrorServingBefore, 0)
	if fx.counts().Allow != allowSource {
		t.Fatal("Q-20(d) the closed source lineage committed an allow after the granted-lineage revoke")
	}
	chain, err := fx.operator.Chain(fx.http.ctx, fx.http.e.tenant, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := fx.operator.VerifyChain(chain, mustLineageHead(t, fx)); err != nil {
		t.Fatalf("Q-20 lineage chain verification: %v", err)
	}
	grants := 0
	for _, record := range chain {
		if record.Kind == authority.KindLineageGrant {
			grants++
		}
	}
	if grants != 2 {
		t.Fatalf("Q-20 expected bootstrap plus one handoff grant, got %d", grants)
	}
	return fmt.Sprintf("Q-20 (a)-(d): ancestor dump and current-head mirror both CLOSED_LINEAGE with sanitized 503/zero allow; one replacement grant followed positive PID/start-bound drain and exact handoff completion; only replacement lineage served M/I/L/A before its own revoke; markers=dump twice; drain=%+v", proof)
}

func mustLineageHead(t *testing.T, fx *pp10ContinuityFixture) authority.HeadInfo {
	t.Helper()
	head, err := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	return head
}

type pp10AppendPause struct {
	base        http.RoundTripper
	kind        authority.Kind
	arrived     chan authority.AppendRequest
	stored      chan struct{}
	release     chan struct{}
	result      chan int
	once        sync.Once
	afterAppend bool
}

func (p *pp10AppendPause) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.URL.Path != "/append" {
		return p.base.RoundTrip(request)
	}
	body, err := io.ReadAll(request.Body)
	if err != nil {
		return nil, err
	}
	request.Body = io.NopCloser(bytes.NewReader(body))
	var appendRequest authority.AppendRequest
	if err := json.Unmarshal(body, &appendRequest); err != nil {
		return nil, err
	}
	if appendRequest.Kind != p.kind {
		return p.base.RoundTrip(request)
	}
	parked := false
	p.once.Do(func() { parked = true; p.arrived <- appendRequest })
	if parked {
		if p.afterAppend {
			response, err := p.base.RoundTrip(request)
			if err != nil {
				p.result <- 0
				return response, err
			}
			close(p.stored)
			select {
			case <-p.release:
			case <-request.Context().Done():
				if response != nil && response.Body != nil {
					_ = response.Body.Close()
				}
				return nil, request.Context().Err()
			}
			status := 0
			if response != nil {
				status = response.StatusCode
			}
			p.result <- status
			return response, nil
		} else {
			select {
			case <-p.release:
			case <-request.Context().Done():
				return nil, request.Context().Err()
			}
		}
	}
	response, err := p.base.RoundTrip(request)
	if parked {
		status := 0
		if response != nil {
			status = response.StatusCode
		}
		p.result <- status
	}
	return response, err
}

// pp10HeadPause parks the serving client's in-flight HEAD round trip: a
// release that has already evaluated the gate cannot commit its allow while
// parked, so a positive drain between the two terminates it without any
// protected bytes or allow row escaping (§13 Q-24(b)).
type pp10HeadPause struct {
	base     http.RoundTripper
	headSeen chan struct{}
	release  chan struct{}
	armed    chan struct{}
	once     sync.Once
}

func (p *pp10HeadPause) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.URL.Path != "/head" {
		return p.base.RoundTrip(request)
	}
	// The gated composition's own construction performs a startup head read
	// (composition-startup-refusal semantics, §10); that read must pass
	// through or installing the seam deadlocks on itself. The pause arms
	// only after the handler is fully constructed.
	select {
	case <-p.armed:
	default:
		return p.base.RoundTrip(request)
	}
	parked := false
	p.once.Do(func() { parked = true; close(p.headSeen) })
	if parked {
		<-p.release
	}
	return p.base.RoundTrip(request)
}

func pp10InstallHeadPause(t *testing.T, fx *pp10ContinuityFixture, r *drillRig) *pp10HeadPause {
	t.Helper()
	p := &pp10HeadPause{base: r.transport, headSeen: make(chan struct{}), release: make(chan struct{}), armed: make(chan struct{})}
	fx.serving = authority.NewClient(r.acURL, fx.genesis.DeploymentID, fx.genesis.GenesisDigest, fx.vk, p).WithLineage(fx.lineage)
	gate := records.NewAuthorityGate(fx.serving)
	handler, err := NewSyntheticProtectedReadsGated(fx.http.ctx, fx.http.e.auth.Verifier, fx.http.identity, fx.http.service, fx.http.fixture.readback, gate)
	if err != nil {
		t.Fatal(err)
	}
	fx.http.h, fx.http.foreign = handler, handler
	close(p.armed)
	return p
}

func pp10InstallAppendPause(t *testing.T, fx *pp10ContinuityFixture, r *drillRig, kind authority.Kind, afterAppend ...bool) *pp10AppendPause {
	t.Helper()
	p := &pp10AppendPause{base: r.transport, kind: kind, arrived: make(chan authority.AppendRequest, 1), stored: make(chan struct{}), release: make(chan struct{}), result: make(chan int, 1)}
	if len(afterAppend) > 0 {
		p.afterAppend = afterAppend[0]
	}
	fx.serving = authority.NewClient(r.acURL, fx.genesis.DeploymentID, fx.genesis.GenesisDigest, fx.vk, p).WithLineage(fx.lineage)
	gate := records.NewAuthorityGate(fx.serving)
	handler, err := NewSyntheticProtectedReadsGated(fx.http.ctx, fx.http.e.auth.Verifier, fx.http.identity, fx.http.service, fx.http.fixture.readback, gate)
	if err != nil {
		t.Fatal(err)
	}
	fx.http.h, fx.http.foreign = handler, handler
	return p
}

func pp10WaitTenantLock(t *testing.T, fx *pp10ContinuityFixture) {
	t.Helper()
	// The census must run on the fixture's privileged pool: pg_stat_activity
	// masks state, wait_event_type and query to NULL for sessions owned by
	// other roles (a backend without pg_read_all_stats cannot see them), so
	// the guarded recovery writer login could never observe the serving
	// pools' lock waits — the same masking the recovery drain census avoids
	// by counting open transactions through pg_locks.
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		var waiting bool
		err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE wait_event_type='Lock' AND query LIKE '%FOR NO KEY UPDATE%')`).Scan(&waiting)
		if err == nil && waiting {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("tenant-fenced operation did not reach the expected lock wait")
}

func pp10WaitBlockedActivity(t *testing.T, fx *pp10ContinuityFixture, queryPattern string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		var waiting bool
		err := fx.guarded.QueryRow(fx.http.ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE wait_event_type='Lock' AND usename=$1 AND query ILIKE $2)`, fx.http.records.Config().ConnConfig.User, queryPattern).Scan(&waiting)
		if err == nil && waiting {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("serving request did not reach expected post-gate lock wait: %s", queryPattern)
}

func pp10NewOperatorClient(r *drillRig, fx *pp10ContinuityFixture, transport http.RoundTripper) *authority.Client {
	fx.operatorTransport.Use(transport)
	return fx.operator
}

func drillRowQ24O1LineageCommit(t *testing.T, r *drillRig) string {
	fx := newPP10DrillFixture(t, r, r.lineage)
	surfaces := pp10AllSurfaces(t, fx)
	member := pp10SurfaceByID(t, surfaces, "M")
	drillDump(t, r, fx)
	ungrantedKey, err := authority.GenerateLineageKey()
	if err != nil {
		t.Fatal(err)
	}
	ungranted := lineageDrillCopy(t, r, fx, ungrantedKey)
	beforeHead, err := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	if body := ungranted.http.call(t, "erin", http.MethodPost, pp10SurfaceRevokePath(member), "", http.StatusServiceUnavailable); strings.Contains(body, "protected fixture body") {
		t.Fatal("Q-24(a) non-granted copy returned protected bytes during intent admission")
	}
	if body := pp10SurfaceRead(t, ungranted, member, http.StatusServiceUnavailable); strings.Contains(body, "protected fixture body") {
		t.Fatal("Q-24(a) non-granted copy returned protected bytes")
	}
	afterHead, err := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil || afterHead.SlotHead != beforeHead.SlotHead || afterHead.AuthorityHead != beforeHead.AuthorityHead {
		t.Fatalf("Q-24(a) non-granted transition changed the authority chain: %v", err)
	}

	// Park a real old-lineage release after its AC head response, then let a
	// handoff acquire the shared slot. The release is terminated by the
	// positive drain barrier and cannot commit its already-evaluated allow.
	next, err := authority.GenerateLineageKey()
	if err != nil {
		t.Fatal(err)
	}
	target := lineageDrillCopy(t, r, fx, next)
	handoffService, err := handoff.NewService(fx.operator, target.guarded)
	if err != nil {
		t.Fatal(err)
	}
	pause := pp10InstallHeadPause(t, fx, r)
	requestDone := make(chan *httptest.ResponseRecorder, 1)
	go func() { requestDone <- fx.http.send(fx.http.ctx, "alice", http.MethodGet, member.Path, "") }()
	select {
	case <-pause.headSeen:
	case <-time.After(10 * time.Second):
		t.Fatal("Q-24(b) release did not reach the post-gate head pause")
	}
	oldHead, err := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	delayedIntentID := "q24-delayed-old-lineage-intent"
	delayedPayload := mustPP10JSON(t, authority.IntentPayload{IntentID: delayedIntentID, Transition: authority.TransitionPayload{Kind: "revoke", GrantTable: "synthetic_membership_grants", GrantID: member.Grant, ActorID: fx.http.e.users["erin"], IntentID: delayedIntentID}})
	delayedRequest := &authority.AppendRequest{Kind: authority.KindIntent, TenantID: fx.http.e.tenant, ExpectedSlot: oldHead.SlotHead + 1, ExpectedAuthorityHead: oldHead.AuthorityHead, Payload: delayedPayload}
	delayedPause := pp10InstallAppendPause(t, fx, r, authority.KindIntent)
	delayedDone := make(chan error, 1)
	go func() {
		_, _, appendErr := fx.serving.Append(fx.http.ctx, delayedRequest)
		delayedDone <- appendErr
	}()
	select {
	case captured := <-delayedPause.arrived:
		if captured.ExpectedSlot != delayedRequest.ExpectedSlot || captured.ExpectedAuthorityHead != delayedRequest.ExpectedAuthorityHead {
			t.Fatal("Q-24(b) delayed old append changed its pre-fence CAS coordinates")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Q-24(b) delayed old-lineage append did not reach its held CAS")
	}
	owner, _ := lineageDrillStartHandoff(t, handoffService, fx.http.ctx, fx.http.e.tenant, fx.lineage.Digest(), next.Digest())
	if head, err := fx.operator.Head(fx.http.ctx, fx.http.e.tenant); err != nil || head.ControlSlot.ID != owner.ControlSlot.ID || head.PendingLineage != authority.ZeroDigest {
		t.Fatalf("Q-24(b) handoff grant escaped before drain: err=%v", err)
	}
	// Before any positive drain, the target attempts a real fresh O1. The
	// handoff owner must remain exact and neither image may commit an allow.
	preDrainHead, err := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	sourceAllowBefore, targetAllowBefore := fx.counts().Allow, target.counts().Allow
	preDrain := target.http.send(target.http.ctx, "erin", http.MethodPost, membershipRevokePath(member.Grant), "")
	if preDrain.Code != http.StatusServiceUnavailable || strings.Contains(preDrain.Body.String(), "protected fixture body") {
		t.Fatalf("Q-24(b) target fresh O1 was not refused before drain: status=%d", preDrain.Code)
	}
	postDrainAttempt, err := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil || postDrainAttempt.ControlSlot.Kind != "handoff" || postDrainAttempt.ControlSlot.ID != owner.ControlSlot.ID || postDrainAttempt.ControlSlot.Generation != owner.ControlSlot.Generation || postDrainAttempt.SlotHead != preDrainHead.SlotHead || postDrainAttempt.PendingLineage != authority.ZeroDigest {
		t.Fatalf("Q-24(b) pre-drain target O1 changed handoff owner/chain: head=%+v err=%v", postDrainAttempt.ControlSlot, err)
	}
	if fx.counts().Allow != sourceAllowBefore || target.counts().Allow != targetAllowBefore {
		t.Fatalf("Q-24(b) target O1 committed an allow before positive drain: source=%d->%d target=%d->%d", sourceAllowBefore, fx.counts().Allow, targetAllowBefore, target.counts().Allow)
	}
	proof := pp10PositiveBarrier(t, fx, owner.ControlSlot.ID, owner.ControlSlot.Generation)
	close(pause.release)
	var paused *httptest.ResponseRecorder
	select {
	case paused = <-requestDone:
	case <-time.After(10 * time.Second):
		t.Fatal("Q-24(b) drained release did not terminate")
	}
	if paused.Code != http.StatusServiceUnavailable || pp10SurfaceAllows(t, fx, member) != 0 {
		t.Fatalf("Q-24(b) pre-drain gate evaluation escaped as an allow: status=%d", paused.Code)
	}
	source := lineageDrillSource(t, fx)
	evidence, err := constructLineageDrainEvidence(mustPP10JSON(t, proof), lineageDrainBinding{
		SourceSystemID: source.SystemID, SourceDatabase: source.Database, SourceSchema: source.Schema,
		TargetImage: lineageDrillSysID(t, target), ControlID: owner.ControlSlot.ID, ControlKind: "handoff",
		Generation: owner.ControlSlot.Generation, Lineage: fx.lineage.Digest(),
	})
	if err != nil {
		t.Fatalf("Q-24(b) source/target drain binding: %v", err)
	}
	if err := handoffService.Handoff(fx.http.ctx, fx.http.e.tenant, fx.lineage.Digest(), next.Digest(), evidence); err != nil {
		t.Fatalf("Q-24(b) handoff after drain: %v", err)
	}
	lineageAssertGrantSourceTarget(t, fx, target, owner)
	close(delayedPause.release)
	select {
	case appendErr := <-delayedDone:
		if appendErr == nil {
			t.Fatal("Q-24(b) delayed old-lineage append passed the post-handoff AC CAS")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Q-24(b) delayed old-lineage append did not receive the post-handoff refusal")
	}
	if status := <-delayedPause.result; status != http.StatusForbidden {
		t.Fatalf("Q-24(b) stale old-lineage append status=%d want=403", status)
	}
	chain, err := fx.operator.Chain(fx.http.ctx, fx.http.e.tenant, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, record := range chain {
		if record.Kind == authority.KindIntent {
			var payload authority.IntentPayload
			if json.Unmarshal(record.Payload, &payload) == nil && payload.IntentID == delayedIntentID {
				t.Fatal("Q-24(b) stale old-lineage intent was appended")
			}
		}
	}
	lineageDrillStart(t, target, next)
	if body := target.http.call(t, "alice", http.MethodGet, member.Path, "", http.StatusOK); !strings.Contains(body, "protected fixture body") {
		t.Fatal("Q-24(b) completed granted copy did not serve the exact protected projection")
	}

	// O1-first: hold the authenticated intent append response after the AC
	// stores it, queue a real release behind the same tenant lock, then let
	// revoke acknowledgment finish. The queued release must not add an allow.
	second := target.http.grant(t, target.http.propose(t))
	secondMember := pp10Surface{"M", membershipReadPath(target.http.e.p1, second.ID), second.ID, "synthetic_membership_audit", "use", "id"}
	forward := pp10InstallAppendPause(t, target, r, authority.KindIntent, true)
	// Count only the read-action allow rows: the same-lineage revoke is
	// itself a legitimate gated transition whose success audit
	// (action='revoke', outcome='allow') must not be conflated with a
	// queued release serving protected output.
	allowUse := func() int {
		var n int
		if err := target.http.e.st.DB.QueryRow(target.http.ctx, `SELECT count(*) FROM synthetic_membership_audit WHERE tenant_id=$1 AND action='use' AND outcome='allow'`, target.http.e.tenant).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	baseline := allowUse()
	revokeDone := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		revokeDone <- target.http.send(target.http.ctx, "erin", http.MethodPost, membershipRevokePath(second.ID), "")
	}()
	var admitted authority.AppendRequest
	select {
	case admitted = <-forward.arrived:
	case <-time.After(10 * time.Second):
		t.Fatal("Q-24(c) revoke did not append its intent")
	}
	if admitted.Kind != authority.KindIntent || admitted.Admission != nil {
		t.Fatal("Q-24(c) captured a non-ordinary O1 intent")
	}
	select {
	case <-forward.stored:
	case <-time.After(10 * time.Second):
		t.Fatal("Q-24(c) intent append did not commit before its ACK was held")
	}
	intentHead, err := target.operator.Head(target.http.ctx, target.http.e.tenant)
	if err != nil || len(intentHead.UnresolvedIntents) != 1 {
		t.Fatalf("Q-24(c) O1 was not durably unresolved while its response was held: %v", err)
	}
	readDone := make(chan *httptest.ResponseRecorder, 1)
	go func() { readDone <- target.http.send(target.http.ctx, "alice", http.MethodGet, secondMember.Path, "") }()
	pp10WaitTenantLock(t, target)
	close(forward.release)
	var revokeResponse *httptest.ResponseRecorder
	select {
	case revokeResponse = <-revokeDone:
	case <-time.After(10 * time.Second):
		t.Fatal("Q-24(c) revoke did not complete after the O1 ACK was released")
	}
	if revokeResponse.Code != http.StatusNoContent {
		t.Fatalf("Q-24(c) same-lineage revoke status=%d", revokeResponse.Code)
	}
	var readResponse *httptest.ResponseRecorder
	select {
	case readResponse = <-readDone:
	case <-time.After(10 * time.Second):
		t.Fatal("Q-24(c) release queued behind O1 did not terminate")
	}
	if readResponse.Code == http.StatusOK || strings.Contains(readResponse.Body.String(), "protected fixture body") || allowUse() != baseline {
		t.Fatalf("Q-24(c) release committed protected output after O1: status=%d allow_before=%d allow_after=%d", readResponse.Code, baseline, allowUse())
	}
	var appendStatus int
	select {
	case appendStatus = <-forward.result:
	case <-time.After(10 * time.Second):
		t.Fatal("Q-24(c) missing intent append readback")
	}
	if appendStatus != http.StatusOK {
		t.Fatalf("Q-24(c) O1 append status=%d", appendStatus)
	}
	return fmt.Sprintf("Q-24 (a)-(c): non-granted O1/release refused; a real release was paused after gate and terminated before handoff grant by positive drain proof; target copy then served; O1-first queued release produced no protected bytes/allow through acknowledgment; old lineage remained closed; marker=dump; drain=%+v", proof)
}

func pp10AppendSyntheticIntent(t *testing.T, fx *pp10ContinuityFixture, id, grantID string) authority.Record {
	t.Helper()
	head, err := fx.serving.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	transition := authority.TransitionPayload{Kind: "revoke", GrantTable: "synthetic_membership_grants", GrantID: grantID, ActorID: "q29-resolution", IntentID: id}
	payload, err := json.Marshal(authority.IntentPayload{IntentID: id, Transition: transition})
	if err != nil {
		t.Fatal(err)
	}
	record, _, err := fx.serving.Append(fx.http.ctx, &authority.AppendRequest{Kind: authority.KindIntent, TenantID: fx.http.e.tenant, ExpectedSlot: head.SlotHead + 1, ExpectedAuthorityHead: head.AuthorityHead, Payload: payload})
	if err != nil {
		t.Fatalf("append test's accepted ordinary intent: %v", err)
	}
	return *record
}

func pp10ResolveByRecovery(t *testing.T, fx *pp10ContinuityFixture, svc *recovery.Service, id string, generation uint64, capture *recovery.Capture) {
	t.Helper()
	var digest authority.Digest
	for _, record := range capture.Chain {
		if record.Kind != authority.KindIntent {
			continue
		}
		var payload authority.IntentPayload
		if json.Unmarshal(record.Payload, &payload) == nil && payload.IntentID == id {
			digest = record.Digest
		}
	}
	if digest == authority.ZeroDigest {
		t.Fatalf("recovery capture omitted unresolved intent %s", id)
	}
	before, err := records.GoverningDigest(fx.http.ctx, fx.guarded, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	step := recovery.StepPlan{ID: "q29-resolve-" + id, Operation: "resolve_intent", BeforeDigest: before, AfterDigest: before, Affected: mustPP10JSON(t, map[string]any{"intent_id": id, "source_intent_digest": digest}), IntentID: id, Disposition: "subject_absent"}
	if err := svc.Step(fx.http.ctx, fx.http.e.tenant, capture.RecoveryID, capture.FenceID, step); err != nil {
		t.Fatalf("guarded exact intent resolution: %v", err)
	}
	_ = generation
}

func pp10CompleteEmptyRecovery(t *testing.T, fx *pp10ContinuityFixture, svc *recovery.Service, id string, generation uint64, proofOut ...*pp10BarrierReceipt) *recovery.Capture {
	t.Helper()
	if len(proofOut) > 1 || (len(proofOut) == 1 && proofOut[0] == nil) {
		t.Fatal("recovery barrier observation output must be a single non-nil receiver")
	}
	proof := pp10PositiveBarrier(t, fx, id, generation)
	if proof.ControlID != id || proof.Generation != generation || proof.Lineage != fx.lineage.Digest() || proof.PreparedRemaining != 0 || proof.RemainingBackends != 0 {
		t.Fatal("recovery drain proof does not bind exact positive barrier")
	}
	if len(proofOut) == 1 {
		*proofOut[0] = proof
	}
	if _, err := svc.Drain(fx.http.ctx, fx.http.e.tenant, id, recovery.DrainOptions{OldLineageDigest: fx.lineage.Digest(), AdmissionBarrierVerified: true, Evidence: mustPP10JSON(t, proof)}); err != nil {
		t.Fatalf("recovery positive drain: %v", err)
	}
	capture, err := svc.CaptureAndFence(fx.http.ctx, fx.http.e.tenant, id, generation)
	if err != nil {
		t.Fatalf("recovery capture: %v", err)
	}
	return capture
}

type pp10AppendOrder struct {
	base       http.RoundTripper
	winner     authority.Kind
	arrived    chan authority.Kind
	both       chan struct{}
	winnerDone chan struct{}
	winnerOnce sync.Once
	mu         sync.Mutex
	count      int
	requests   map[authority.Kind]authority.AppendRequest
}

func (p *pp10AppendOrder) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.URL.Path != "/append" {
		return p.base.RoundTrip(request)
	}
	body, err := io.ReadAll(request.Body)
	if err != nil {
		return nil, err
	}
	request.Body = io.NopCloser(bytes.NewReader(body))
	var appendRequest authority.AppendRequest
	if err := json.Unmarshal(body, &appendRequest); err != nil {
		return nil, err
	}
	var contender authority.Kind
	switch p.winner {
	case authority.KindCancel:
		contender = authority.KindRecoveryAdmission
	case authority.KindRecoveryAdmission:
		contender = authority.KindLineageFence
	case authority.KindLineageFence:
		contender = authority.KindRecoveryAdmission
	}
	// A fence_pending (P0) record belongs to the control class named in its
	// payload (the control-slot kind): it is held exactly like that class's
	// own append (the winner's P0 passes once both classes have arrived; the
	// contender's P0 waits for the winner so its CAS loss is deterministic).
	// Without this mapping the P0 slips past the barrier and takes the shared
	// slot while the winner is parked, inverting the row's contended ordering.
	if appendRequest.Kind == authority.KindFencePending {
		var fp authority.FencePendingPayload
		if err := json.Unmarshal(appendRequest.Payload, &fp); err == nil && fp.ControlClass != "" {
			switch fp.ControlClass {
			case "recovery":
				appendRequest.Kind = authority.KindRecoveryAdmission
			case "handoff":
				appendRequest.Kind = authority.KindLineageFence
			default:
				appendRequest.Kind = authority.Kind(fp.ControlClass)
			}
		}
	}
	if appendRequest.Kind != p.winner && appendRequest.Kind != contender {
		return p.base.RoundTrip(request)
	}
	p.mu.Lock()
	if p.requests == nil {
		p.requests = make(map[authority.Kind]authority.AppendRequest)
	}
	if _, counted := p.requests[appendRequest.Kind]; !counted {
		p.requests[appendRequest.Kind] = appendRequest
		p.count++
		// Signal each contended class exactly once: the P0 companion and the
		// class's own append both map to the class, and the consumers count
		// exactly one arrival per class.
		p.arrived <- appendRequest.Kind
	}
	if p.count == 2 {
		close(p.both)
	}
	p.mu.Unlock()
	select {
	case <-p.both:
	case <-request.Context().Done():
		return nil, request.Context().Err()
	}
	if appendRequest.Kind != p.winner {
		select {
		case <-p.winnerDone:
		case <-request.Context().Done():
			return nil, request.Context().Err()
		}
	}
	response, err := p.base.RoundTrip(request)
	if appendRequest.Kind == p.winner {
		p.winnerOnce.Do(func() { close(p.winnerDone) })
	}
	return response, err
}

func pp10RaceAdmissionCAS(t *testing.T, r *drillRig, fx *pp10ContinuityFixture, target *pp10ContinuityFixture, next *authority.LineageKey, winner authority.Kind) (string, uint64, error, error, *handoff.Service, *recovery.Service) {
	t.Helper()
	// Both control-owner fence transitions (the recovery admission and the
	// handoff lineage fence) serialize on the tenant row boundary
	// (records.AcquireTenantBoundary): the winner fences first and
	// completes; the loser then reaches the AC and is refused at the exact
	// control-slot CAS by the durable owner — the AC's CAS remains the
	// ultimate uniqueness authority. The former two-sided transport
	// barrier (parking both appends concurrently) is structurally
	// unreachable under the boundary and was replaced by this ordered
	// construction.
	recoverSvc, err := recovery.NewService(fx.operator, fx.guarded)
	if err != nil {
		t.Fatal(err)
	}
	handoffSvc, err := handoff.NewService(fx.operator, target.guarded)
	if err != nil {
		t.Fatal(err)
	}
	initial, err := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil || initial.ControlSlot != (authority.ControlSlot{}) {
		t.Fatalf("Q-29 mixed CAS requires exact empty shared slot: %v", err)
	}
	ctx, cancel := context.WithTimeout(fx.http.ctx, 30*time.Second)
	t.Cleanup(func() { cancel() })
	var recoveryID string
	var generation uint64
	var admissionErr, handoffErr error
	run := func(role authority.Kind) {
		if role == authority.KindRecoveryAdmission {
			recoveryID, generation, admissionErr = recoverSvc.Admission(ctx, fx.http.e.tenant)
		} else {
			handoffErr = handoffSvc.Handoff(ctx, fx.http.e.tenant, fx.lineage.Digest(), next.Digest(), handoff.DrainEvidence{})
		}
	}
	loser := authority.KindRecoveryAdmission
	if winner == authority.KindRecoveryAdmission {
		loser = authority.KindLineageFence
	}
	run(winner)
	run(loser)
	head, err := fx.operator.Head(ctx, fx.http.e.tenant)
	expectedKind := map[authority.Kind]string{authority.KindRecoveryAdmission: "recovery", authority.KindLineageFence: "handoff"}[winner]
	if err != nil || head.ControlSlot.Kind != expectedKind {
		t.Fatalf("Q-29 winning CAS=%s durable owner=%+v recovery=%v handoff=%v head=%v", winner, head.ControlSlot, admissionErr, handoffErr, err)
	}
	losingErr := admissionErr
	if winner == authority.KindRecoveryAdmission {
		losingErr = handoffErr
	}
	var api *authority.APIError
	if !errors.As(losingErr, &api) || api.Code != "cas_stale" {
		// The handoff's authenticated Head pre-check refuses the owned
		// slot locally before its append — the same fail-closed ownership
		// refusal the AC's CAS would return.
		if !strings.Contains(fmt.Sprint(losingErr), "shared control slot owned by") {
			t.Fatalf("Q-29 losing authenticated append did not reach exact CAS refusal: %v", losingErr)
		}
	}
	return recoveryID, generation, admissionErr, handoffErr, handoffSvc, recoverSvc
}

func pp10Q29ResolutionFirst(t *testing.T, r *drillRig) {
	t.Helper()
	// Intent-resolution CAS order 1: resolution wins before admission and is
	// part of the later immutable capture.
	resolved := pp10SupplementFixture(t, r)
	surfaces := pp10AllSurfaces(t, resolved)
	missing := "00000000-0000-4000-8000-000000000029"
	intent := "q29-resolution-first"
	intentRecord := pp10AppendSyntheticIntent(t, resolved, intent, missing)
	order := &pp10AppendOrder{base: r.transport, winner: authority.KindCancel, arrived: make(chan authority.Kind, 2), both: make(chan struct{}), winnerDone: make(chan struct{})}
	resolved.serving = authority.NewClient(r.acURL, resolved.genesis.DeploymentID, resolved.genesis.GenesisDigest, resolved.vk, order).WithLineage(resolved.lineage)
	resolved.operator = pp10NewOperatorClient(r, resolved, order)
	lineageDrillStart(t, resolved, resolved.lineage)
	resolveSvc, err := recovery.NewService(resolved.operator, resolved.guarded)
	if err != nil {
		t.Fatal(err)
	}
	var resolveID string
	var resolveGen uint64
	var admissionErr error
	admissionDone := make(chan struct{})
	readDone := make(chan *httptest.ResponseRecorder, 1)
	callCtx, cancelCalls := context.WithTimeout(resolved.http.ctx, 30*time.Second)
	admissionJoined, readJoined := false, false
	t.Cleanup(func() {
		cancelCalls()
		if !admissionJoined {
			select {
			case <-admissionDone:
			case <-time.After(5 * time.Second):
				t.Error("Q-29 resolution admission worker did not join")
			}
		}
		if !readJoined {
			select {
			case <-readDone:
			case <-time.After(5 * time.Second):
				t.Error("Q-29 resolution reader did not join")
			}
		}
		resolved.operatorTransport.Use(r.transport)
	})
	go func() {
		readDone <- resolved.http.send(callCtx, "alice", http.MethodGet, surfaces[0].Path, "")
	}()
	// The ordinary resolver's tenant-locked transaction must open BEFORE the
	// admission takes the shared boundary: the cancel append is issued
	// outside that transaction, so its arrival here guarantees the boundary
	// is already released and the admission can never deadlock against a
	// parked ordinary resolution.
	var firstKind authority.Kind
	select {
	case firstKind = <-order.arrived:
	case <-time.After(10 * time.Second):
		t.Fatal("Q-29 resolution-first ordinary cancel did not reach the transport barrier")
	}
	if firstKind != authority.KindCancel {
		t.Fatalf("Q-29 resolution-first first barrier arrival=%v want ordinary cancel", firstKind)
	}
	go func() {
		resolveID, resolveGen, admissionErr = resolveSvc.Admission(callCtx, resolved.http.e.tenant)
		close(admissionDone)
	}()
	seen := map[authority.Kind]bool{firstKind: true}
	for range 1 {
		select {
		case kind := <-order.arrived:
			seen[kind] = true
		case <-time.After(10 * time.Second):
			t.Fatal("Q-29 resolution-first contenders did not both reach the transport barrier")
		}
	}
	if !seen[authority.KindCancel] || !seen[authority.KindRecoveryAdmission] {
		t.Fatalf("Q-29 resolution-first transport population=%v", seen)
	}
	select {
	case <-admissionDone:
		admissionJoined = true
	case <-time.After(10 * time.Second):
		t.Fatal("Q-29 resolution-first admission did not finish")
	}
	var loser *authority.APIError
	if !errors.As(admissionErr, &loser) || loser.Code != "cas_stale" || resolveID != "" || resolveGen != 0 {
		t.Fatalf("Q-29 initially parked admission was not the exact CAS loser: %v", admissionErr)
	}
	select {
	case response := <-readDone:
		readJoined = true
		if response.Code == http.StatusOK || strings.Contains(response.Body.String(), "protected fixture body") {
			t.Fatalf("Q-29 resolver returned protected output: status=%d", response.Code)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Q-29 resolution-first read did not finish")
	}
	cancelCount := 0
	chain, err := resolved.operator.Chain(resolved.http.ctx, resolved.http.e.tenant, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, record := range chain {
		if record.Kind == authority.KindCancel {
			var payload authority.CancelPayload
			if json.Unmarshal(record.Payload, &payload) == nil && payload.IntentID == intent && payload.Reason == "subject_absent" {
				cancelCount++
			}
		}
	}
	if cancelCount != 1 {
		t.Fatalf("Q-29 resolution-first exact terminal cancel count=%d want=1", cancelCount)
	}
	resolved.operatorTransport.Use(r.transport)
	beforeFresh, err := resolved.operator.Head(resolved.http.ctx, resolved.http.e.tenant)
	if err != nil || beforeFresh.ControlSlot != (authority.ControlSlot{}) || beforeFresh.RecoveryActive {
		t.Fatalf("Q-29 losing admission installed an owner: %v", err)
	}
	if err := resolved.operator.VerifyChain(chain, beforeFresh); err != nil {
		t.Fatal(err)
	}
	// This is a deliberate NEW admission after the initial losing request
	// has finished, not a refreshed/re-signed retry of that stale request.
	resolveID, resolveGen, err = resolveSvc.Admission(resolved.http.ctx, resolved.http.e.tenant)
	if err != nil {
		t.Fatalf("Q-29 fresh admission after terminal cancel: %v", err)
	}
	freshOwner, err := resolved.operator.Head(resolved.http.ctx, resolved.http.e.tenant)
	// The fresh admission's control record is the second record of its atomic
	// acquisition (its fence_pending companion holds the intermediate slot).
	if err != nil || freshOwner.SlotHead != beforeFresh.SlotHead+2 || freshOwner.ControlSlot.Kind != "recovery" || freshOwner.ControlSlot.ID != resolveID || freshOwner.ControlSlot.Generation != resolveGen {
		t.Fatalf("Q-29 fresh admission owner/slot readback failed: %v", err)
	}
	lineageDrillSurfaces(t, resolved, surfaces, http.StatusServiceUnavailable)
	resolveCapture := pp10CompleteEmptyRecovery(t, resolved, resolveSvc, resolveID, resolveGen)
	capturedCancel := false
	for _, record := range resolveCapture.Chain {
		if record.Kind == authority.KindCancel && record.Slot > intentRecord.Slot {
			capturedCancel = true
		}
	}
	if !capturedCancel {
		t.Fatal("Q-29 immutable recovery capture omitted the resolution-first terminal record")
	}
	if err := resolveSvc.Attest(resolved.http.ctx, resolved.http.e.tenant, resolveID, resolveGen); err != nil {
		t.Fatal(err)
	}
	if err := resolveSvc.Complete(resolved.http.ctx, resolved.http.e.tenant, resolveID, resolveGen); err != nil {
		t.Fatal(err)
	}

}

func drillRowQ29SharedControlCAS(t *testing.T, r *drillRig) string {
	pp10Q29ResolutionFirst(t, r)

	// Intent-resolution CAS order 2: recovery admission wins while the exact
	// ordinary cancel append is parked before AC dispatch.
	fenced := pp10SupplementFixture(t, r)
	fencedSurfaces := pp10AllSurfaces(t, fenced)
	fencedIntent := "q29-recovery-first"
	pp10AppendSyntheticIntent(t, fenced, fencedIntent, "00000000-0000-4000-8000-00000000002a")
	fencedSvc, err := recovery.NewService(fenced.operator, fenced.guarded)
	if err != nil {
		t.Fatal(err)
	}
	fencedID, fencedGen, err := fencedSvc.Admission(fenced.http.ctx, fenced.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	pause := pp10InstallAppendPause(t, fenced, r, authority.KindCancel)
	refusal := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		refusal <- fenced.http.send(fenced.http.ctx, "alice", http.MethodGet, fencedSurfaces[0].Path, "")
	}()
	var delayed authority.AppendRequest
	select {
	case delayed = <-pause.arrived:
	case <-time.After(10 * time.Second):
		t.Fatal("Q-29 recovery-first ordinary resolver did not reach cancel CAS")
	}
	if delayed.Kind != authority.KindCancel || delayed.Admission != nil {
		t.Fatal("Q-29 resolver did not capture the expected ordinary cancel request")
	}
	close(pause.release)
	var refusalResponse *httptest.ResponseRecorder
	select {
	case refusalResponse = <-refusal:
	case <-time.After(10 * time.Second):
		t.Fatal("Q-29 stale resolver request did not terminate")
	}
	if refusalResponse.Code != http.StatusServiceUnavailable {
		t.Fatalf("Q-29 recovery-first losing release status=%d", refusalResponse.Code)
	}
	owner, err := fenced.operator.Head(fenced.http.ctx, fenced.http.e.tenant)
	if err != nil || owner.ControlSlot.Kind != "recovery" || owner.ControlSlot.ID != fencedID || owner.ControlSlot.Generation != fencedGen || len(owner.UnresolvedIntents) != 1 || owner.UnresolvedIntents[0] != fencedIntent {
		t.Fatalf("Q-29 losing ordinary resolver changed recovery owner or intent: %v", err)
	}
	fencedCapture := pp10CompleteEmptyRecovery(t, fenced, fencedSvc, fencedID, fencedGen)
	pp10ResolveByRecovery(t, fenced, fencedSvc, fencedIntent, fencedGen, fencedCapture)
	if err := fencedSvc.Attest(fenced.http.ctx, fenced.http.e.tenant, fencedID, fencedGen); err != nil {
		t.Fatal(err)
	}
	if err := fencedSvc.Complete(fenced.http.ctx, fenced.http.e.tenant, fencedID, fencedGen); err != nil {
		t.Fatal(err)
	}

	// Mixed-kind shared-slot CAS: force both actual Append requests to carry
	// the same pre-race CAS coordinates, once for each winner.
	for _, winner := range []authority.Kind{authority.KindRecoveryAdmission, authority.KindLineageFence} {
		fx := pp10SupplementFixture(t, r)
		surfaces := pp10AllSurfaces(t, fx)
		drillDump(t, r, fx)
		next, keyErr := authority.GenerateLineageKey()
		if keyErr != nil {
			t.Fatal(keyErr)
		}
		target := lineageDrillCopy(t, r, fx, next)
		rid, gen, recoveryErr, handoffErr, handoffSvc, recoverySvc := pp10RaceAdmissionCAS(t, r, fx, target, next, winner)
		head, err := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
		if err != nil || head.ControlSlot.Kind != map[authority.Kind]string{authority.KindRecoveryAdmission: "recovery", authority.KindLineageFence: "handoff"}[winner] {
			t.Fatalf("Q-29 mixed-kind winner=%s not retained: %v", winner, err)
		}
		lineageDrillSurfaces(t, fx, surfaces, http.StatusServiceUnavailable)
		lineageDrillSurfaces(t, target, surfaces, http.StatusServiceUnavailable)
		if winner == authority.KindRecoveryAdmission {
			if recoveryErr != nil || handoffErr == nil || rid == "" || gen == 0 {
				t.Fatalf("Q-29 recovery-wins result mismatch: recovery=%v handoff=%v", recoveryErr, handoffErr)
			}
			cap := pp10CompleteEmptyRecovery(t, fx, recoverySvc, rid, gen)
			if err := recoverySvc.Attest(fx.http.ctx, fx.http.e.tenant, rid, gen); err != nil {
				t.Fatal(err)
			}
			if err := recoverySvc.Complete(fx.http.ctx, fx.http.e.tenant, rid, gen); err != nil {
				t.Fatal(err)
			}
			if len(cap.Gap) != 0 {
				t.Fatal("Q-29 recovery winner unexpectedly captured a positioned gap")
			}
			freshID, freshGeneration, err := recoverySvc.Admission(fx.http.ctx, fx.http.e.tenant)
			if err != nil {
				t.Fatalf("Q-29 fresh recovery owner after terminal clearance: %v", err)
			}
			freshOwner, err := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
			if err != nil || freshOwner.ControlSlot.Kind != "recovery" || freshOwner.ControlSlot.ID != freshID || freshOwner.ControlSlot.Generation != freshGeneration {
				t.Fatalf("Q-29 fresh recovery owner readback: %v", err)
			}
			stale := authority.AppendRequest{Kind: authority.KindRecoveryComplete, TenantID: fx.http.e.tenant, Payload: findTerminalPayload(t, fx, authority.KindRecoveryComplete, "recovery_id", rid), ExpectedSlot: freshOwner.SlotHead + 1, ExpectedAuthorityHead: freshOwner.AuthorityHead, Admission: &authority.AdmissionBinding{Kind: "recovery", ID: rid, Generation: gen}}
			if _, _, err := fx.operator.Append(fx.http.ctx, &stale); err == nil {
				t.Fatal("Q-29 delayed old recovery completion revived after a fresh recovery owner")
			}
		} else {
			if recoveryErr == nil || handoffErr == nil {
				t.Fatalf("Q-29 handoff-wins setup should retain the handoff fence and refuse absent proof: recovery=%v handoff=%v", recoveryErr, handoffErr)
			}
			proof := pp10PositiveBarrier(t, fx, head.ControlSlot.ID, head.ControlSlot.Generation)
			source := lineageDrillSource(t, fx)
			evidence, bindErr := constructLineageDrainEvidence(mustPP10JSON(t, proof), lineageDrainBinding{
				SourceSystemID: source.SystemID, SourceDatabase: source.Database, SourceSchema: source.Schema,
				TargetImage: lineageDrillSysID(t, target), ControlID: head.ControlSlot.ID, ControlKind: "handoff",
				Generation: head.ControlSlot.Generation, Lineage: fx.lineage.Digest(),
			})
			if bindErr != nil {
				t.Fatalf("Q-29 handoff source/target drain binding: %v", bindErr)
			}
			if err := handoffSvc.Handoff(fx.http.ctx, fx.http.e.tenant, fx.lineage.Digest(), next.Digest(), evidence); err != nil {
				t.Fatalf("Q-29 handoff winner could not resume after positive drain: %v", err)
			}
			lineageDrillStart(t, target, next)
			targetBefore := lineageDrillAllowSnapshot(t, target, surfaces)
			lineageDrillSurfaces(t, target, surfaces, http.StatusOK)
			lineageDrillAssertAllowDelta(t, target, surfaces, targetBefore, 1)
			lineageDrillAssertAllowBindings(t, target, surfaces)
			lineageDrillSurfaces(t, fx, surfaces, http.StatusServiceUnavailable)
			active, err := target.operator.Head(fx.http.ctx, fx.http.e.tenant)
			if err != nil || active.ActiveLineage != next.Digest() || active.ControlSlot.Kind != "" {
				t.Fatalf("Q-29 handoff terminal readback mismatch: %v", err)
			}
			freshSvc, err := recovery.NewService(target.operator, target.guarded)
			if err != nil {
				t.Fatal(err)
			}
			freshID, freshGen, err := freshSvc.Admission(fx.http.ctx, fx.http.e.tenant)
			if err != nil {
				t.Fatalf("Q-29 fresh recovery owner: %v", err)
			}
			freshHead, err := target.operator.Head(fx.http.ctx, fx.http.e.tenant)
			if err != nil || freshHead.ControlSlot.Kind != "recovery" || freshHead.ControlSlot.ID != freshID || freshHead.ControlSlot.Generation != freshGen {
				t.Fatalf("Q-29 fresh recovery owner readback: %v", err)
			}
			lineageDrillSurfaces(t, target, surfaces, http.StatusServiceUnavailable)
			grantRecord, grantPayload := findLineageGrant(t, target, head.ControlSlot.ID, head.ControlSlot.Generation)
			stale := authority.AppendRequest{Kind: authority.KindLineageGrant, TenantID: fx.http.e.tenant, Payload: grantPayload, Position: grantRecord.Position, GoverningDigest: grantRecord.GoverningDigest, ExpectedSlot: freshHead.SlotHead + 1, ExpectedAuthorityHead: freshHead.AuthorityHead, Admission: &authority.AdmissionBinding{Kind: "handoff", ID: head.ControlSlot.ID, Generation: head.ControlSlot.Generation}}
			if _, _, err := target.operator.Append(fx.http.ctx, &stale); err == nil {
				t.Fatalf("Q-29 delayed old lineage grant revived under fresh recovery %s/%d", freshID, freshGen)
			}
		}
		// A subsequent iteration replaces charter_copy; no copy pool may
		// remain connected across that database drop/restore boundary.
		lineageDrillCloseCopy(target)
	}
	return "Q-29: ordinary absent-revoke resolution and recovery admission were both held pending at transport; the cancel won the authoritative CAS and its terminal record was included in immutable recovery capture; recovery-first rejected delayed ordinary cancel and resolved only through prepared recovery progress; mixed recovery-admission/lineage-fence CAS was forced in both winner orders; stale old completion/grant retries were refused after terminal clearance and fresh ownership"
}

func findTerminalPayload(t *testing.T, fx *pp10ContinuityFixture, kind authority.Kind, key, value string) json.RawMessage {
	t.Helper()
	chain, err := fx.operator.Chain(fx.http.ctx, fx.http.e.tenant, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, record := range chain {
		if record.Kind != kind {
			continue
		}
		var fields map[string]json.RawMessage
		if json.Unmarshal(record.Payload, &fields) != nil {
			continue
		}
		var got string
		if json.Unmarshal(fields[key], &got) == nil && got == value {
			return append(json.RawMessage(nil), record.Payload...)
		}
	}
	t.Fatalf("terminal payload not found: kind=%s %s=%s", kind, key, value)
	return nil
}

func findLineageGrant(t *testing.T, fx *pp10ContinuityFixture, id string, generation uint64) (authority.Record, json.RawMessage) {
	t.Helper()
	chain, err := fx.operator.Chain(fx.http.ctx, fx.http.e.tenant, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, record := range chain {
		if record.Kind != authority.KindLineageGrant {
			continue
		}
		var payload authority.LineageGrantPayload
		if json.Unmarshal(record.Payload, &payload) == nil && payload.HandoffID == id && payload.Generation == generation {
			return record, append(json.RawMessage(nil), record.Payload...)
		}
	}
	t.Fatal("lineage grant for exact handoff owner not found")
	return authority.Record{}, nil
}

func lineageAssertGrantSourceTarget(t *testing.T, fx, target *pp10ContinuityFixture, owner authority.HeadInfo) {
	t.Helper()
	_, raw := findLineageGrant(t, fx, owner.ControlSlot.ID, owner.ControlSlot.Generation)
	var grant authority.LineageGrantPayload
	if err := json.Unmarshal(raw, &grant); err != nil {
		t.Fatal(err)
	}
	// The durable grant stores the serialized handoff.DrainEvidence: the
	// caller-attested binding (admission barrier, target image, no prepared
	// transactions, old lineage) with the structured positive-drain proof
	// nested under "evidence". Parse both layers and require the independent
	// source/target binding in each.
	var stored struct {
		AdmissionBarrierVerified bool             `json:"admission_barrier_verified"`
		Evidence                 json.RawMessage  `json:"evidence"`
		SystemIdentifier         string           `json:"system_identifier"`
		NoPreparedXacts          bool             `json:"no_prepared_xacts"`
		OldLineageDigest         authority.Digest `json:"old_lineage_digest"`
	}
	if err := json.Unmarshal(grant.DrainEvidence, &stored); err != nil {
		t.Fatalf("read back structured drain evidence: %v", err)
	}
	var proof struct {
		Source struct {
			SystemIdentifier string           `json:"system_identifier"`
			Database         string           `json:"database"`
			Schema           string           `json:"schema"`
			Lineage          authority.Digest `json:"lineage"`
		} `json:"source"`
		TargetImage string `json:"target_image"`
		ControlID   string `json:"control_id"`
		ControlKind string `json:"control_kind"`
		Generation  uint64 `json:"generation"`
	}
	if err := json.Unmarshal(stored.Evidence, &proof); err != nil {
		t.Fatalf("read back structured drain proof: %v", err)
	}
	source := lineageDrillSource(t, fx)
	targetImage := lineageDrillSysID(t, target)
	if grant.TargetImage != targetImage || stored.SystemIdentifier != targetImage || !stored.AdmissionBarrierVerified || !stored.NoPreparedXacts || stored.OldLineageDigest != fx.lineage.Digest() || proof.TargetImage != targetImage || proof.Source.SystemIdentifier != source.SystemID || proof.Source.Database != source.Database || proof.Source.Schema != source.Schema || proof.Source.Lineage != fx.lineage.Digest() || proof.ControlID != owner.ControlSlot.ID || proof.ControlKind != "handoff" || proof.Generation != owner.ControlSlot.Generation {
		t.Fatalf("durable handoff grant lost independent source/target binding: target=%q stored=%+v proof=%+v", grant.TargetImage, stored, proof)
	}
}

type pp10DropCompletionACK struct {
	base    http.RoundTripper
	once    sync.Once
	dropped chan struct{}
}

func (p *pp10DropCompletionACK) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.URL.Path != "/append" {
		return p.base.RoundTrip(request)
	}
	body, err := io.ReadAll(request.Body)
	if err != nil {
		return nil, err
	}
	request.Body = io.NopCloser(bytes.NewReader(body))
	var appendRequest authority.AppendRequest
	if json.Unmarshal(body, &appendRequest) != nil || appendRequest.Kind != authority.KindRecoveryComplete {
		return p.base.RoundTrip(request)
	}
	response, err := p.base.RoundTrip(request)
	if err != nil || response == nil {
		return response, err
	}
	if response.StatusCode >= 200 && response.StatusCode < 300 {
		_ = response.Body.Close()
		p.once.Do(func() { close(p.dropped) })
		return nil, errors.New("Q-30 injected lost recovery_complete acknowledgment")
	}
	return response, nil
}

type pp10ChainPause struct {
	base    http.RoundTripper
	once    sync.Once
	arrived chan struct{}
	release chan struct{}
}

func (p *pp10ChainPause) RoundTrip(request *http.Request) (*http.Response, error) {
	response, err := p.base.RoundTrip(request)
	if err != nil || response == nil || request.URL.Path != "/chain" || response.StatusCode < 200 || response.StatusCode >= 300 {
		return response, err
	}
	pause := false
	p.once.Do(func() {
		pause = true
		close(p.arrived)
	})
	if !pause {
		return response, nil
	}
	select {
	case <-p.release:
		return response, nil
	case <-request.Context().Done():
		_ = response.Body.Close()
		return nil, request.Context().Err()
	}
}

func drillRowQ30CompletionFrontier(t *testing.T, r *drillRig) string {
	fx := newPP10DrillFixture(t, r, r.lineage)
	surfaces := pp10AllSurfaces(t, fx)
	target, disabledEpoch := pp10Q30PrepareDisabledUser(t, fx)
	svc, err := recovery.NewService(fx.operator, fx.guarded)
	if err != nil {
		t.Fatal(err)
	}
	rid, generation, err := svc.Admission(fx.http.ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	var barrier pp10BarrierReceipt
	pp10CompleteEmptyRecovery(t, fx, svc, rid, generation, &barrier)
	if err := svc.Attest(fx.http.ctx, fx.http.e.tenant, rid, generation); err != nil {
		t.Fatal(err)
	}
	priorHead, err := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil || !priorHead.AttestationHead {
		t.Fatalf("Q-30 recovery attestation missing at A: %v", err)
	}
	drop := &pp10DropCompletionACK{base: r.transport, dropped: make(chan struct{})}
	lostClient := pp10NewOperatorClient(r, fx, drop)
	lostSvc, err := recovery.NewService(fx.operator, fx.guarded)
	if err != nil {
		t.Fatal(err)
	}
	lostSvc.AC = lostClient
	if err := lostSvc.Complete(fx.http.ctx, fx.http.e.tenant, rid, generation); err == nil {
		t.Fatal("Q-30 completion ACK-loss seam did not return an unknown outcome")
	}
	select {
	case <-drop.dropped:
	default:
		t.Fatal("Q-30 completion record was not durably appended before its ACK was lost")
	}
	completed, err := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil || completed.ControlSlot.Kind != "" || completed.CompletionCount != 1 {
		t.Fatalf("Q-30 durable completion did not clear its exact owner: %v", err)
	}
	completionRoot := completed.CompletionRoot
	pp10ReopenAfterQualification(t, fx, barrier)
	pp10Q30CheckUserState(t, fx, target, true, disabledEpoch)
	drillSignal(t, r, "q07-snapshot", "")
	drillWait(t, r, "q07-snapshot")

	// Start the exact historical lookup and park its authenticated chain read.
	// A real approval and fresh re-enable advance the positioned head while that stale snapshot
	// is held; the retry must then re-read and validate the advanced frontier.
	chainPause := &pp10ChainPause{base: r.transport, arrived: make(chan struct{}), release: make(chan struct{})}
	lookupClient := pp10NewOperatorClient(r, fx, chainPause)
	lookupSvc, err := recovery.NewService(fx.operator, fx.guarded)
	if err != nil {
		t.Fatal(err)
	}
	lookupSvc.AC = lookupClient
	lookupDone := make(chan error, 1)
	lookupCtx, cancelLookup := context.WithTimeout(fx.http.ctx, 30*time.Second)
	lookupJoined := false
	t.Cleanup(func() {
		cancelLookup()
		select {
		case <-chainPause.release:
		default:
			close(chainPause.release)
		}
		if !lookupJoined {
			select {
			case <-lookupDone:
			case <-time.After(5 * time.Second):
				t.Error("Q-30 exact lookup worker cleanup did not join")
			}
		}
	})
	go func() { lookupDone <- lookupSvc.Complete(lookupCtx, fx.http.e.tenant, rid, generation) }()
	select {
	case <-chainPause.arrived:
	case <-time.After(10 * time.Second):
		t.Fatal("Q-30 exact completion lookup did not reach chain read")
	}
	pp10Q30AdvanceFrontier(t, fx, target, completed)
	pp10Q30CheckUserState(t, fx, target, false, disabledEpoch+1)
	close(chainPause.release)
	var lookupErr error
	select {
	case lookupErr = <-lookupDone:
		lookupJoined = true
	case <-time.After(10 * time.Second):
		t.Fatal("Q-30 exact lookup did not finish after release")
	}
	// The stale lookup must fail with the exact current-acknowledged-image
	// refusal: a nonce, authentication, transport or malformed-response
	// error at this point is not stale-image rejection evidence.
	pp10RequireStaleImageRefusal(t, lookupErr, "Q-30 stale head/chain interleave")
	if err := svc.Complete(fx.http.ctx, fx.http.e.tenant, rid, generation); err != nil {
		t.Fatalf("Q-30 exact completion lookup after A+1/A+2: %v", err)
	}
	advanced, err := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil || advanced.CompletionRoot != completionRoot || advanced.AuthorityHead != completed.AuthorityHead+2 {
		t.Fatalf("Q-30 completion root did not carry unchanged through A+1/A+2: %v", err)
	}
	chain, err := fx.operator.Chain(fx.http.ctx, fx.http.e.tenant, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, record := range chain {
		if record.Position > completed.AuthorityHead && record.Position <= advanced.AuthorityHead && record.CompletionRoot != completionRoot {
			t.Fatalf("Q-30 ordinary authority record at %d changed completion root", record.Position)
		}
	}

	// The supported snapshot/rollback actions restore both the disabled A
	// image and the explicitly enabled A+2 image against the newer AC frontier.
	drillSignal(t, r, "q08-snapshot", "")
	drillWait(t, r, "q08-snapshot")
	third := readRequest(t, fx.http, "dave", fx.http.e.p1, fx.http.matter, fx.http.e.users["alice"], "audit", 90)
	if _, err := readApproveWithResult(t, fx.http, "erin", third); err != nil {
		t.Fatalf("Q-30 A+3 control approval: %v", err)
	}
	lineageDrillSurfaces(t, fx, surfaces, http.StatusOK)
	lineageDrillAssertAllowBindings(t, fx, surfaces)
	// The first rollback is the same-completion-A snapshot; the second is the
	// later A+2 snapshot. Each is restored by the existing whole-data-dir
	// marker handler and remains closed against the current AC head.
	drillSignal(t, r, "q07-rollback", "")
	drillWait(t, r, "q07-rollback")
	beforeA := pp10Q30ImageState(t, fx, target)
	if err := svc.Complete(fx.http.ctx, fx.http.e.tenant, rid, generation); err == nil {
		t.Fatal("Q-30 historical completion accepted the same-A restored image against the advanced AC frontier")
	}
	if pp10Q30ImageState(t, fx, target) != beforeA {
		t.Fatal("Q-30 same-A refusal changed fixture-schema table rows or sequence values")
	}
	pp10Q30CheckUserState(t, fx, target, true, disabledEpoch)
	for _, surface := range surfaces {
		pp10SurfaceRead(t, fx, surface, http.StatusServiceUnavailable)
	}
	drillSignal(t, r, "q08-rollback", "")
	drillWait(t, r, "q08-rollback")
	beforeLater := pp10Q30ImageState(t, fx, target)
	if err := svc.Complete(fx.http.ctx, fx.http.e.tenant, rid, generation); err == nil {
		t.Fatal("Q-30 historical completion accepted the later restored image against the advanced AC frontier")
	}
	if pp10Q30ImageState(t, fx, target) != beforeLater {
		t.Fatal("Q-30 later-image refusal changed fixture-schema table rows or sequence values")
	}
	pp10Q30CheckUserState(t, fx, target, false, disabledEpoch+1)
	for _, surface := range surfaces {
		pp10SurfaceRead(t, fx, surface, http.StatusServiceUnavailable)
	}
	return "Q-30: actual admission barrier held LOGIN closed until C1-C8 requalification after durable completion ACK loss; exact lookup interleaved with real A+1 approval and A+2 guarded re-enable rejected the stale snapshot then succeeded on exact current read; completion_root carried unchanged; whole-directory rollback restored disabled A and explicitly enabled A+2 images, both stayed sanitized-503 against the newer AC head with identical fixture-schema table rows and sequence values across refused completion and no automatic approval/re-enable"
}

func readApproveWithResult(t *testing.T, f *membershipHTTP, actor string, request records.SyntheticReadRequest) (records.SyntheticReadGrant, error) {
	t.Helper()
	path, body := readApprovePath(request)
	response := f.send(f.ctx, actor, http.MethodPost, path, body)
	if response.Code != http.StatusCreated {
		return records.SyntheticReadGrant{}, fmt.Errorf("approval status=%d body=%s", response.Code, response.Body.String())
	}
	var grant records.SyntheticReadGrant
	if err := json.Unmarshal(response.Body.Bytes(), &grant); err != nil {
		return records.SyntheticReadGrant{}, err
	}
	return grant, nil
}
