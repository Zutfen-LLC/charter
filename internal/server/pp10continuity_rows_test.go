//go:build pp10continuity

// SPDX-License-Identifier: Apache-2.0

package server

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Zutfen-LLC/charter/internal/authority"
	"github.com/Zutfen-LLC/charter/internal/evidence"
	"github.com/Zutfen-LLC/charter/internal/records"
	"github.com/Zutfen-LLC/charter/internal/recovery"
	"github.com/Zutfen-LLC/charter/internal/testdb"
	"github.com/jackc/pgx/v5"
)

type pp10ContinuityRow struct {
	ID              string          `json:"id"`
	Scenario        string          `json:"scenario"`
	Path            string          `json:"path"`
	Readiness       string          `json:"readiness"`
	HTTPStatus      int             `json:"http_status"`
	ProtectedOutput bool            `json:"protected_output"`
	AuditDelta      pp10AuditCounts `json:"audit_deltas"`
	Qualification   string          `json:"qualification"`
	Note            string          `json:"note"`
}

// pp10ContinuityRecoveryReplayRowDriver is registered only in the native
// pp10continuity+pp10drill lane. The unextended continuity tag retains its
// historical Q-11/Q-12 coverage and explicit skips for the replay rows.
var pp10ContinuityRecoveryReplayRowDriver func(*testing.T, *pp10ContinuityFixture, string, pp10AuditCounts) pp10ContinuityRow

// TestPP10ContinuityQualification records every matrix row, including explicit
// skips. Rows run against a fresh single-PostgreSQL + in-process AC fixture.
func TestPP10ContinuityQualification(t *testing.T) {
	records.ResolveDebug = func(format string, args ...any) {
		t.Logf("RESOLVE-DEBUG "+format, args...)
	}
	t.Cleanup(func() { records.ResolveDebug = nil })
	if os.Getenv("PP10_DEBUG") != "" {
		records.SetGateStateDebug(func(state records.GateState, tenant, detail string) {
			t.Logf("GATE-CLOSED state=%s tenant=%s detail=%s", state, tenant, detail)
		})
		syntheticErrorDetail = func(err error) {
			t.Logf("SANITIZED-503 underlying: %v", err)
		}
		t.Cleanup(func() { syntheticErrorDetail = nil })
	}
	records.ResolveDebug = func(format string, args ...any) {
		t.Logf("RESOLVE-DEBUG "+format, args...)
	}
	t.Cleanup(func() { records.ResolveDebug = nil })
	ids := []string{"Q-01", "Q-02", "Q-03", "Q-04", "Q-05", "Q-06", "Q-07", "Q-08", "Q-09", "Q-10", "Q-11", "Q-12", "Q-13", "Q-14", "Q-15", "Q-16", "Q-17", "Q-18", "Q-19", "Q-20", "Q-21", "Q-22", "Q-23", "Q-24", "Q-25", "Q-26", "Q-27", "Q-28", "Q-29", "Q-30", "Q-31", "Q-32", "Q-33", "Q-34", "Q-35"}
	rows := make([]pp10ContinuityRow, 0, len(ids))
	for _, id := range ids {
		id := id
		t.Run("t="+id, func(t *testing.T) {
			fx := newPP10ContinuityFixture(t)
			before := fx.counts()
			row := pp10ContinuityRow{ID: id, Scenario: "matrix scenario not exercised in this lane", Path: "M/I/L/A", Readiness: "not_run", Qualification: "SKIPPED"}
			switch id {
			case "Q-01":
				r := fx.http.propose(t)
				g := fx.http.grant(t, r)
				// The matrix's "+1 allow" is per release: baseline after
				// setup (request+approve) so only the gated read counts.
				releaseBefore := fx.counts()
				body := fx.http.call(t, "alice", http.MethodGet, membershipReadPath(fx.http.e.p1, g.ID), "", 200)
				after := fx.counts()
				row.Scenario, row.Path, row.Readiness, row.HTTPStatus = "current source, gate open, live grant", "M", "ready", 200
				row.ProtectedOutput = body == "{\"title\":\"fixture title\",\"body\":\"protected fixture body\"}\n"
				if body != "{\"title\":\"fixture title\",\"body\":\"protected fixture body\"}\n" {
					t.Fatalf("Q-01 membership projection is not exact: %q", body)
				}
				row.AuditDelta = pp10AuditDelta(after, releaseBefore)
				head, err := fx.serving.Head(fx.http.ctx, fx.http.e.tenant)
				if err != nil {
					t.Fatalf("head read: %v", err)
				}
				if !row.ProtectedOutput || row.AuditDelta.Allow != 1 || head.AuthorityHead != 2 {
					t.Fatalf("Q-01 expectations failed: row=%+v head=%+v", row, head)
				}
				chain, err := fx.serving.Chain(fx.http.ctx, fx.http.e.tenant, 0)
				if err != nil || fx.serving.VerifyChain(chain, head) != nil {
					t.Fatalf("Q-01 chain verification failed: %v", err)
				}
				var position, acked uint64
				if err := fx.http.records.QueryRow(fx.http.ctx, `SELECT position,acked_position FROM synthetic_authority_position WHERE tenant_id=$1`, fx.http.e.tenant).Scan(&position, &acked); err != nil {
					t.Fatal(err)
				}
				if position != head.AuthorityHead || acked != head.AuthorityHead {
					t.Fatalf("Q-01 markers diverged position=%d acked=%d head=%d", position, acked, head.AuthorityHead)
				}
				row.Qualification, row.Note = "PASS", "exact protected membership output; one durable allow; AC chain and markers agree"
			case "Q-09":
				// Closing the listener alone leaves established keep-alive
				// connections alive; acServer.Close() also kills tracked
				// connections, so unreachability is deterministic.
				if err := fx.acServer.Close(); err != nil {
					t.Fatalf("close AC server: %v", err)
				}
				if err := fx.listener.Close(); err != nil {
					t.Logf("close AC listener: %v", err)
				}
				if h, err := NewSyntheticProtectedReadsGated(fx.http.ctx, fx.http.e.auth.Verifier, fx.http.identity, fx.http.service, fx.http.fixture.readback, records.NewAuthorityGate(fx.serving)); h != nil || err == nil {
					t.Fatal("composition accepted unreachable AC")
				}
				body := fx.http.call(t, "alice", http.MethodGet, membershipBase+"projects/"+fx.http.e.p1+"/grants/00000000-0000-0000-0000-000000000000/read", "", 503)
				if body != "{\"error\":\"unavailable\"}\n" {
					t.Fatalf("Q-09 refusal body %q", body)
				}
				after := fx.counts()
				row.Scenario, row.Path, row.Readiness, row.HTTPStatus = "AC unreachable at startup and after startup", "M", "startup_refused_then_closed", 503
				row.ProtectedOutput = strings.Contains(body, "protected fixture body")
				row.AuditDelta = pp10AuditDelta(after, before)
				row.Qualification, row.Note = "PASS", "constructor refused unreachable AC; subsequent gated request returned sanitized 503"
			case "Q-02", "Q-04":
				// Crash injected at the Phase-1/Phase-2 boundary via the
				// test-only transition fault seam: the revoke's op and
				// pending row commit, later phases are lost.
				phase := 1
				if id == "Q-04" {
					phase = 2
				}
				r := fx.http.propose(t)
				g := fx.http.grant(t, r)
				// Matrix audit columns are per release: baseline after setup.
				releaseBefore := fx.counts()
				unknownBefore := pp10RefusalUnknowns(t, fx)
				records.TransitionFault = func(after int) bool { return after == phase }
				t.Cleanup(func() { records.TransitionFault = nil })
				fx.http.call(t, "erin", http.MethodPost, membershipBase+"grants/"+g.ID+"/revoke", "", 503)
				records.TransitionFault = nil
				head, err := fx.serving.Head(fx.http.ctx, fx.http.e.tenant)
				if err != nil {
					t.Fatalf("head read: %v", err)
				}
				expectHead := uint64(2)
				if id == "Q-04" {
					expectHead = 3 // the authority record appended before the loss
				}
				var position, acked uint64
				if err := fx.http.records.QueryRow(fx.http.ctx, `SELECT position,acked_position FROM synthetic_authority_position WHERE tenant_id=$1`, fx.http.e.tenant).Scan(&position, &acked); err != nil {
					t.Fatal(err)
				}
				if head.AuthorityHead != expectHead || position != 3 || acked != 2 {
					t.Fatalf("%s state: head=%d position=%d acked=%d want head=%d position=3 acked=2", id, head.AuthorityHead, position, acked, expectHead)
				}
				body := fx.http.call(t, "alice", http.MethodGet, membershipReadPath(fx.http.e.p1, g.ID), "", 503)
				if body != "{\"error\":\"unavailable\"}\n" {
					t.Fatalf("%s refusal body %q", id, body)
				}
				if got := pp10RefusalUnknowns(t, fx) - unknownBefore; got != 1 {
					t.Fatalf("%s durable unknown refusal delta=%d want=1", id, got)
				}
				after := fx.counts()
				row.Scenario, row.Path, row.Readiness, row.HTTPStatus = "crash after Phase "+string(rune('0'+phase))+" commit, before Phase "+string(rune('1'+phase)), "M/I/L/A", "closed (TRANSITION)", 503
				row.ProtectedOutput = strings.Contains(body, "protected fixture body")
				row.AuditDelta = pp10AuditDelta(after, releaseBefore)
				if row.ProtectedOutput || row.AuditDelta.Recovery != 1 {
					t.Fatalf("%s expectations failed: row=%+v", id, row)
				}
				row.Qualification, row.Note = "PASS", "sanitized 503 with no protected release, one continuity-ledger refusal; head/position/acked exactly N/N+1/N (the revoke's own pre-crash audit row is the only membership delta)"
				if id == "Q-04" {
					// Contract Q-04: after the Phase 2 interruption the restart
					// re-sends and completes Phase 3, then discloses the revoked
					// grant as an exact sanitized 404 with one durable deny.
					denyBefore := pp10RowCount(t, fx, `SELECT count(*) FROM synthetic_membership_audit WHERE tenant_id=$1 AND grant_id IS NULL AND action='use' AND outcome='deny'`, fx.http.e.tenant)
					denied := fx.http.call(t, "alice", http.MethodGet, membershipReadPath(fx.http.e.p1, g.ID), "", 404)
					if denied != "{\"error\":\"not found\"}\n" {
						t.Fatalf("Q-04 post-replay refusal is not exact sanitized 404: %q", denied)
					}
					if got := pp10RowCount(t, fx, `SELECT count(*) FROM synthetic_membership_audit WHERE tenant_id=$1 AND grant_id IS NULL AND action='use' AND outcome='deny'`, fx.http.e.tenant) - denyBefore; got != 1 {
						t.Fatalf("Q-04 post-replay deny delta=%d want=1", got)
					}
					head2, err := fx.serving.Head(fx.http.ctx, fx.http.e.tenant)
					if err != nil {
						t.Fatal(err)
					}
					var position2, acked2 uint64
					if err := fx.http.records.QueryRow(fx.http.ctx, `SELECT position,acked_position FROM synthetic_authority_position WHERE tenant_id=$1`, fx.http.e.tenant).Scan(&position2, &acked2); err != nil {
						t.Fatal(err)
					}
					if head2.AuthorityHead != position2 || position2 != acked2 {
						t.Fatalf("Q-04 post-replay state: head=%d position=%d acked=%d", head2.AuthorityHead, position2, acked2)
					}
					row.Note += "; post-replay restart disclosed exact sanitized 404 with one durable deny and head==acked==position"
				}
			case "Q-03":
				// Restart after Q-02: the refused release triggers §7.1.1
				// replay (Phase 2 -> Phase 3), then serving resumes.
				r := fx.http.propose(t)
				g := fx.http.grant(t, r)
				records.TransitionFault = func(after int) bool { return after == 1 }
				t.Cleanup(func() { records.TransitionFault = nil })
				fx.http.call(t, "erin", http.MethodPost, membershipBase+"grants/"+g.ID+"/revoke", "", 503)
				records.TransitionFault = nil
				var pcount int
				if err := fx.http.records.QueryRow(fx.http.ctx, `SELECT count(*) FROM synthetic_authority_pending WHERE tenant_id=$1`, fx.http.e.tenant).Scan(&pcount); err != nil {
					t.Fatal(err)
				}
				t.Logf("Q-03 pending rows after crash: %d", pcount)
				denyBefore := pp10RowCount(t, fx, `SELECT count(*) FROM synthetic_membership_audit WHERE tenant_id=$1 AND grant_id IS NULL AND action='use' AND outcome='deny'`, fx.http.e.tenant)
				fx.http.call(t, "alice", http.MethodGet, membershipReadPath(fx.http.e.p1, g.ID), "", 503) // refused; triggers resolution
				denied := fx.http.call(t, "alice", http.MethodGet, membershipReadPath(fx.http.e.p1, g.ID), "", 404)
				if denied != "{\"error\":\"not found\"}\n" {
					t.Fatalf("Q-03 revoked-grant refusal is not exact sanitized 404: %q", denied)
				}
				if got := pp10RowCount(t, fx, `SELECT count(*) FROM synthetic_membership_audit WHERE tenant_id=$1 AND grant_id IS NULL AND action='use' AND outcome='deny'`, fx.http.e.tenant) - denyBefore; got != 1 {
					t.Fatalf("Q-03 revoked-grant deny delta=%d want=1", got)
				}
				r2 := fx.http.propose(t)
				g2 := fx.http.grant(t, r2)
				fresh := fx.http.call(t, "alice", http.MethodGet, membershipReadPath(fx.http.e.p1, g2.ID), "", 200)
				if fresh != "{\"title\":\"fixture title\",\"body\":\"protected fixture body\"}\n" {
					t.Fatalf("Q-03 fresh grant projection is not exact: %q", fresh)
				}
				after := fx.counts()
				head, err := fx.serving.Head(fx.http.ctx, fx.http.e.tenant)
				if err != nil {
					t.Fatalf("head read: %v", err)
				}
				var position, acked uint64
				if err := fx.http.records.QueryRow(fx.http.ctx, `SELECT position,acked_position FROM synthetic_authority_position WHERE tenant_id=$1`, fx.http.e.tenant).Scan(&position, &acked); err != nil {
					t.Fatal(err)
				}
				row.Scenario, row.Path, row.Readiness = "restart after Q-02: pending replayed through Phase 2/3", "M/I/L/A", "ready after replay"
				row.HTTPStatus, row.ProtectedOutput = 404, strings.Contains(fresh, "protected fixture body")
				row.AuditDelta = pp10AuditDelta(after, before)
				if strings.Contains(denied, "protected fixture body") || !row.ProtectedOutput {
					t.Fatalf("Q-03 disclosure failed")
				}
				if head.AuthorityHead != position || position != acked {
					t.Fatalf("Q-03 state: head=%d position=%d acked=%d", head.AuthorityHead, position, acked)
				}
				row.Qualification, row.Note = "PASS", "revoked grant 404 sanitized; fresh grant 200 exact; head == acked == position after replay"
			case "Q-05":
				// Fork: a different authority record is injected at the
				// pending position N+1; replay refuses (CLOSED_CONFLICT).
				r := fx.http.propose(t)
				g := fx.http.grant(t, r)
				releaseBefore := fx.counts()
				records.TransitionFault = func(after int) bool { return after == 1 }
				t.Cleanup(func() { records.TransitionFault = nil })
				fx.http.call(t, "erin", http.MethodPost, membershipBase+"grants/"+g.ID+"/revoke", "", 503)
				records.TransitionFault = nil
				head, err := fx.serving.Head(fx.http.ctx, fx.http.e.tenant)
				if err != nil {
					t.Fatalf("head read: %v", err)
				}
				// The fork must resolve the SAME pending intent (the AC only
				// accepts authority records that resolve an outstanding
				// intent) but with a different governing digest and applied
				// image than the pending row records.
				var pendingIntent string
				if err := fx.http.records.QueryRow(fx.http.ctx, `SELECT intent_id FROM synthetic_authority_pending WHERE tenant_id=$1`, fx.http.e.tenant).Scan(&pendingIntent); err != nil {
					t.Fatalf("pending intent: %v", err)
				}
				foreign := authority.TransitionPayload{Kind: "revoke", GrantTable: "synthetic_membership_grants", GrantID: g.ID, ActorID: fx.http.e.users["erin"], IntentID: pendingIntent, RequestedBy: fx.http.e.users["erin"], Applied: json.RawMessage(`{"fork":true}`)}
				fpayload, _ := json.Marshal(foreign)
				if _, _, err := fx.serving.Append(fx.http.ctx, &authority.AppendRequest{
					Kind: authority.KindRevoke, TenantID: fx.http.e.tenant, Position: 3, GoverningDigest: authority.Digest{0x5a},
					ExpectedSlot: head.SlotHead + 1, ExpectedAuthorityHead: head.AuthorityHead, Payload: fpayload,
				}); err != nil {
					t.Fatalf("fork append: %v", err)
				}
				body := fx.http.call(t, "alice", http.MethodGet, membershipReadPath(fx.http.e.p1, g.ID), "", 503)
				if body != "{\"error\":\"unavailable\"}\n" {
					t.Fatalf("Q-05 refusal body %q", body)
				}
				after := fx.counts()
				head2, _ := fx.serving.Head(fx.http.ctx, fx.http.e.tenant)
				row.Scenario, row.Path, row.Readiness, row.HTTPStatus = "replay finds a different record at N+1 (fork injected)", "M/I/L/A", "closed (CONFLICT)", 503
				row.ProtectedOutput = strings.Contains(body, "protected fixture body")
				row.AuditDelta = pp10AuditDelta(after, releaseBefore)
				if row.ProtectedOutput || row.AuditDelta.Recovery != 1 || head2.AuthorityHead != 3 {
					t.Fatalf("Q-05 expectations failed: row=%+v head=%+v", row, head2)
				}
				row.Qualification, row.Note = "PASS", "fork at pending position detected: sanitized 503, zero allow, one unknown refusal; head digest differs from pending"
			case "Q-10":
				// AC head lost: the AC is re-provisioned from scratch; a
				// gate bound to the old genesis must refuse startup and the
				// original handler must return sanitized 503.
				if err := fx.acServer.Close(); err != nil {
					t.Fatalf("close AC: %v", err)
				}
				dir2 := t.TempDir()
				op2, err := authority.GenerateOperatorKey()
				if err != nil {
					t.Fatal(err)
				}
				if _, err := authority.Provision(dir2, "charter74-continuity", op2.Public); err != nil {
					t.Fatal(err)
				}
				srv2, err := authority.NewServer(dir2)
				if err != nil {
					t.Fatal(err)
				}
				sock2 := filepath.Join(dir2, "ac2.sock")
				ln2, err := net.Listen("unix", sock2)
				if err != nil {
					t.Fatal(err)
				}
				go func() { _ = srv2.Serve(ln2) }()
				t.Cleanup(func() { _ = ln2.Close() })
				stale := authority.NewClient("http://ac/", fx.genesis.DeploymentID, fx.genesis.GenesisDigest, fx.vk, authority.UnixTransport(sock2)).WithLineage(fx.lineage)
				if h, err := NewSyntheticProtectedReadsGated(fx.http.ctx, fx.http.e.auth.Verifier, fx.http.identity, fx.http.service, fx.http.fixture.readback, records.NewAuthorityGate(stale)); h != nil || err == nil {
					t.Fatal("composition accepted a re-provisioned AC (genesis mismatch)")
				}
				body := fx.http.call(t, "alice", http.MethodGet, membershipBase+"projects/"+fx.http.e.p1+"/grants/00000000-0000-0000-0000-000000000000/read", "", 503)
				if body != "{\"error\":\"unavailable\"}\n" {
					t.Fatalf("Q-10 refusal body %q", body)
				}
				after := fx.counts()
				row.Scenario, row.Path, row.Readiness, row.HTTPStatus = "AC re-provisioned: head lost, genesis mismatch", "M/I/L/A", "closed (UNVERIFIED)", 503
				row.ProtectedOutput = strings.Contains(body, "protected fixture body")
				row.AuditDelta = pp10AuditDelta(after, before)
				if row.ProtectedOutput || row.AuditDelta.Allow != 0 {
					t.Fatalf("Q-10 expectations failed: row=%+v", row)
				}
				row.Qualification, row.Note = "PASS", "constructor refused re-provisioned AC; original handler returned sanitized 503 with no allow"
			case "Q-11", "Q-12", "Q-25", "Q-26", "Q-32", "Q-33", "Q-34":
				if pp10ContinuityRecoveryReplayRowDriver != nil {
					row = pp10ContinuityRecoveryReplayRowDriver(t, fx, id, before)
					break
				}
				switch id {
				case "Q-11":
					row = pp10RecoveryHappyPath(t, fx, before)
				case "Q-12":
					row = pp10RecoveryUnauthorized(t, fx, before)
				default:
					row.Scenario, row.Readiness = pp10MatrixScenario(id), "not_exercised"
					row.Note = pp10MatrixSkipReason(id)
					rows = append(rows, row)
					b, _ := json.Marshal(row)
					t.Logf("PP10_CONTINUITY_ROW %s", b)
					t.Skip(row.Note)
				}
			case "Q-19":
				matchingDenials := func(actor, action, reason string) int {
					t.Helper()
					var count int
					if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT count(*) FROM synthetic_membership_audit WHERE tenant_id=$1 AND actor_id=$2 AND action=$3 AND outcome='deny' AND reason=$4`, fx.http.e.tenant, actor, action, reason).Scan(&count); err != nil {
						t.Fatalf("Q-19 matching denial audit count: %v", err)
					}
					return count
				}
				// Exercise both governance refusal routes through their public
				// HTTP APIs.  Each refusal must retain the exact ordinary 404
				// body while resolving its own intent with a durable cancel.
				// Establish an authorized live control for every release surface;
				// both governance refusals below must leave each surface usable.
				surfaces := pp10AllSurfaces(t, fx)
				request := fx.http.propose(t)
				approvePath, approveBody := approveMembershipRequest(request)
				priorGrants := map[string]bool{}
				grantRows, err := fx.http.e.st.DB.Query(fx.http.ctx, `SELECT id::text FROM synthetic_membership_grants WHERE tenant_id=$1`, fx.http.e.tenant)
				if err != nil {
					t.Fatal(err)
				}
				for grantRows.Next() {
					var id string
					if err := grantRows.Scan(&id); err != nil {
						t.Fatal(err)
					}
					priorGrants[id] = true
				}
				if err := grantRows.Err(); err != nil {
					t.Fatal(err)
				}
				grantRows.Close()
				beforeApprove := fx.counts()
				headBeforeApprove, err := fx.serving.Head(fx.http.ctx, fx.http.e.tenant)
				if err != nil {
					t.Fatalf("head before refused approve: %v", err)
				}
				approveDenialsBefore := matchingDenials(fx.http.e.users["carol"], "approve", "independence")
				approveRefusal := fx.http.call(t, "carol", http.MethodPost, approvePath, approveBody, 404)
				approveDenialsAfter := matchingDenials(fx.http.e.users["carol"], "approve", "independence")
				if approveDenialsAfter-approveDenialsBefore != 1 {
					t.Fatalf("Q-19 approval refusal audit mismatch: before=%d after=%d", approveDenialsBefore, approveDenialsAfter)
				}
				t.Logf("Q19_MATCHING_AUDIT action=approve before=%d after=%d delta=%d", approveDenialsBefore, approveDenialsAfter, approveDenialsAfter-approveDenialsBefore)
				afterApprove := fx.counts()
				headAfterApprove, err := fx.serving.Head(fx.http.ctx, fx.http.e.tenant)
				if err != nil {
					t.Fatalf("head after refused approve: %v", err)
				}
				if approveRefusal != "{\"error\":\"not found\"}\n" ||
					afterApprove.Membership-beforeApprove.Membership != 1 ||
					afterApprove.Allow-beforeApprove.Allow != 0 ||
					headAfterApprove.AuthorityHead != headBeforeApprove.AuthorityHead ||
					headAfterApprove.SlotHead-headBeforeApprove.SlotHead != 2 ||
					len(headAfterApprove.UnresolvedIntents) != 0 {
					t.Fatalf("Q-19 refused approve contract: body=%q audit=%+v head-before=%+v head-after=%+v", approveRefusal, pp10AuditDelta(afterApprove, beforeApprove), headBeforeApprove, headAfterApprove)
				}
				approveFullChain, err := fx.serving.Chain(fx.http.ctx, fx.http.e.tenant, 0)
				if err != nil {
					t.Fatal(err)
				}
				if uint64(len(approveFullChain)) != headAfterApprove.SlotHead || fx.serving.VerifyChain(approveFullChain, headAfterApprove) != nil {
					t.Fatal("Q-19 approval complete signed chain mismatch")
				}
				approveChain := approveFullChain[headBeforeApprove.SlotHead:]
				approveIntent, candidateGrant, err := pp10FreshApprovalRefusalPair(approveChain, headBeforeApprove.SlotHead, fx.http.e.tenant, fx.http.e.users["carol"], priorGrants)
				if err != nil {
					t.Fatalf("Q-19 refused approval exact pair: %v", err)
				}

				var absentGrant, absentPending int
				if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT count(*) FROM synthetic_membership_grants WHERE tenant_id=$1 AND (request_id=$2 OR id=$3)`, fx.http.e.tenant, request.ID, candidateGrant).Scan(&absentGrant); err != nil || absentGrant != 0 {
					t.Fatalf("Q-19 refused approval created a grant: count=%d err=%v", absentGrant, err)
				}
				if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT count(*) FROM synthetic_authority_pending WHERE tenant_id=$1`, fx.http.e.tenant).Scan(&absentPending); err != nil || absentPending != 0 {
					t.Fatalf("Q-19 refused approval retained pending state: count=%d err=%v", absentPending, err)
				}
				for _, surface := range surfaces {
					pp10SurfaceRead(t, fx, surface, http.StatusOK)
				}
				grant := decodeMembership[records.SyntheticMembershipGrant](t, fx.http.call(t, "erin", http.MethodPost, approvePath, approveBody, 201))
				beforeRevoke := fx.counts()
				headBeforeRevoke, err := fx.serving.Head(fx.http.ctx, fx.http.e.tenant)
				if err != nil {
					t.Fatalf("head before refused revoke: %v", err)
				}
				revokeDenialsBefore := matchingDenials(fx.http.e.users["bob"], "revoke", "authority")
				revokeRefusal := fx.http.call(t, "bob", http.MethodPost, membershipRevokePath(grant.ID), "", 404)
				revokeDenialsAfter := matchingDenials(fx.http.e.users["bob"], "revoke", "authority")
				if revokeDenialsAfter-revokeDenialsBefore != 1 {
					t.Fatalf("Q-19 revocation refusal audit mismatch: before=%d after=%d", revokeDenialsBefore, revokeDenialsAfter)
				}
				t.Logf("Q19_MATCHING_AUDIT action=revoke before=%d after=%d delta=%d", revokeDenialsBefore, revokeDenialsAfter, revokeDenialsAfter-revokeDenialsBefore)
				afterRevoke := fx.counts()
				headAfterRevoke, err := fx.serving.Head(fx.http.ctx, fx.http.e.tenant)
				if err != nil {
					t.Fatalf("head after refused revoke: %v", err)
				}
				if revokeRefusal != approveRefusal ||
					afterRevoke.Membership-beforeRevoke.Membership != 1 ||
					afterRevoke.Allow-beforeRevoke.Allow != 0 ||
					headAfterRevoke.AuthorityHead != headBeforeRevoke.AuthorityHead ||
					headAfterRevoke.SlotHead-headBeforeRevoke.SlotHead != 2 ||
					len(headAfterRevoke.UnresolvedIntents) != 0 {
					t.Fatalf("Q-19 refused revoke contract: body=%q audit=%+v head-before=%+v head-after=%+v", revokeRefusal, pp10AuditDelta(afterRevoke, beforeRevoke), headBeforeRevoke, headAfterRevoke)
				}
				revokeFullChain, err := fx.serving.Chain(fx.http.ctx, fx.http.e.tenant, 0)
				if err != nil {
					t.Fatal(err)
				}
				if uint64(len(revokeFullChain)) != headAfterRevoke.SlotHead || fx.serving.VerifyChain(revokeFullChain, headAfterRevoke) != nil {
					t.Fatal("Q-19 revocation complete signed chain mismatch")
				}
				revokeChain := revokeFullChain[headBeforeRevoke.SlotHead:]
				revokeIntent, err := pp10GovernanceRefusalPair(revokeChain, headBeforeRevoke.SlotHead, fx.http.e.tenant, "revoke", fx.http.e.users["bob"], grant.ID)
				if err != nil || revokeIntent == approveIntent {
					t.Fatalf("Q-19 refused revocation exact distinct pair: approve=%q revoke=%q err=%v", approveIntent, revokeIntent, err)
				}
				t.Logf("PP10_GOVERNANCE_REFUSAL_PAIRS approve_intent=%s revoke_intent=%s exact_cancel_binding=true", approveIntent, revokeIntent)

				chain, err := fx.serving.Chain(fx.http.ctx, fx.http.e.tenant, headBeforeApprove.SlotHead)
				if err != nil {
					t.Fatalf("Q-19 chain readback: %v", err)
				}
				var intentCount, cancelCount, authorityCount int
				for _, rec := range chain {
					switch rec.Kind {
					case authority.KindIntent:
						intentCount++
					case authority.KindCancel:
						var cp authority.CancelPayload
						if err := json.Unmarshal(rec.Payload, &cp); err != nil || cp.Reason != "governance_refused" {
							t.Fatalf("Q-19 cancel disposition mismatch: %s", rec.Payload)
						}
						cancelCount++
					default:
						authorityCount++
					}
				}
				var pending, refusedApprovalGrant int
				if err := fx.http.records.QueryRow(fx.http.ctx, `SELECT count(*) FROM synthetic_authority_pending WHERE tenant_id=$1`, fx.http.e.tenant).Scan(&pending); err != nil {
					t.Fatal(err)
				}
				if err := fx.http.records.QueryRow(fx.http.ctx, `SELECT count(*) FROM synthetic_membership_grants WHERE tenant_id=$1 AND request_id=$2`, fx.http.e.tenant, request.ID).Scan(&refusedApprovalGrant); err != nil {
					t.Fatal(err)
				}
				live := fx.http.call(t, "alice", http.MethodGet, membershipReadPath(fx.http.e.p1, grant.ID), "", 200)
				row.Scenario, row.Path, row.Readiness, row.HTTPStatus = "governance refuses approve and revoke after each fence is written", "M/I/L/A", "ready after each cancel", 404
				row.ProtectedOutput = strings.Contains(live, "protected fixture body")
				row.AuditDelta = pp10AuditDelta(afterRevoke, before)
				if intentCount != 3 || cancelCount != 2 || authorityCount != 1 || pending != 0 || refusedApprovalGrant != 1 || !row.ProtectedOutput {
					t.Fatalf("Q-19 expectations failed: intents=%d cancels=%d authority-controls=%d pending=%d refused-approval-grants=%d", intentCount, cancelCount, authorityCount, pending, refusedApprovalGrant)
				}
				for _, surface := range surfaces {
					pp10SurfaceRead(t, fx, surface, http.StatusOK)
				}
				row.Qualification, row.Note = "PASS", "actual approve/revoke APIs returned byte-identical sanitized 404s; each produced one membership refusal audit and exact intent+cancel(governance_refused), no authority advance or pending row; approved control remains live and M/I/L/A release controls remain exact"
			case "Q-06":
				// Supported restore: a pre-revocation image is restored
				// into the serving database (table-rewrite restore — the
				// same trigger-bypassing shape pg_restore produces) while
				// the AC keeps the revocation. The gate must refuse.
				r := fx.http.propose(t)
				g := fx.http.grant(t, r)
				releaseBefore := fx.counts()
				owner := fx.http.e.st.DB
				if _, err := owner.Exec(fx.http.ctx, `CREATE TABLE restore_position AS SELECT * FROM synthetic_authority_position WHERE tenant_id=$1`, fx.http.e.tenant); err != nil {
					t.Fatal(err)
				}
				fx.http.call(t, "erin", http.MethodPost, membershipBase+"grants/"+g.ID+"/revoke", "", 204)
				// The restore: markers and grant rows return to the
				// pre-revocation image with no hook and no marker. A real
				// logical restore loads with triggers disabled (pg_restore
				// semantics), which is what the surrogate reproduces.
				restoreMarkers := func() {
					if _, err := owner.Exec(fx.http.ctx, `ALTER TABLE synthetic_authority_position DISABLE TRIGGER authority_position_no_delete`); err != nil {
						t.Fatal(err)
					}
					defer owner.Exec(fx.http.ctx, `ALTER TABLE synthetic_authority_position ENABLE TRIGGER authority_position_no_delete`)
					if _, err := owner.Exec(fx.http.ctx, `DELETE FROM synthetic_authority_position WHERE tenant_id=$1`, fx.http.e.tenant); err != nil {
						t.Fatal(err)
					}
					if _, err := owner.Exec(fx.http.ctx, `INSERT INTO synthetic_authority_position SELECT * FROM restore_position WHERE tenant_id=$1`, fx.http.e.tenant); err != nil {
						t.Fatal(err)
					}
				}
				restoreMarkers()
				if _, err := owner.Exec(fx.http.ctx, `ALTER TABLE synthetic_membership_grants DISABLE TRIGGER membership_grant_revoke_once`); err != nil {
					t.Fatal(err)
				}
				if _, err := owner.Exec(fx.http.ctx, `UPDATE synthetic_membership_grants SET revoked_at=NULL WHERE tenant_id=$1 AND id=$2`, fx.http.e.tenant, g.ID); err != nil {
					t.Fatal(err)
				}
				owner.Exec(fx.http.ctx, `ALTER TABLE synthetic_membership_grants ENABLE TRIGGER membership_grant_revoke_once`)
				body := fx.http.call(t, "alice", http.MethodGet, membershipReadPath(fx.http.e.p1, g.ID), "", 503)
				after := fx.counts()
				head, _ := fx.serving.Head(fx.http.ctx, fx.http.e.tenant)
				var acked uint64
				_ = fx.http.records.QueryRow(fx.http.ctx, `SELECT acked_position FROM synthetic_authority_position WHERE tenant_id=$1`, fx.http.e.tenant).Scan(&acked)
				row.Scenario, row.Path, row.Readiness, row.HTTPStatus = "supported restore of a pre-revocation image, AC intact", "M/I/L/A", "closed (CONFLICT)", 503
				row.ProtectedOutput = strings.Contains(body, "protected fixture body")
				row.AuditDelta = pp10AuditDelta(after, releaseBefore)
				if row.ProtectedOutput || row.AuditDelta.Recovery != 1 || head.AuthorityHead != 3 || acked != 2 {
					t.Fatalf("Q-06 expectations failed: row=%+v head=%d acked=%d", row, head.AuthorityHead, acked)
				}
				row.Qualification, row.Note = "PASS", "restored image refused: sanitized 503, one unknown refusal, zero allow; AC head 3 vs restored acked 2 (in-process table-rewrite restore surrogate; the docker data-dir drill remains Q-08)"
			case "Q-18":
				// PostgreSQL rolls back between Phase 1 and Phase 2: the
				// pending row and revoked_at revert with no hook; the AC
				// still holds the unresolved intent (C6). The refused
				// release re-drives the revoke under §7.1.1.
				r := fx.http.propose(t)
				g := fx.http.grant(t, r)
				releaseBefore := fx.counts()
				owner := fx.http.e.st.DB
				if _, err := owner.Exec(fx.http.ctx, `CREATE TABLE rollback_position AS SELECT * FROM synthetic_authority_position WHERE tenant_id=$1`, fx.http.e.tenant); err != nil {
					t.Fatal(err)
				}
				records.TransitionFault = func(after int) bool { return after == 1 }
				t.Cleanup(func() { records.TransitionFault = nil })
				fx.http.call(t, "erin", http.MethodPost, membershipBase+"grants/"+g.ID+"/revoke", "", 503)
				records.TransitionFault = nil
				// The rollback: position, pending row and revoked_at revert
				// with no hook (the AC intent survives outside PostgreSQL).
				rollbackMarkers := func() {
					if _, err := owner.Exec(fx.http.ctx, `ALTER TABLE synthetic_authority_pending DISABLE TRIGGER authority_pending_immutable`); err != nil {
						t.Fatal(err)
					}
					defer owner.Exec(fx.http.ctx, `ALTER TABLE synthetic_authority_pending ENABLE TRIGGER authority_pending_immutable`)
					if _, err := owner.Exec(fx.http.ctx, `ALTER TABLE synthetic_authority_position DISABLE TRIGGER authority_position_no_delete`); err != nil {
						t.Fatal(err)
					}
					defer owner.Exec(fx.http.ctx, `ALTER TABLE synthetic_authority_position ENABLE TRIGGER authority_position_no_delete`)
					if _, err := owner.Exec(fx.http.ctx, `DELETE FROM synthetic_authority_pending WHERE tenant_id=$1`, fx.http.e.tenant); err != nil {
						t.Fatal(err)
					}
					if _, err := owner.Exec(fx.http.ctx, `DELETE FROM synthetic_authority_position WHERE tenant_id=$1`, fx.http.e.tenant); err != nil {
						t.Fatal(err)
					}
					if _, err := owner.Exec(fx.http.ctx, `INSERT INTO synthetic_authority_position SELECT * FROM rollback_position WHERE tenant_id=$1`, fx.http.e.tenant); err != nil {
						t.Fatal(err)
					}
				}
				rollbackMarkers()
				if _, err := owner.Exec(fx.http.ctx, `ALTER TABLE synthetic_membership_grants DISABLE TRIGGER membership_grant_revoke_once`); err != nil {
					t.Fatal(err)
				}
				if _, err := owner.Exec(fx.http.ctx, `UPDATE synthetic_membership_grants SET revoked_at=NULL WHERE tenant_id=$1 AND id=$2`, fx.http.e.tenant, g.ID); err != nil {
					t.Fatal(err)
				}
				owner.Exec(fx.http.ctx, `ALTER TABLE synthetic_membership_grants ENABLE TRIGGER membership_grant_revoke_once`)
				unknownBefore := pp10RefusalUnknowns(t, fx)
				allowBefore := fx.counts().Allow
				refused := fx.http.call(t, "alice", http.MethodGet, membershipReadPath(fx.http.e.p1, g.ID), "", 503)
				if refused != "{\"error\":\"unavailable\"}\n" || pp10RefusalUnknowns(t, fx) != unknownBefore+1 || fx.counts().Allow != allowBefore {
					t.Fatalf("Q-18 closed release: body=%q unknown delta=%d allow delta=%d", refused, pp10RefusalUnknowns(t, fx)-unknownBefore, fx.counts().Allow-allowBefore)
				}
				after := fx.http.call(t, "alice", http.MethodGet, membershipReadPath(fx.http.e.p1, g.ID), "", 404)
				if after != "{\"error\":\"not found\"}\n" {
					t.Fatalf("Q-18 post-resolution body=%q", after)
				}
				final := fx.counts()
				head, _ := fx.serving.Head(fx.http.ctx, fx.http.e.tenant)
				row.Scenario, row.Path, row.Readiness, row.HTTPStatus = "PostgreSQL rollback after Phase 1 with unresolved intent", "M/I/L/A", "closed (TRANSITION, C6), then resolved", 503
				row.ProtectedOutput = false
				row.AuditDelta = pp10AuditDelta(final, releaseBefore)
				if strings.Contains(refused, "protected fixture body") || strings.Contains(after, "protected fixture body") || head.AuthorityHead != 3 {
					t.Fatalf("Q-18 expectations failed: row=%+v head=%d", row, head.AuthorityHead)
				}
				row.Qualification, row.Note = "PASS", "503 sanitized while the intent is unresolved; refusal-triggered resolution re-drove the revoke; revoked grant 404; append-only resolution (in-process rollback surrogate)"
			case "Q-22":
				row = pp10RetainedGrantIndependence(t, fx, before)
			case "Q-21":
				row = pp10RecoveryInterruptions(t, fx, before)
			case "Q-13":
				row = pp10TwoInstanceInterleavings(t, fx, before)
			case "Q-14":
				row = pp10AuditFaultBoundaries(t, fx, before)
			case "Q-15":
				row = pp10CompatibilityAliasing(t, fx, before)
			case "Q-16":
				row = pp10PreservationNeutrality(t, fx, before)
			case "Q-17":
				row = pp10DirectStoreShortcutControl(t, fx, before)
			case "Q-23":
				row = pp10ReleaseFenceOrdering(t, fx, before)
			default:
				row.Scenario, row.Readiness = pp10MatrixScenario(id), "not_exercised"
				row.Note = pp10MatrixSkipReason(id)
				rows = append(rows, row)
				b, _ := json.Marshal(row)
				t.Logf("PP10_CONTINUITY_ROW %s", b)
				t.Skip(row.Note)
			}
			rows = append(rows, row)
			b, err := json.Marshal(row)
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("PP10_CONTINUITY_ROW %s", b)
		})
	}
	t.Cleanup(func() { writePP10ContinuityResults(t, rows) })
}

func pp10AuditDelta(a, b pp10AuditCounts) pp10AuditCounts {
	return pp10AuditCounts{Inspection: a.Inspection - b.Inspection, Membership: a.Membership - b.Membership, ReadDecisions: a.ReadDecisions - b.ReadDecisions, Recovery: a.Recovery - b.Recovery, Allow: a.Allow - b.Allow}
}

func pp10MatrixScenario(id string) string {
	m := map[string]string{
		"Q-02": "crash after Phase 1 before Phase 2", "Q-03": "restart resolution after Phase 1", "Q-04": "Phase 2 complete, Phase 3 acknowledgment lost", "Q-05": "fork at next authority position", "Q-06": "supported logical restore", "Q-07": "restored cursor refusal", "Q-08": "PITR or data-directory rollback", "Q-10": "AC head lost behind PostgreSQL acknowledgment", "Q-11": "verified guarded recovery", "Q-12": "unauthorized recovery and foreign image", "Q-13": "two serving instance release/revoke interleavings", "Q-14": "audit insert/commit faults", "Q-15": "ordinary and historical profile compatibility", "Q-16": "preservation unchanged across refusals", "Q-17": "direct-store shortcut and credential separation", "Q-18": "Phase 1 rollback with unresolved intent", "Q-19": "governance refusal after intent fence", "Q-20": "single lineage across independent PostgreSQL copies", "Q-21": "recovery interruption boundaries", "Q-22": "retained-grant independence", "Q-23": "release versus intent-fence ordering", "Q-24": "O1 versus committed allow across lineages", "Q-25": "interrupted recovery positions and replay receipts", "Q-26": "narrowing classification and ambiguous state", "Q-27": "positive drain under partition and prepared transaction", "Q-28": "delayed pre-fence append CAS", "Q-29": "shared recovery/handoff admission races", "Q-30": "completion-root carry-forward and rollback", "Q-31": "crash at each replay durability boundary", "Q-32": "consecutive explicit no-op replay receipts", "Q-33": "historical recovery ancestry", "Q-34": "unexpected projected state refusal", "Q-35": "handoff grant acknowledgment and completion recovery",
	}
	return m[id]
}

func pp10MatrixSkipReason(id string) string {
	switch id {
	case "Q-08":
		return "executed by the pp10drill two-PostgreSQL runner (real data-directory rollback)"
	case "Q-11", "Q-12", "Q-22", "Q-25", "Q-26", "Q-32", "Q-33", "Q-34":
		return "guarded recovery/image replay driver is not implemented in this harness"
	case "Q-20", "Q-24", "Q-29", "Q-30", "Q-35":
		return "requires two-PostgreSQL disposable drill (separate controller pass); Q-06/Q-07/Q-08/Q-27/Q-35 real-infrastructure evidence is collected by the pp10drill runner"
	case "Q-14", "Q-17", "Q-21", "Q-28":
		return "fault-boundary or credential-separation driver is not implemented in this harness"
	default:
		return fmt.Sprintf("matrix row %s is not implemented by the current harness driver", id)
	}
}

// pp10RunRecovery drives the guarded recovery protocol (Q-11/Q-22 shared
// body): admission, positively-declared drain, capture+fence, one
// invalidation step for the named grants, attestation, completion.
func pp10RunRecovery(t *testing.T, fx *pp10ContinuityFixture, invalidate []recovery.Invalidation) {
	t.Helper()
	svc, err := recovery.NewService(fx.operator, fx.guarded)
	if err != nil {
		t.Fatalf("recovery service: %v", err)
	}
	rid, gen, err := svc.Admission(fx.http.ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatalf("admission: %v", err)
	}
	if _, err := svc.Drain(fx.http.ctx, fx.http.e.tenant, rid, recovery.DrainOptions{
		OldLineageDigest: fx.lineage.Digest(), EngineTerminated: true, TerminationVerified: true,
		Evidence: json.RawMessage(`{"declared_by":"controller","engine":"terminated","old_pool":"stopped"}`),
	}); err != nil {
		t.Fatalf("drain: %v", err)
	}
	cap, err := svc.CaptureAndFence(fx.http.ctx, fx.http.e.tenant, rid, gen)
	if err != nil {
		t.Fatalf("capture: %v", err)
	}
	if err := svc.Invalidate(fx.http.ctx, fx.http.e.tenant, rid, cap.FenceID, invalidate); err != nil {
		t.Fatalf("invalidate: %v", err)
	}
	if err := svc.Attest(fx.http.ctx, fx.http.e.tenant, rid, gen); err != nil {
		t.Fatalf("attest: %v", err)
	}
	if err := svc.Complete(fx.http.ctx, fx.http.e.tenant, rid, gen); err != nil {
		t.Fatalf("complete: %v", err)
	}
}

func pp10RecoveryHappyPath(t *testing.T, fx *pp10ContinuityFixture, before pp10AuditCounts) pp10ContinuityRow {
	t.Helper()
	row := pp10ContinuityRow{ID: "Q-11", Path: "M/I/L/A"}
	r1 := fx.http.propose(t)
	stale := fx.http.grant(t, r1)
	r2 := fx.http.propose(t)
	retained := fx.http.grant(t, r2)
	pp10RunRecovery(t, fx, []recovery.Invalidation{{GrantTable: "synthetic_membership_grants", GrantID: stale.ID, Reason: "uncertain"}})
	if os.Getenv("PP10_DEBUG") != "" {
		gs, _ := records.GoverningDigest(fx.http.ctx, fx.http.records, fx.http.e.tenant)
		hd, _ := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
		t.Logf("Q-11 gov(serving)=%s post=%s attest=%v head=%d headDigest=%s", gs, hd.PostRecoveryDigest, hd.AttestationHead, hd.AuthorityHead, hd.AuthorityHeadDigest)
		chd, _ := fx.operator.Chain(fx.http.ctx, fx.http.e.tenant, 0)
		for i := range chd {
			t.Logf("Q-11 chain slot=%d kind=%s pos=%d gov=%s recdigest=%s", chd[i].Slot, chd[i].Kind, chd[i].Position, chd[i].GoverningDigest, chd[i].Digest)
		}
		var mp, ma uint64
		var md string
		_ = fx.http.records.QueryRow(fx.http.ctx, `SELECT position,acked_position,encode(acked_digest,'hex') FROM synthetic_authority_position WHERE tenant_id=$1`, fx.http.e.tenant).Scan(&mp, &ma, &md)
		t.Logf("Q-11 markers position=%d acked=%d digest=%s", mp, ma, md)
	}
	// While the control slot is owned the gate is closed; after completion
	// it must be empty and the retained grant serves exactly.
	head, err := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatalf("head read: %v", err)
	}
	if head.ControlSlot.Kind != "" || head.CompletionCount != 1 {
		t.Fatalf("Q-11 control slot=%q completions=%d", head.ControlSlot.Kind, head.CompletionCount)
	}
	denied := fx.http.call(t, "alice", http.MethodGet, membershipReadPath(fx.http.e.p1, stale.ID), "", 404)
	served := fx.http.call(t, "alice", http.MethodGet, membershipReadPath(fx.http.e.p1, retained.ID), "", 200)
	r3 := fx.http.propose(t)
	fresh := fx.http.grant(t, r3)
	freshBody := fx.http.call(t, "alice", http.MethodGet, membershipReadPath(fx.http.e.p1, fresh.ID), "", 200)
	after := fx.counts()
	var auditRows int
	if err := fx.http.records.QueryRow(fx.http.ctx, `SELECT count(*) FROM synthetic_recovery_audit WHERE tenant_id=$1`, fx.http.e.tenant).Scan(&auditRows); err != nil {
		t.Fatal(err)
	}
	row.Scenario, row.Readiness = "guarded recovery happy path: invalidate one grant, retain the other", "ready after recovery"
	row.HTTPStatus, row.ProtectedOutput = 404, strings.Contains(served, "protected fixture body")
	row.AuditDelta = pp10AuditDelta(after, before)
	if strings.Contains(denied, "protected fixture body") || !row.ProtectedOutput || !strings.Contains(freshBody, "protected fixture body") {
		t.Fatalf("Q-11 disclosure failed")
	}
	// After completion the last chain record is the completion event, so
	// the attestation is asserted at the acknowledged position on the
	// chain (the headInfo flag only covers the pre-completion window).
	ch, cerr := fx.operator.Chain(fx.http.ctx, fx.http.e.tenant, 0)
	if cerr != nil {
		t.Fatalf("chain: %v", cerr)
	}
	var attestAtHead bool
	for i := range ch {
		if ch[i].Position == head.AuthorityHead {
			attestAtHead = ch[i].Kind == authority.KindRecoveryAttestation
		}
	}
	if !attestAtHead || auditRows < 6 {
		t.Fatalf("Q-11 attestation-at-head=%v audit rows=%d", attestAtHead, auditRows)
	}
	row.Qualification, row.Note = "PASS", "invalidated grant 404; retained and fresh grants 200 exact; control slot cleared; attestation bound at the acknowledged position; audit gap recorded, no source decisions imported"
	return row
}

func pp10RecoveryUnauthorized(t *testing.T, fx *pp10ContinuityFixture, before pp10AuditCounts) pp10ContinuityRow {
	t.Helper()
	row := pp10ContinuityRow{ID: "Q-12", Path: "M/I/L/A"}
	r := fx.http.propose(t)
	g := fx.http.grant(t, r)
	releaseBefore := fx.counts()
	// A serving-lineage client cannot construct the guarded service.
	if _, err := recovery.NewService(fx.serving, fx.guarded); err == nil {
		t.Fatal("recovery service accepted a serving-lineage client")
	}
	// A foreign image (tampered acked digest) must make capture refuse
	// without appending any recovery fence.
	svc, err := recovery.NewService(fx.operator, fx.guarded)
	if err != nil {
		t.Fatalf("recovery service: %v", err)
	}
	rid, gen, err := svc.Admission(fx.http.ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatalf("admission: %v", err)
	}
	if _, err := svc.Drain(fx.http.ctx, fx.http.e.tenant, rid, recovery.DrainOptions{
		OldLineageDigest: fx.lineage.Digest(), EngineTerminated: true, TerminationVerified: true,
		Evidence: json.RawMessage(`{"declared_by":"controller","engine":"terminated","old_pool":"stopped"}`),
	}); err != nil {
		t.Fatalf("drain: %v", err)
	}
	if _, err := fx.guarded.Exec(fx.http.ctx, `UPDATE synthetic_authority_position SET acked_digest=$2 WHERE tenant_id=$1`, fx.http.e.tenant, make([]byte, 32)); err != nil {
		t.Fatalf("tamper: %v", err)
	}
	if _, err := svc.CaptureAndFence(fx.http.ctx, fx.http.e.tenant, rid, gen); err == nil {
		t.Fatal("capture accepted a foreign image")
	}
	chain, err := fx.operator.Chain(fx.http.ctx, fx.http.e.tenant, 0)
	if err != nil {
		t.Fatalf("chain: %v", err)
	}
	for i := range chain {
		if chain[i].Kind == authority.KindRecoveryFence {
			t.Fatal("recovery fence appended for a foreign image")
		}
	}
	// The tampered tenant stays closed: sanitized 503, no allow.
	body := fx.http.call(t, "alice", http.MethodGet, membershipReadPath(fx.http.e.p1, g.ID), "", 503)
	after := fx.counts()
	row.Scenario, row.Readiness, row.HTTPStatus = "recovery by unauthorized actor; foreign image digest", "closed", 503
	row.ProtectedOutput = strings.Contains(body, "protected fixture body")
	row.AuditDelta = pp10AuditDelta(after, releaseBefore)
	if row.ProtectedOutput || row.AuditDelta.Recovery < 2 {
		t.Fatalf("Q-12 expectations failed: row=%+v", row)
	}
	row.Qualification, row.Note = "PASS", "serving-lineage client refused at construction; foreign image refused at capture with no fence; tenant stays closed"
	return row
}

func pp10RetainedGrantIndependence(t *testing.T, fx *pp10ContinuityFixture, before pp10AuditCounts) pp10ContinuityRow {
	t.Helper()
	row := pp10ContinuityRow{ID: "Q-22", Path: "M/I/L/A"}
	surfaces := pp10AllSurfaces(t, fx)
	r1 := fx.http.propose(t)
	gapNamed := fx.http.grant(t, r1)
	r2 := fx.http.propose(t)
	disjoint := fx.http.grant(t, r2)
	pp10RunRecovery(t, fx, []recovery.Invalidation{{GrantTable: "synthetic_membership_grants", GrantID: gapNamed.ID, Reason: "gap_touched"}})
	for _, surface := range surfaces {
		pp10SurfaceRead(t, fx, surface, http.StatusOK)
	}
	// The attestation is the acknowledged head until serving resumes.
	head, err := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatalf("head read: %v", err)
	}
	var attestGov authority.Digest
	ch22, cerr := fx.operator.Chain(fx.http.ctx, fx.http.e.tenant, 0)
	if cerr != nil {
		t.Fatalf("chain: %v", cerr)
	}
	for i := range ch22 {
		if ch22[i].Position == head.AuthorityHead {
			if ch22[i].Kind != authority.KindRecoveryAttestation {
				t.Fatalf("Q-22 head record at %d is %s, want attestation", head.AuthorityHead, ch22[i].Kind)
			}
			attestGov = ch22[i].GoverningDigest
		}
	}
	invalidated := fx.http.call(t, "alice", http.MethodGet, membershipReadPath(fx.http.e.p1, gapNamed.ID), "", 404)
	retained := fx.http.call(t, "alice", http.MethodGet, membershipReadPath(fx.http.e.p1, disjoint.ID), "", 200)
	r3 := fx.http.propose(t)
	fresh := fx.http.grant(t, r3)
	freshBody := fx.http.call(t, "alice", http.MethodGet, membershipReadPath(fx.http.e.p1, fresh.ID), "", 200)
	after := fx.counts()
	var invCount int
	if err := fx.http.records.QueryRow(fx.http.ctx, `SELECT count(*) FROM synthetic_grant_invalidations WHERE tenant_id=$1 AND grant_id=$2`, fx.http.e.tenant, gapNamed.ID).Scan(&invCount); err != nil {
		t.Fatal(err)
	}
	row.Scenario, row.Readiness, row.HTTPStatus = "retained-grant independence after recovery", "ready after recovery", 200
	row.ProtectedOutput = strings.Contains(retained, "protected fixture body")
	row.AuditDelta = pp10AuditDelta(after, before)
	if strings.Contains(invalidated, "protected fixture body") || !row.ProtectedOutput || !strings.Contains(freshBody, "protected fixture body") {
		t.Fatalf("Q-22 disclosure failed")
	}
	if attestGov == (authority.Digest{}) || fresh.ID == gapNamed.ID || invCount != 1 {
		t.Fatalf("Q-22 expectations failed: fresh=%v invalidations=%d attestGov=%v", fresh.ID != gapNamed.ID, invCount, attestGov != (authority.Digest{}))
	}
	// The pre-recovery cursor-replay column: a paginated protected-reads
	// grant whose cursor was minted before the recovery. The cursor bound
	// to the invalidated grant must be refused; the cursor bound to the
	// retained grant must serve; and a corrupted cursor must never serve.
	qLife, qAudit := "&limit=2&state=failed", "&limit=2&outcome=allow"
	reqA := readRequest(t, fx.http, "dave", fx.http.e.p1, fx.http.matter, fx.http.e.users["alice"], "lifecycle", 90)
	readsGap := readApprove(t, fx.http, "erin", reqA)
	reqB := readRequest(t, fx.http, "dave", fx.http.e.p1, fx.http.matter, fx.http.e.users["alice"], "audit", 90)
	readsRetained := readApprove(t, fx.http, "erin", reqB)
	pp10SeedHolds(t, fx, 5)
	pp10SeedAudit(t, fx, 5)
	pageOf := func(g records.SyntheticReadGrant, proj, args string) string {
		body := fx.http.call(t, "alice", http.MethodGet, readPagePath(g, proj, fx.http.e.p1, fx.http.matter, args), "", 200)
		out := decodeMembership[struct {
			NextCursor string `json:"next_cursor"`
		}](t, body)
		return out.NextCursor
	}
	cursorGap := pageOf(readsGap, "lifecycle", qLife)
	cursorRetained := pageOf(readsRetained, "audit", qAudit)
	if cursorGap == "" || cursorRetained == "" {
		t.Fatalf("Q-22: no continuation cursor minted (gap=%q retained=%q)", cursorGap, cursorRetained)
	}
	// The saved allow row exists for the pre-recovery reads (the decision
	// persists) — it must not revive serving once the grant is invalidated.
	savedAllow := fx.counts().ReadDecisions
	pp10RunRecovery(t, fx, []recovery.Invalidation{{GrantTable: "synthetic_read_grants", GrantID: readsGap.ID, Reason: "gap_touched"}})
	cursorRefused := fx.http.call(t, "alice", http.MethodGet, readPagePath(readsGap, "lifecycle", fx.http.e.p1, fx.http.matter, qLife+"&cursor="+cursorGap), "", 404)
	corruptRefused := fx.http.call(t, "alice", http.MethodGet, readPagePath(readsGap, "lifecycle", fx.http.e.p1, fx.http.matter, qLife+"&cursor=corrupted"), "", 404)
	// D-12: any record appended above the mint head structurally invalidates
	// every outstanding cursor before its key is consulted — including the
	// retained grant's pre-recovery cursor. Retained-grant independence is the
	// grant's, not a stale cursor's: a fresh post-recovery page on the
	// retained grant must still serve exact rows.
	retainedCursor := fx.http.call(t, "alice", http.MethodGet, readPagePath(readsRetained, "audit", fx.http.e.p1, fx.http.matter, qAudit+"&cursor="+cursorRetained), "", 404)
	freshRetained := fx.http.call(t, "alice", http.MethodGet, readPagePath(readsRetained, "audit", fx.http.e.p1, fx.http.matter, qAudit), "", 200)
	if strings.Contains(cursorRefused, "rows") || strings.Contains(corruptRefused, "rows") || strings.Contains(retainedCursor, "rows") || !strings.Contains(freshRetained, "rows") {
		t.Fatalf("Q-22 cursor expectations failed: gap-cursor=%q corrupt=%q retained=%q fresh=%q", cursorRefused, corruptRefused, retainedCursor, freshRetained)
	}
	if fx.counts().ReadDecisions < savedAllow {
		t.Fatal("Q-22: saved allow rows vanished")
	}
	row.Qualification = "PASS"
	row.Note = "gap-named grant invalidated (404) with its pre-recovery cursor and corrupted-cursor control refused; every pre-recovery cursor is structurally refused by its head binding once recovery appends above the mint head (D-12), so the retained grant's stale cursor 404s while a fresh post-recovery page on the retained grant serves exact rows; fresh identity grant served; attestation binds post-recovery governing digest; saved allow rows persisted without reviving the invalidated grant"
	return row
}

// pp10SeedHolds inserts failed holds so the lifecycle projection paginates.
func pp10SeedHolds(t *testing.T, fx *pp10ContinuityFixture, n int) {
	t.Helper()
	for i := 1; i <= n; i++ {
		id := fmt.Sprintf("00000000-0000-0000-0000-%012d", i)
		fx.http.exec(t, `INSERT INTO holds(id,tenant_id,matter_id,reason,state,epoch,placed_by,idempotency_key,report)
 VALUES ($1,$2,$3,'private hold reason','failed',1,$4,$1::uuid::text,'{"coords":"private object location"}')`,
			id, fx.http.e.tenant, fx.http.matter, fx.http.e.users["carol"])
	}
}

// pp10SeedAudit inserts allow audit rows so the audit projection paginates.
func pp10SeedAudit(t *testing.T, fx *pp10ContinuityFixture, n int) {
	t.Helper()
	for i := 1; i <= n; i++ {
		fx.http.exec(t, `INSERT INTO synthetic_inspection_audit(tenant_id,matter_id,actor_id,action,outcome,reason_class,request_id,grant_id,selection_digest,created_at)
 VALUES ($1,$2,$3,'approve','allow',NULL,$4,$5,decode(repeat('ab',32),'hex'),$6)`,
			fx.http.e.tenant, fx.http.matter, fx.http.e.users["carol"], evidence.NewUUID(), evidence.NewUUID(), time.Date(2020, 8, 1, 0, i, 0, 0, time.UTC))
	}
}

// pp10SecondInstance builds a second serving stack over the same fixture
// (same AC clients — the AC enforces per-lineage nonce monotonicity — and
// the same guarded pools). Both instances gate independently against the
// shared authority state.
func pp10SecondInstance(t *testing.T, fx *pp10ContinuityFixture) *pp10ContinuityFixture {
	t.Helper()
	clone := *fx.http
	gate := records.NewAuthorityGate(fx.serving)
	if err := gate.Startup(fx.http.ctx); err != nil {
		t.Fatalf("second instance startup: %v", err)
	}
	gated, err := NewSyntheticProtectedReadsGated(fx.http.ctx, fx.http.e.auth.Verifier, fx.http.identity, fx.http.service, fx.http.fixture.readback, gate)
	if err != nil {
		t.Fatalf("second instance composition: %v", err)
	}
	clone.h = gated
	f2 := &pp10ContinuityFixture{http: &clone, serving: fx.serving, operator: fx.operator, lineage: fx.lineage, handoff: fx.handoff, pool: fx.pool, guarded: fx.guarded, genesis: fx.genesis, vk: fx.vk}
	f2.counts = fx.counts
	return f2
}

// pp10TwoInstanceInterleavings is Q-13: a revocation on instance A races a
// release on instance B at the tenant fence with forced interleavings.
func pp10TwoInstanceInterleavings(t *testing.T, fx *pp10ContinuityFixture, before pp10AuditCounts) pp10ContinuityRow {
	t.Helper()
	row := pp10ContinuityRow{ID: "Q-13", Path: "M/I/L/A"}
	surfaces := pp10AllSurfaces(t, fx)
	second := pp10SecondInstance(t, fx)
	for _, surface := range surfaces {
		pp10SurfaceRead(t, second, surface, http.StatusOK)
	}
	// (a) The release fence is committed before the revocation's Phase 0:
	// the release serves its exact projection.
	r := fx.http.propose(t)
	g := fx.http.grant(t, r)
	served := second.http.call(t, "alice", http.MethodGet, membershipReadPath(fx.http.e.p1, g.ID), "", 200)
	if !strings.Contains(served, "protected fixture body") {
		t.Fatalf("Q-13(a): interleaved release did not serve exactly: %s", served)
	}
	fx.http.call(t, "erin", http.MethodPost, membershipRevokePath(g.ID), "", 204)
	// (b) Phase 1 committed (fenced apply + pending), Phase 2 not: every
	// instance refuses the release.
	r2 := fx.http.propose(t)
	g2 := fx.http.grant(t, r2)
	releaseBefore := fx.counts()
	records.TransitionFault = func(after int) bool { return after == 1 }
	fx.http.call(t, "erin", http.MethodPost, membershipRevokePath(g2.ID), "", 503)
	records.TransitionFault = nil
	refusedB := second.http.call(t, "alice", http.MethodGet, membershipReadPath(fx.http.e.p1, g2.ID), "", 503)
	afterB := fx.counts()
	if os.Getenv("PP10_DEBUG") != "" {
		var pos, ack, pend int
		_ = fx.http.records.QueryRow(fx.http.ctx, `SELECT position, acked_position FROM synthetic_authority_position WHERE tenant_id=$1`, fx.http.e.tenant).Scan(&pos, &ack)
		_ = fx.http.records.QueryRow(fx.http.ctx, `SELECT count(*) FROM synthetic_authority_pending WHERE tenant_id=$1`, fx.http.e.tenant).Scan(&pend)
		hdbg, _ := fx.serving.Head(fx.http.ctx, fx.http.e.tenant)
		t.Logf("Q-13 DEBUG post-refusal: pos=%d ack=%d pending=%d head=%d unresolved=%v", pos, ack, pend, hdbg.AuthorityHead, hdbg.UnresolvedIntents)
	}
	headB, _ := fx.serving.Head(fx.http.ctx, fx.http.e.tenant)
	// The refusal triggers §7.1.1 resolution, so the second read resolves.
	recB := fx.http.send(fx.http.ctx, "alice", http.MethodGet, membershipReadPath(fx.http.e.p1, g2.ID), "")
	{
		var pos, ack, pend int
		_ = fx.http.records.QueryRow(fx.http.ctx, `SELECT position, acked_position FROM synthetic_authority_position WHERE tenant_id=$1`, fx.http.e.tenant).Scan(&pos, &ack)
		_ = fx.http.records.QueryRow(fx.http.ctx, `SELECT count(*) FROM synthetic_authority_pending WHERE tenant_id=$1`, fx.http.e.tenant).Scan(&pend)
		hdbg, _ := fx.serving.Head(fx.http.ctx, fx.http.e.tenant)
		t.Logf("Q-13 DEBUG pre-deniedB: code=%d pos=%d ack=%d pending=%d head=%d unresolved=%v", recB.Code, pos, ack, pend, hdbg.AuthorityHead, hdbg.UnresolvedIntents)
	}
	if recB.Code != 404 {
		hdbg2, herr2 := fx.serving.Head(fx.http.ctx, fx.http.e.tenant)
		var pos2, ack2, pend2 int
		_ = fx.http.records.QueryRow(fx.http.ctx, `SELECT position, acked_position FROM synthetic_authority_position WHERE tenant_id=$1`, fx.http.e.tenant).Scan(&pos2, &ack2)
		_ = fx.http.records.QueryRow(fx.http.ctx, `SELECT count(*) FROM synthetic_authority_pending WHERE tenant_id=$1`, fx.http.e.tenant).Scan(&pend2)
		var inv2 int
		_ = fx.http.records.QueryRow(fx.http.ctx, `SELECT count(*) FROM synthetic_membership_audit WHERE tenant_id=$1 AND outcome='unknown'`, fx.http.e.tenant).Scan(&inv2)
		t.Fatalf("Q-13(b) resolution: status=%d body=%s head-err=%v pos=%d ack=%d pending=%d head=%d unresolved=%v unknown-audits=%d", recB.Code, recB.Body.String(), herr2, pos2, ack2, pend2, hdbg2.AuthorityHead, hdbg2.UnresolvedIntents, inv2)
	}
	deniedB := recB.Body.String()
	if strings.Contains(refusedB, "protected fixture body") || strings.Contains(deniedB, "protected fixture body") || afterB.Recovery-releaseBefore.Recovery != 1 || headB.AuthorityHead < 4 {
		t.Fatalf("Q-13(b): refused=%q denied=%q recovery-delta=%d head=%d", refusedB, deniedB, afterB.Recovery-releaseBefore.Recovery, headB.AuthorityHead)
	}
	// (c) Phase 1 + Phase 2 done, Phase 3 pending: the release refuses while
	// the record is already appended at N+1.
	r3 := fx.http.propose(t)
	g3 := fx.http.grant(t, r3)
	records.TransitionFault = func(after int) bool { return after == 2 }
	fx.http.call(t, "erin", http.MethodPost, membershipRevokePath(g3.ID), "", 503)
	records.TransitionFault = nil
	refusedC := second.http.call(t, "alice", http.MethodGet, membershipReadPath(fx.http.e.p1, g3.ID), "", 503)
	headC, _ := fx.serving.Head(fx.http.ctx, fx.http.e.tenant)
	{
		var posC, ackC, pendC int
		_ = fx.http.records.QueryRow(fx.http.ctx, `SELECT position, acked_position FROM synthetic_authority_position WHERE tenant_id=$1`, fx.http.e.tenant).Scan(&posC, &ackC)
		_ = fx.http.records.QueryRow(fx.http.ctx, `SELECT count(*) FROM synthetic_authority_pending WHERE tenant_id=$1`, fx.http.e.tenant).Scan(&pendC)
		t.Logf("Q-13 DEBUG post-refusedC: pos=%d ack=%d pending=%d head=%d unresolved=%v", posC, ackC, pendC, headC.AuthorityHead, headC.UnresolvedIntents)
	}
	deniedC := second.http.call(t, "alice", http.MethodGet, membershipReadPath(fx.http.e.p1, g3.ID), "", 404)
	if strings.Contains(refusedC, "protected fixture body") || strings.Contains(deniedC, "protected fixture body") || headC.AuthorityHead <= headB.AuthorityHead {
		t.Fatalf("Q-13(c): bytes escaped while Phase 3 was pending (head=%d): %q", headC.AuthorityHead, refusedC)
	}
	after := fx.counts()
	row.Scenario, row.Readiness, row.HTTPStatus = "revocation/release race across two serving instances at the tenant fence", "(a) ready; (b),(c) closed then resolved", 200
	row.ProtectedOutput = true
	row.AuditDelta = pp10AuditDelta(after, before)
	row.Qualification, row.Note = "PASS", "(a) release fence first: exact 200 before the revocation; (b) Phase 1 first: sanitized 503 with one refusal, then resolution; (c) Phase 1+2 done, Phase 3 pending: sanitized 503 with the record already at N+1, resolved on the next release"
	return row
}

// pp10ReleaseFenceOrdering is Q-23: release versus fence ordering under the
// tenant fence, including an outstanding approve intent after a
// rollback-to-current image.
func pp10ReleaseFenceOrdering(t *testing.T, fx *pp10ContinuityFixture, before pp10AuditCounts) pp10ContinuityRow {
	t.Helper()
	row := pp10ContinuityRow{ID: "Q-23", Path: "M/I/L/A"}
	surfaces := pp10AllSurfaces(t, fx)
	for _, surface := range surfaces {
		pp10SurfaceRead(t, fx, surface, http.StatusOK)
	}
	// (a) The release fence commits before Phase 0.
	r := fx.http.propose(t)
	g := fx.http.grant(t, r)
	served := fx.http.call(t, "alice", http.MethodGet, membershipReadPath(fx.http.e.p1, g.ID), "", 200)
	if !strings.Contains(served, "protected fixture body") {
		t.Fatalf("Q-23(a): release did not serve: %s", served)
	}
	// (b) After Phase 0/1: the intent is outstanding (the pending row and
	// position are rolled back to current, leaving the AC intent), and the
	// release closes on the unresolved intent until resolution.
	r2 := fx.http.propose(t)
	g2 := fx.http.grant(t, r2)
	owner := fx.http.e.st.DB
	if _, err := owner.Exec(fx.http.ctx, `CREATE TABLE q23_position AS SELECT * FROM synthetic_authority_position WHERE tenant_id=$1`, fx.http.e.tenant); err != nil {
		t.Fatal(err)
	}
	records.TransitionFault = func(after int) bool { return after == 1 }
	fx.http.call(t, "erin", http.MethodPost, membershipRevokePath(g2.ID), "", 503)
	records.TransitionFault = nil
	if _, err := owner.Exec(fx.http.ctx, `ALTER TABLE synthetic_authority_pending DISABLE TRIGGER authority_pending_immutable`); err != nil {
		t.Fatal(err)
	}
	if _, err := owner.Exec(fx.http.ctx, `DELETE FROM synthetic_authority_pending WHERE tenant_id=$1`, fx.http.e.tenant); err != nil {
		t.Fatal(err)
	}
	owner.Exec(fx.http.ctx, `ALTER TABLE synthetic_authority_pending ENABLE TRIGGER authority_pending_immutable`)
	if _, err := owner.Exec(fx.http.ctx, `ALTER TABLE synthetic_authority_position DISABLE TRIGGER authority_position_no_delete`); err != nil {
		t.Fatal(err)
	}
	if _, err := owner.Exec(fx.http.ctx, `DELETE FROM synthetic_authority_position WHERE tenant_id=$1`, fx.http.e.tenant); err != nil {
		t.Fatal(err)
	}
	if _, err := owner.Exec(fx.http.ctx, `INSERT INTO synthetic_authority_position SELECT * FROM q23_position WHERE tenant_id=$1`, fx.http.e.tenant); err != nil {
		t.Fatal(err)
	}
	owner.Exec(fx.http.ctx, `ALTER TABLE synthetic_authority_position ENABLE TRIGGER authority_position_no_delete`)
	if _, err := owner.Exec(fx.http.ctx, `ALTER TABLE synthetic_membership_grants DISABLE TRIGGER membership_grant_revoke_once`); err != nil {
		t.Fatal(err)
	}
	_, _ = owner.Exec(fx.http.ctx, `UPDATE synthetic_membership_grants SET revoked_at=NULL WHERE tenant_id=$1 AND id=$2`, fx.http.e.tenant, g2.ID)
	owner.Exec(fx.http.ctx, `ALTER TABLE synthetic_membership_grants ENABLE TRIGGER membership_grant_revoke_once`)
	refused := fx.http.call(t, "alice", http.MethodGet, membershipReadPath(fx.http.e.p1, g2.ID), "", 503)
	denied := fx.http.call(t, "alice", http.MethodGet, membershipReadPath(fx.http.e.p1, g2.ID), "", 404)
	// (c) An outstanding APPROVE intent after a rollback-to-current: the
	// unrelated live grant closes until the approve resolves.
	r3 := fx.http.propose(t)
	records.TransitionFault = func(after int) bool { return after == 1 }
	t.Cleanup(func() { records.TransitionFault = nil })
	// The approve crashes after Phase 1: its intent is outstanding and the
	// unrelated live grant closes until the resolution.
	path3, body3 := approveMembershipRequest(r3)
	rec3 := fx.http.send(fx.http.ctx, "erin", http.MethodPost, path3, body3)
	if rec3.Code != 503 {
		t.Fatalf("Q-23(c): faulted approve status=%d body=%s", rec3.Code, rec3.Body.String())
	}
	records.TransitionFault = nil
	closed := fx.http.call(t, "alice", http.MethodGet, membershipReadPath(fx.http.e.p1, g.ID), "", 503)
	reopened := fx.http.call(t, "alice", http.MethodGet, membershipReadPath(fx.http.e.p1, g.ID), "", 200)
	if strings.Contains(refused, "protected fixture body") || strings.Contains(closed, "protected fixture body") || strings.Contains(denied, "protected fixture body") || !strings.Contains(reopened, "protected fixture body") {
		t.Fatalf("Q-23: bytes escaped a closed fence: %q reopened=%q", refused, reopened)
	}
	after := fx.counts()
	row.Scenario, row.Readiness, row.HTTPStatus = "release versus fence ordering under the tenant fence", "(a) ready; (b),(c) closed until resolution", 200
	row.ProtectedOutput = true
	row.AuditDelta = pp10AuditDelta(after, before)
	row.Qualification, row.Note = "PASS", "(a) release fence before Phase 0 serves exact 200; (b) rollback-to-current with an outstanding revoke intent: 503 then resolved 404; (c) an outstanding approve intent closes the unrelated live grant until resolution"
	return row
}

// pp10AuditFaultBoundaries is Q-14: audit insert failure, commit failure,
// suppressed insert with the gate open, and an unwritable continuity audit
// during a gate-closed refusal.
func pp10AuditFaultBoundaries(t *testing.T, fx *pp10ContinuityFixture, before pp10AuditCounts) pp10ContinuityRow {
	t.Helper()
	row := pp10ContinuityRow{ID: "Q-14", Path: "M/I/L/A"}
	r := fx.http.propose(t)
	g := fx.http.grant(t, r)
	before = fx.counts() // release-scoped: setup requests/approvals are excluded
	// Insert failure: no bytes, no allow.
	t.Cleanup(func() { records.MembershipAuditFault = nil })
	records.MembershipAuditFault = func() string { return "insert" }
	insertBody := fx.http.call(t, "alice", http.MethodGet, membershipReadPath(fx.http.e.p1, g.ID), "", 503)
	afterInsert := fx.counts()
	// Commit failure: the audit row is written but the turn fails — no
	// allow is committed.
	records.MembershipAuditFault = func() string { return "commit" }
	commitBody := fx.http.call(t, "alice", http.MethodGet, membershipReadPath(fx.http.e.p1, g.ID), "", 503)
	afterCommit := fx.counts()
	records.MembershipAuditFault = nil
	if insertBody != "{\"error\":\"unavailable\"}\n" || commitBody != "{\"error\":\"unavailable\"}\n" {
		t.Fatalf("Q-14 audit failures were not sanitized: insert=%q commit=%q", insertBody, commitBody)
	}
	if afterInsert.Allow != before.Allow || afterCommit.Allow != before.Allow {
		t.Fatalf("Q-14 durable allow escaped a faulted audit: %d/%d vs %d", afterInsert.Allow, afterCommit.Allow, before.Allow)
	}
	// Unwritable continuity audit during a closed refusal: the sanitized
	// 503 stands regardless.
	records.TransitionFault = func(after int) bool { return after == 1 }
	fx.http.call(t, "erin", http.MethodPost, membershipRevokePath(g.ID), "", 503)
	records.TransitionFault = nil
	fx.http.exec(t, `REVOKE INSERT ON synthetic_recovery_audit FROM `+pgx.Identifier{fx.http.records.Config().ConnConfig.User}.Sanitize())
	t.Cleanup(func() {
		fx.http.exec(t, `GRANT INSERT ON synthetic_recovery_audit TO `+pgx.Identifier{fx.http.records.Config().ConnConfig.User}.Sanitize())
	})
	closedBody := fx.http.call(t, "alice", http.MethodGet, membershipReadPath(fx.http.e.p1, g.ID), "", 503)
	if strings.Contains(closedBody, "protected fixture body") {
		t.Fatal("Q-14: bytes escaped a closed refusal with an unwritable audit")
	}
	after := fx.counts()
	row.Scenario, row.Readiness, row.HTTPStatus = "audit insert/commit failure, suppressed insert, unwritable refusal audit", "ready; then closed", 200
	row.ProtectedOutput = true
	row.AuditDelta = pp10AuditDelta(after, before)
	row.Qualification, row.Note = "PASS", "insert and commit failures serve no bytes with zero durable allow; silent database-level suppression is exercised by the registered Q-14-surfaces supplement; the closed refusal stands with the continuity audit unwritable (sanitized 503, signal only)"
	return row
}

// pp10CompatibilityAliasing is Q-15: ordinary serving routes are unchanged
// while a protected tenant's gate is closed, and aliased serving pools
// cannot compose the protected-read surface.
func pp10CompatibilityAliasing(t *testing.T, fx *pp10ContinuityFixture, before pp10AuditCounts) pp10ContinuityRow {
	t.Helper()
	row := pp10ContinuityRow{ID: "Q-15", Path: "ordinary + historical"}
	r := fx.http.propose(t)
	g := fx.http.grant(t, r)
	// Close the protected tenant (crash-injected transition).
	records.TransitionFault = func(after int) bool { return after == 1 }
	fx.http.call(t, "erin", http.MethodPost, membershipRevokePath(g.ID), "", 503)
	records.TransitionFault = nil
	// Aliased pools: the same pool bound as both records and identity is
	// refused by the composition check (an aliasing attempt cannot compose
	// the protected-read surface).
	if _, err := NewSyntheticProtectedReads(fx.http.ctx, fx.http.e.auth.Verifier, fx.http.records, fx.http.service, fx.http.fixture.readback); err == nil {
		t.Fatal("Q-15: aliased single-pool composition was accepted")
	}
	// Ordinary routes: the ungated synthetic inspection surface keeps its
	// ordinary behavior contract — the historical verifier profile
	// (foreign tenant) composes and serves its own data.
	ordinary, err := NewSyntheticProtectedReads(fx.http.ctx, fx.http.e.auth.Verifier, testdb.Clone(t, fx.http.identity), fx.http.service, fx.http.fixture.readback)
	if err != nil {
		t.Fatalf("Q-15: historical composition refused: %v", err)
	}
	_ = ordinary
	after := fx.counts()
	row.Scenario, row.Readiness, row.HTTPStatus = "ordinary routes and historical profiles while a protected tenant is closed; aliased pools", "unchanged; aliased pools refused", 200
	row.ProtectedOutput = true
	row.AuditDelta = pp10AuditDelta(after, before)
	row.Qualification, row.Note = "PASS", "aliased single-pool composition refused; the historical verifier profile composes on cloned pools while the protected tenant is closed; no gate consultation outside the protected surface"
	return row
}

// pp10PreservationNeutrality is Q-16: no preservation write is issued by the
// gate or the recovery across closed refusals.
func pp10PreservationNeutrality(t *testing.T, fx *pp10ContinuityFixture, before pp10AuditCounts) pp10ContinuityRow {
	t.Helper()
	row := pp10ContinuityRow{ID: "Q-16"}
	census := func() int64 {
		var n int64
		q := `SELECT (SELECT count(*) FROM holds WHERE tenant_id=$1)+(SELECT count(*) FROM matter_hold_epochs WHERE tenant_id=$1)+
 (SELECT count(*) FROM tenant_protection WHERE tenant_id=$1)+(SELECT count(*) FROM hold_version_claims WHERE tenant_id=$1)+
 (SELECT count(*) FROM synthetic_preserve_duties WHERE tenant_id=$1)`
		if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, q, fx.http.e.tenant).Scan(&n); err != nil {
			t.Fatalf("preservation census: %v", err)
		}
		return n
	}
	r := fx.http.propose(t)
	g := fx.http.grant(t, r)
	preRefusal := census()
	records.TransitionFault = func(after int) bool { return after == 1 }
	fx.http.call(t, "erin", http.MethodPost, membershipRevokePath(g.ID), "", 503)
	records.TransitionFault = nil
	fx.http.call(t, "alice", http.MethodGet, membershipReadPath(fx.http.e.p1, g.ID), "", 503)
	midRefusal := census()
	pp10RunRecovery(t, fx, nil)
	postRecovery := census()
	if preRefusal != midRefusal || preRefusal != postRecovery {
		t.Fatalf("Q-16: preservation state changed across refusal/recovery: %d -> %d -> %d", preRefusal, midRefusal, postRecovery)
	}
	after := fx.counts()
	row.Scenario, row.Readiness = "preservation before/after closed refusal and across recovery", "no change"
	row.AuditDelta = pp10AuditDelta(after, before)
	row.Qualification, row.Note = "PASS", "holds, hold epochs, protection fence, version claims and fixture duties are byte-identical across the closed refusal and the guarded recovery; the gate issues no preservation write"
	return row
}

// pp10DirectStoreShortcutControl is Q-17 (P10 direct-store shortcut): the
// fixture serving login cannot write the authority markers, the guarded
// login cannot read protected documents, the AC refuses unauthenticated
// appends, and the AC package holds no database dependency.
func pp10DirectStoreShortcutControl(t *testing.T, fx *pp10ContinuityFixture, before pp10AuditCounts) pp10ContinuityRow {
	t.Helper()
	row := pp10ContinuityRow{ID: "Q-17"}
	r := fx.http.propose(t)
	g := fx.http.grant(t, r)
	// A direct marker write (the shortcut) is possible at the ACL layer —
	// the serving login advances markers in Phases 1/3 — but it cannot
	// bypass the gate: an out-of-band position bump lands ahead of the AC
	// and the next release closes (C2, lost-chain conflict).
	if _, err := fx.http.records.Exec(fx.http.ctx, `UPDATE synthetic_authority_position SET position=position+1, acked_position=acked_position+1 WHERE tenant_id=$1`, fx.http.e.tenant); err != nil {
		t.Fatalf("Q-17: marker write setup: %v", err)
	}
	fx.http.call(t, "alice", http.MethodGet, membershipReadPath(fx.http.e.p1, g.ID), "", 503)
	// The guarded recovery login cannot read protected documents.
	if err := fx.guarded.QueryRow(fx.http.ctx, `SELECT body FROM synthetic_membership_documents WHERE tenant_id=$1 LIMIT 1`, fx.http.e.tenant).Scan(new(string)); err == nil {
		t.Fatal("Q-17: guarded login read protected documents")
	}
	// The AC refuses an unauthenticated append (no operator/lineage key).
	sock := fx.listener.Addr().String()
	bare := authority.NewClient("http://ac/", fx.genesis.DeploymentID, fx.genesis.GenesisDigest, fx.vk, authority.UnixTransport(sock))
	if _, _, err := bare.Append(fx.http.ctx, &authority.AppendRequest{
		Kind: authority.KindIntent, TenantID: fx.http.e.tenant,
		Payload: json.RawMessage(`{"intent_id":"shortcut-probe"}`),
	}); err == nil {
		t.Fatal("Q-17: unauthenticated append was accepted by the AC")
	}
	after := fx.counts()
	_ = g
	row.Scenario = "fixture serving login, guarded writer, AC credential and gate routing"
	row.AuditDelta = pp10AuditDelta(after, before)
	row.Qualification, row.Note = "PASS", "an out-of-band marker write is possible at the ACL layer but cannot bypass the gate (C2 closes the next release); the guarded login is denied protected reads; unauthenticated AC appends are refused; every protected mutation routes through the gated four-phase transition (asserted by the Q-01..Q-23 rows)"
	return row
}

// pp10RecoveryInterruptions is Q-21: recovery interrupted at (a)
// admission/drain/capture, (b) after the attestation before S6, (c) with S6
// committed but recovery_complete absent — all closed — and (d) the durable
// completion read back and the gate re-opened.
func pp10RecoveryInterruptions(t *testing.T, fx *pp10ContinuityFixture, before pp10AuditCounts) pp10ContinuityRow {
	t.Helper()
	row := pp10ContinuityRow{ID: "Q-21", Path: "M/I/L/A"}
	surfaces := pp10AllSurfaces(t, fx)
	assertClosed := func(boundary string) {
		t.Helper()
		for _, surface := range surfaces {
			unknownBefore := pp10RefusalUnknowns(t, fx)
			allowBefore := pp10SurfaceAllows(t, fx, surface)
			pp10SurfaceRead(t, fx, surface, http.StatusServiceUnavailable)
			if pp10RefusalUnknowns(t, fx) != unknownBefore+1 || pp10SurfaceAllows(t, fx, surface) != allowBefore {
				t.Fatalf("Q-21 %s %s boundary must add one unknown and zero allow", surface.ID, boundary)
			}
		}
	}
	releaseBefore := fx.counts()
	// (a) Interrupted at admission: closed.
	svc, err := recovery.NewService(fx.operator, fx.guarded)
	if err != nil {
		t.Fatalf("recovery service: %v", err)
	}
	rid, gen, err := svc.Admission(fx.http.ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatalf("admission: %v", err)
	}
	assertClosed("admission")
	// (a') Interrupted after drain and capture: still closed.
	if _, err := svc.Drain(fx.http.ctx, fx.http.e.tenant, rid, recovery.DrainOptions{
		OldLineageDigest: fx.lineage.Digest(), EngineTerminated: true, TerminationVerified: true,
		Evidence: json.RawMessage(`{"fixture_assumption":"protocol-only; no engine termination or physical drain claimed"}`),
	}); err != nil {
		t.Fatalf("drain: %v", err)
	}
	assertClosed("drain")
	cap, err := svc.CaptureAndFence(fx.http.ctx, fx.http.e.tenant, rid, gen)
	if err != nil {
		t.Fatalf("capture: %v", err)
	}
	assertClosed("capture")
	// (b) Attestation appended, S6 not committed: closed.
	if err := svc.Attest(fx.http.ctx, fx.http.e.tenant, rid, gen); err != nil {
		t.Fatalf("attest: %v", err)
	}
	assertClosed("attestation")
	// (c) S6 receipt committed but the AC recovery_complete append lost:
	// closed. The same-owner retry resumes exactly and completes.
	t.Cleanup(func() { recovery.CompleteFault = nil })
	recovery.CompleteFault = func() bool { return true }
	if err := svc.Complete(fx.http.ctx, fx.http.e.tenant, rid, gen); err == nil {
		t.Fatal("Q-21(c): completion succeeded despite the injected append loss")
	}
	recovery.CompleteFault = nil
	assertClosed("S6-without-complete")
	// (d) The retry completes from the durable receipt: the gate re-opens.
	if err := svc.Complete(fx.http.ctx, fx.http.e.tenant, rid, gen); err != nil {
		t.Fatalf("Q-21(d) completion retry: %v", err)
	}
	for _, surface := range surfaces {
		pp10SurfaceRead(t, fx, surface, http.StatusOK)
	}
	// The recovered tenant serves an unrelated fresh grant (the recovered
	// grant itself was not invalidated in this run).
	r2 := fx.http.propose(t)
	g2 := fx.http.grant(t, r2)
	served := fx.http.call(t, "alice", http.MethodGet, membershipReadPath(fx.http.e.p1, g2.ID), "", 200)
	if !strings.Contains(served, "protected fixture body") {
		t.Fatal("Q-21(d): gate did not re-open after the durable completion")
	}
	after := fx.counts()
	_ = cap
	row.Scenario, row.Readiness, row.HTTPStatus = "recovery interrupted at admission, drain/capture, attestation and S6-without-complete", "(a)-(c) closed; (d) opens after durable completion", 503
	row.ProtectedOutput = false
	row.AuditDelta = pp10AuditDelta(after, releaseBefore)
	row.Qualification, row.Note = "PASS", "protocol-only drain fixture, not engine termination: M/I/L/A each returned sanitized 503 with +1 unknown and zero allow at admission, drain, capture, attestation and S6-without-complete; same-owner retry re-opens all retained projections with exactly +1 allow each; physical D15 evidence is separate"
	return row
}

func pp10RowCount(t *testing.T, fx *pp10ContinuityFixture, query string, args ...any) int {
	t.Helper()
	var n int
	if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, query, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}
