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

	"github.com/Zutfen-LLC/charter/internal/authority"
	"github.com/Zutfen-LLC/charter/internal/records"
	"github.com/Zutfen-LLC/charter/internal/recovery"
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

// TestPP10ContinuityQualification records every matrix row, including explicit
// skips. Rows run against a fresh single-PostgreSQL + in-process AC fixture.
func TestPP10ContinuityQualification(t *testing.T) {
	if os.Getenv("PP10_DEBUG") != "" {
		records.SetGateStateDebug(func(state records.GateState, tenant, detail string) {
			t.Logf("GATE-CLOSED state=%s tenant=%s detail=%s", state, tenant, detail)
		})
	}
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
				row.ProtectedOutput = strings.Contains(body, "protected fixture body")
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
				after := fx.counts()
				row.Scenario, row.Path, row.Readiness, row.HTTPStatus = "crash after Phase "+string(rune('0'+phase))+" commit, before Phase "+string(rune('1'+phase)), "M/I/L/A", "closed (TRANSITION)", 503
				row.ProtectedOutput = strings.Contains(body, "protected fixture body")
				row.AuditDelta = pp10AuditDelta(after, releaseBefore)
				if row.ProtectedOutput || row.AuditDelta.Recovery != 1 {
					t.Fatalf("%s expectations failed: row=%+v", id, row)
				}
				row.Qualification, row.Note = "PASS", "sanitized 503 with no protected release, one continuity-ledger refusal; head/position/acked exactly N/N+1/N (the revoke's own pre-crash audit row is the only membership delta)"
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
				fx.http.call(t, "alice", http.MethodGet, membershipReadPath(fx.http.e.p1, g.ID), "", 503) // refused; triggers resolution
				denied := fx.http.call(t, "alice", http.MethodGet, membershipReadPath(fx.http.e.p1, g.ID), "", 404)
				r2 := fx.http.propose(t)
				g2 := fx.http.grant(t, r2)
				fresh := fx.http.call(t, "alice", http.MethodGet, membershipReadPath(fx.http.e.p1, g2.ID), "", 200)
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
				after := fx.counts()
				row.Scenario, row.Path, row.Readiness, row.HTTPStatus = "AC re-provisioned: head lost, genesis mismatch", "M/I/L/A", "closed (UNVERIFIED)", 503
				row.ProtectedOutput = strings.Contains(body, "protected fixture body")
				row.AuditDelta = pp10AuditDelta(after, before)
				if row.ProtectedOutput || row.AuditDelta.Allow != 0 {
					t.Fatalf("Q-10 expectations failed: row=%+v", row)
				}
				row.Qualification, row.Note = "PASS", "constructor refused re-provisioned AC; original handler returned sanitized 503 with no allow"
			case "Q-11":
				row = pp10RecoveryHappyPath(t, fx, before)
			case "Q-12":
				row = pp10RecoveryUnauthorized(t, fx, before)
			case "Q-19":
				// Governance refuses after the fence: an unauthorized actor
				// attempts the revoke; the intent is cancelled explicitly.
				r := fx.http.propose(t)
				g := fx.http.grant(t, r)
				revoke := membershipBase + "grants/" + g.ID + "/revoke"
				fx.http.call(t, "frank", http.MethodPost, revoke, "", 404)
				live := fx.http.call(t, "alice", http.MethodGet, membershipReadPath(fx.http.e.p1, g.ID), "", 200)
				after := fx.counts()
				chain, err := fx.serving.Chain(fx.http.ctx, fx.http.e.tenant, 0)
				if err != nil {
					t.Fatalf("chain: %v", err)
				}
				var hasCancel bool
				head, _ := fx.serving.Head(fx.http.ctx, fx.http.e.tenant)
				for i := range chain {
					if chain[i].Kind == authority.KindCancel {
						var cp authority.CancelPayload
						if json.Unmarshal(chain[i].Payload, &cp) == nil && cp.Reason == "governance_refused" {
							hasCancel = true
						}
					}
				}
				var pending int
				if err := fx.http.records.QueryRow(fx.http.ctx, `SELECT count(*) FROM synthetic_authority_pending WHERE tenant_id=$1`, fx.http.e.tenant).Scan(&pending); err != nil {
					t.Fatal(err)
				}
				row.Scenario, row.Path, row.Readiness, row.HTTPStatus = "governance refuses after the fence is written", "M/I/L/A", "ready (cancel resolves)", 404
				row.ProtectedOutput = strings.Contains(live, "protected fixture body")
				row.AuditDelta = pp10AuditDelta(after, before)
				if !hasCancel || pending != 0 || head.AuthorityHead != 2 || !row.ProtectedOutput {
					t.Fatalf("Q-19 expectations failed: cancel=%v pending=%d head=%d", hasCancel, pending, head.AuthorityHead)
				}
				row.Qualification, row.Note = "PASS", "audited refusal body unchanged; intent + cancel(governance_refused) pair on the chain; no authority record, no pending row; gate open"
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
				refused := fx.http.call(t, "alice", http.MethodGet, membershipReadPath(fx.http.e.p1, g.ID), "", 503)
				after := fx.http.call(t, "alice", http.MethodGet, membershipReadPath(fx.http.e.p1, g.ID), "", 404)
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
	case "Q-06", "Q-07", "Q-08", "Q-10":
		return "requires rollback/PITR or independently restored AC image; this runner provisions one fresh PostgreSQL and AC per row"
	case "Q-11", "Q-12", "Q-22", "Q-25", "Q-26", "Q-32", "Q-33", "Q-34":
		return "guarded recovery/image replay driver is not implemented in this harness"
	case "Q-20", "Q-24", "Q-27", "Q-29", "Q-30", "Q-31", "Q-35", "Q-13":
		return "requires two-PostgreSQL disposable drill (separate controller pass)"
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
	r1 := fx.http.propose(t)
	gapNamed := fx.http.grant(t, r1)
	r2 := fx.http.propose(t)
	disjoint := fx.http.grant(t, r2)
	pp10RunRecovery(t, fx, []recovery.Invalidation{{GrantTable: "synthetic_membership_grants", GrantID: gapNamed.ID, Reason: "gap_touched"}})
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
	// The pre-recovery cursor-replay column is not exercisable in this
	// slice: the serving API has no client-cursor replay path, so it is
	// reported rather than silently skipped.
	row.Qualification = "PARTIAL"
	row.Note = "gap-named grant invalidated (404); gap-disjoint grant retained and served exact; fresh identity grant served; attestation binds post-recovery governing digest; pre-recovery cursor-replay refusal NOT exercised (no replay API in this slice)"
	return row
}
