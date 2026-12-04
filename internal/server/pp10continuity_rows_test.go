//go:build pp10continuity

// SPDX-License-Identifier: Apache-2.0

package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/Zutfen-LLC/charter/internal/records"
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
