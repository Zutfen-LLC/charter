//go:build pp10continuity && pp10drill

// SPDX-License-Identifier: Apache-2.0

// D-08-RECOVERY-PRINCIPAL-ISOLATION (Charter #74 r4, batch E3, row D-8.01
// cell 4): on the physical mTLS drill rig, the RECOVERY peer class — the
// guarded recovery writer login (member of charter_synthetic_recovery,
// provisioned by guardedWriterPool on pgA and recreated by
// scripts/pp10_drill.sh:280-288 on pgB) — must have no content read-through
// authority on serving paths and no effect authority, while independent
// trusted recovery authorization still requires the operator peer.
//
// Residual closed (topology/batch-selectors-r4.md §2 D-8.01 cell 4, line 140,
// classification NEW_FIXTURE_NEEDED): "recovery principal with no content
// read-through / no effect authority, executed on the mTLS rig".
//
// Expected refusals are derived from pinned source, not invented:
//   - migrations/0021_governing_authority_reads.sql:2-3: "This role can read
//     only authorization metadata; no protected content/effect tables are
//     granted." The exhaustive recovery-group grant surface is
//     migrations/0018_authority_continuity.sql:199-217,
//     0021:11-26, 0022_guarded_epoch_writer.sql:4-6, 0023:31-32 — no grant on
//     synthetic_membership_documents or holds (content; the serving records
//     login holds those SELECTs: internal/testdb/synthetic_runtime.go:48 and
//     internal/server/synthetic_membership_test.go:71), no INSERT on the
//     membership/read audit and grant tables, and no UPDATE outside the
//     explicitly granted columns. PostgreSQL therefore answers each probe
//     with SQLSTATE 42501 (insufficient_privilege) at executor permission
//     check, before any row is read or written.
//   - internal/authority/client.go:71-84: a client with no exactly-one peer
//     credential refuses locally before any network effect; the recovery
//     peer holds neither AC key.
//   - internal/authority/server.go:890-894 (authenticate): a peer with
//     neither a lineage nor an operator proof is answered HTTP 401
//     {"code":"unauthorized","detail":"exactly one peer class required"};
//     server.go:792-806 runs authenticate before any other append logic;
//     server.go:811-815: control records (recovery admission) require the
//     operator peer.
//   - internal/recovery/recovery.go:28-46 (NewService, "the operator-only
//     recovery surface ... PostgreSQL privileges must independently enforce
//     D-8") refuses a lineage-bound or unbound client with the pinned error
//     "recovery requires operator-class authority client" — the rig-level
//     execution of TestConstructorRequiresOperatorPeer
//     (internal/recovery/recovery_test.go:79).
//
// CONTROLLER-RULINGS-r4.md constraints 1-2 are honored: no Q-35 reserved-arm
// machinery (RACE, PG-UNKNOWN, SURFACES-LATER, HISTORICAL-GRANT, CRASH arms)
// is imported, copied, modified, enabled or executed — this row composes only
// the ordinary fixture, gate, product transitions and the operator-driven
// recovery admission; the row id and every helper below are new and
// lane-prefixed (e3/pp10E3/drillRowE3RecoveryIsolation), reusing existing
// non-reserved helpers by calling them only. The controller transplants and
// executes this row; this authoring lane does not run the rig.
package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Zutfen-LLC/charter/internal/authority"
	"github.com/Zutfen-LLC/charter/internal/recovery"
	"github.com/jackc/pgx/v5/pgconn"
)

func init() {
	pp10DrillExtensions = append(pp10DrillExtensions, struct {
		id string
		fn func(*testing.T, *drillRig) string
	}{"D-08-RECOVERY-PRINCIPAL-ISOLATION", drillRowE3RecoveryIsolation})
}

// pp10E3Custody carries the F-row custody contract state: the row registers
// its cleanup contract FIRST (t.Cleanup before any acquisition) so even a
// partial setup emits the machine-readable contract with cleanup_proven:false
// and the controller obligations (pattern:
// pp10continuity_fx_recovery_ready_drill_test.go:85-95).
type pp10E3Custody struct {
	row      string
	producer string
	events   []map[string]any
}

func (c *pp10E3Custody) record(t *testing.T, event map[string]any) {
	_ = t
	c.events = append(c.events, event)
}

// pp10E3Baseline is the exact authority and census state every recovery-peer
// refusal attempt must leave untouched.
type pp10E3Baseline struct {
	position, acked uint64
	head            authority.HeadInfo
	counts          pp10AuditCounts
}

func pp10E3CaptureBaseline(t *testing.T, fx *pp10ContinuityFixture) pp10E3Baseline {
	t.Helper()
	base := pp10E3Baseline{counts: fx.counts()}
	base.position, base.acked = drillMarkers(t, fx)
	head, err := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatalf("E3 baseline head read: %v", err)
	}
	base.head = head
	return base
}

func pp10E3RequireBaselineUnchanged(t *testing.T, fx *pp10ContinuityFixture, before pp10E3Baseline) {
	t.Helper()
	if position, acked := drillMarkers(t, fx); position != before.position || acked != before.acked {
		t.Fatalf("E3 recovery-peer attempts moved PostgreSQL authority markers: position=%d->%d acked=%d->%d", before.position, position, before.acked, acked)
	}
	head, err := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil || !reflect.DeepEqual(head, before.head) {
		t.Fatalf("E3 recovery-peer attempts changed the AC head: err=%v head=%+v want=%+v", err, head, before.head)
	}
	if after := fx.counts(); after != before.counts {
		t.Fatalf("E3 recovery-peer attempts changed the fixture census: before=%+v after=%+v", before.counts, after)
	}
}

// pp10E3RequireRecoveryClassDistinct proves the rig expresses a recovery-peer
// credential distinct from the serving runtime class before any boundary is
// asserted: the guarded pool logs in as a dedicated member of
// charter_synthetic_recovery (not the NOLOGIN group itself), the serving
// records login as a member of charter_synthetic_inspection, and the logins
// are distinct. A failure here is the STOP seam of the packet: the row must
// not claim a boundary between classes the rig cannot express.
func pp10E3RequireRecoveryClassDistinct(t *testing.T, fx *pp10ContinuityFixture) {
	t.Helper()
	var recoveryLogin string
	var recoveryMember, recoveryInspection, recoveryElevated bool
	if err := fx.guarded.QueryRow(fx.http.ctx, `SELECT session_user::text,
		pg_has_role(session_user,'charter_synthetic_recovery','MEMBER'),
		pg_has_role(session_user,'charter_synthetic_inspection','MEMBER'),
		(r.rolsuper OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication OR r.rolbypassrls)
		FROM pg_roles r WHERE r.rolname=session_user`).Scan(&recoveryLogin, &recoveryMember, &recoveryInspection, &recoveryElevated); err != nil {
		t.Fatalf("E3 recovery peer class readback: %v", err)
	}
	var servingLogin string
	var servingInspection, servingRecovery bool
	if err := fx.http.records.QueryRow(fx.http.ctx, `SELECT session_user::text,
		pg_has_role(session_user,'charter_synthetic_inspection','MEMBER'),
		pg_has_role(session_user,'charter_synthetic_recovery','MEMBER')
		FROM pg_roles r WHERE r.rolname=session_user`).Scan(&servingLogin, &servingInspection, &servingRecovery); err != nil {
		t.Fatalf("E3 serving peer class readback: %v", err)
	}
	if !recoveryMember || recoveryInspection || recoveryElevated || recoveryLogin == "charter_synthetic_recovery" {
		t.Fatalf("E3 rig recovery peer is not a dedicated non-elevated charter_synthetic_recovery member login: login=%s member=%t inspection=%t elevated=%t", recoveryLogin, recoveryMember, recoveryInspection, recoveryElevated)
	}
	if !servingInspection || servingRecovery {
		t.Fatalf("E3 rig serving peer is not a dedicated charter_synthetic_inspection member login: login=%s inspection=%t recovery=%t", servingLogin, servingInspection, servingRecovery)
	}
	if recoveryLogin == servingLogin {
		t.Fatal("E3 rig recovery and serving peer credentials are the same login")
	}
}

// pp10E3RequireSQLPermissionDenied fail-closes one recovery-peer probe: the
// statement must be refused at the PostgreSQL permission check with the exact
// SQLSTATE 42501 (insufficient_privilege) derived from the pinned grant
// surface; unexpected success or any other error shape is a hard failure
// quoting the observation verbatim.
func pp10E3RequireSQLPermissionDenied(t *testing.T, c *pp10E3Custody, fx *pp10ContinuityFixture, label, sql string, args ...any) {
	t.Helper()
	_, err := fx.guarded.Exec(fx.http.ctx, sql, args...)
	if err == nil {
		t.Fatalf("E3 %s: recovery peer executed a refused-class statement (no permission denial observed)", label)
	}
	var denied *pgconn.PgError
	if !errors.As(err, &denied) {
		t.Fatalf("E3 %s: recovery peer refusal was not a PostgreSQL class denial: %v", label, err)
	}
	if denied.Code != "42501" {
		t.Fatalf("E3 %s: recovery peer refusal carried SQLSTATE %q (want 42501 insufficient_privilege): message=%q", label, denied.Code, denied.Message)
	}
	c.record(t, map[string]any{"event": "sql-refusal", "probe": label, "sqlstate": denied.Code})
}

// pp10E3PostAppendNoPeer drives the exact wire request a recovery peer would
// send if it attempted an AC append: the rig's mTLS client transport with a
// zero peer credential (neither lineage nor operator proof). The AC must
// answer HTTP 401 unauthorized / "exactly one peer class required"
// (internal/authority/server.go:890-894, mapped by the writeErr table at
// :970-986); anything else — above all a 2xx — is a hard failure quoting the
// response verbatim.
func pp10E3PostAppendNoPeer(t *testing.T, r *drillRig, ctx context.Context, body []byte) (int, string) {
	t.Helper()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, r.acURL+"/append", strings.NewReader(string(body)))
	if err != nil {
		t.Fatalf("E3 zero-credential append request: %v", err)
	}
	request.Header.Set("Content-Type", "application/json")
	client := &http.Client{Transport: r.transport, Timeout: 10 * time.Second}
	response, err := client.Do(request)
	if err != nil {
		t.Fatalf("E3 zero-credential append transport: %v", err)
	}
	defer response.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if err != nil {
		t.Fatalf("E3 zero-credential append response read: %v", err)
	}
	return response.StatusCode, string(raw)
}

// drillRowE3RecoveryIsolation proves the D-8.01 cell 4 boundary on the
// physical mTLS rig: the recovery peer class has no content read-through on
// serving paths, no effect authority (database or AC), and independent
// trusted recovery authorization still requires the operator peer.
func drillRowE3RecoveryIsolation(t *testing.T, r *drillRig) string {
	custody := &pp10E3Custody{row: "D-08-RECOVERY-PRINCIPAL-ISOLATION", producer: os.Getenv("PP10_PRODUCER_SHA")}
	t.Cleanup(func() {
		contract := map[string]any{
			"version":      "pp10-e3-custody-v1",
			"row_id":       custody.row,
			"producer_sha": custody.producer,
			"controller_obligations": []string{
				"capture-exact-owned-acquisitions",
				"preserve-and-hash-evidence",
				"remove-only-exact-owned-resources",
				"verify-each-runtime-absence",
				"fail-closed-on-unknown",
			},
			"owned_resources": []string{
				"pp10 drill fixture schema and logins on pgA (harness-owned pools; the controller disposes the run's pgA/pgB volumes by identity)",
				"guarded recovery peer login (charter_syn_rcv_* member of charter_synthetic_recovery)",
				"operator-admitted recovery control slot deliberately left held on this row's own tenant (drillReconcile precedent: remains active/HOLD CLOSED, fence/pending rows intact)",
			},
			"cleanup_proven": false,
			"test_failed":    t.Failed(),
			"events":         custody.events,
		}
		data, err := json.MarshalIndent(contract, "", "  ")
		if err != nil {
			t.Errorf("E3 custody contract encoding: %v", err)
			return
		}
		t.Logf("E3_CUSTODY %s", data)
	})
	fx := newPP10DrillFixture(t, r, r.lineage)
	custody.record(t, map[string]any{"event": "fixture-ready", "tenant": fx.http.e.tenant})

	// The rig must express the two classes as distinct credentials before any
	// boundary claim (packet STOP seam).
	pp10E3RequireRecoveryClassDistinct(t, fx)
	custody.record(t, map[string]any{"event": "class-distinct"})

	// Positive content control, serving class (the machinery the refusals are
	// measured against): all four protected projections serve through the
	// product paths, and the serving records login reads the exact content
	// rows the recovery login will be refused.
	drillSeedHolds(t, fx, 5)
	surfaces := pp10AllSurfaces(t, fx)
	for _, surface := range surfaces {
		pp10SurfaceRead(t, fx, surface, http.StatusOK)
	}
	var title, documentBody string
	if err := fx.http.records.QueryRow(fx.http.ctx, `SELECT title,body FROM synthetic_membership_documents WHERE tenant_id=$1`, fx.http.e.tenant).Scan(&title, &documentBody); err != nil || documentBody != "protected fixture body" {
		t.Fatalf("E3 serving-class document content control failed: err=%v body=%q", err, documentBody)
	}
	var holdReason string
	var protectedReports int
	if err := fx.http.records.QueryRow(fx.http.ctx, `SELECT count(*) FROM holds WHERE tenant_id=$1 AND report->>'coords'='private object location'`, fx.http.e.tenant).Scan(&protectedReports); err != nil || protectedReports < 5 {
		t.Fatalf("E3 serving-class hold census control failed: err=%v rows=%d", err, protectedReports)
	}
	if err := fx.http.records.QueryRow(fx.http.ctx, `SELECT reason FROM holds WHERE tenant_id=$1 AND report->>'coords'='private object location' LIMIT 1`, fx.http.e.tenant).Scan(&holdReason); err != nil || holdReason != "private hold reason" {
		t.Fatalf("E3 serving-class hold content control failed: err=%v reason=%q", err, holdReason)
	}
	custody.record(t, map[string]any{"event": "serving-content-control", "surfaces": len(surfaces), "protected_reports": protectedReports})

	// Positive effect control, serving class: the lineage class appends a real
	// approve and revoke through the product path with exact +1 marker and
	// head arithmetic (Q-08/Q-06 precedent).
	effectRequest := fx.http.propose(t)
	effectGrant := fx.http.grant(t, effectRequest)
	preRevokePosition, preRevokeAcked := drillMarkers(t, fx)
	fx.http.call(t, "erin", http.MethodPost, membershipRevokePath(effectGrant.ID), "", http.StatusNoContent)
	postRevokePosition, postRevokeAcked := drillMarkers(t, fx)
	revokeHead, err := fx.serving.Head(fx.http.ctx, fx.http.e.tenant)
	if postRevokePosition != preRevokePosition+1 || postRevokeAcked != preRevokeAcked+1 || err != nil || revokeHead.AuthorityHead != postRevokeAcked {
		t.Fatalf("E3 serving-class effect control arithmetic mismatch: position=%d->%d acked=%d->%d head=%d err=%v", preRevokePosition, postRevokePosition, preRevokeAcked, postRevokeAcked, revokeHead.AuthorityHead, err)
	}
	custody.record(t, map[string]any{"event": "serving-effect-control", "head": revokeHead.AuthorityHead})

	// Independent trusted recovery authorization still requires the operator
	// peer (pinned NewService class gate, recovery.go:28-46; rig-level
	// TestConstructorRequiresOperatorPeer, recovery_test.go:79).
	recoveryClassClient := authority.NewClient(r.acURL, r.genesis.DeploymentID, r.genesis.GenesisDigest, r.vk, r.transport)
	if _, err := recovery.NewService(recoveryClassClient, fx.guarded); err == nil {
		t.Fatal("E3: recovery service accepted the recovery-class client with no AC peer credential")
	} else if err.Error() != "recovery requires operator-class authority client" {
		t.Fatalf("E3: unbound client NewService refusal not the pinned error: %q", err.Error())
	}
	if _, err := recovery.NewService(fx.serving, fx.guarded); err == nil {
		t.Fatal("E3: recovery service accepted the serving lineage client")
	} else if err.Error() != "recovery requires operator-class authority client" {
		t.Fatalf("E3: lineage client NewService refusal not the pinned error: %q", err.Error())
	}
	svc, err := recovery.NewService(fx.operator, fx.guarded)
	if err != nil {
		t.Fatalf("E3 operator-class recovery service: %v", err)
	}
	// Operator-class positive control: the operator peer alone appends the
	// control record (readback pattern: pp10continuity_q27_postdrain_census_drill_test.go:107-118).
	recoveryID, generation, err := svc.Admission(fx.http.ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatalf("E3 operator admission control: %v", err)
	}
	admitted, err := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil || !admitted.RecoveryActive || admitted.ControlSlot.Kind != "recovery" || admitted.ControlSlot.ID != recoveryID || admitted.ControlSlot.Generation != generation {
		t.Fatalf("E3 exact operator admission absent: err=%v slot=%+v", err, admitted.ControlSlot)
	}
	custody.record(t, map[string]any{"event": "operator-admission-control", "recovery_id": recoveryID, "generation": generation})

	// Baseline immediately before the refusal window: every recovery-peer
	// attempt below must leave markers, AC head (including the held control
	// slot) and the audit census byte-identical.
	base := pp10E3CaptureBaseline(t, fx)

	// (a) No content read-through: the recovery credential cannot read the
	// protected content the serving paths serve — expected SQLSTATE 42501,
	// derived from the pinned grant surface (no grant on these tables to
	// charter_synthetic_recovery; 0021:2-3).
	pp10E3RequireSQLPermissionDenied(t, custody, fx, "documents-content-read",
		`SELECT title,body FROM synthetic_membership_documents WHERE tenant_id=$1`, fx.http.e.tenant)
	pp10E3RequireSQLPermissionDenied(t, custody, fx, "holds-content-read",
		`SELECT reason,report FROM holds WHERE tenant_id=$1`, fx.http.e.tenant)

	// (b) No effect authority, database layer: fabricating an allow decision,
	// minting a read grant, or touching a non-granted approval column —
	// expected SQLSTATE 42501 per 0018:207-212/0021 (no INSERT on the
	// membership audit or read grant tables; UPDATE scoped to revoked_at only).
	pp10E3RequireSQLPermissionDenied(t, custody, fx, "membership-audit-append",
		`INSERT INTO synthetic_membership_audit(tenant_id,project_id,matter_id,actor_id,action,outcome) VALUES($1,$2,$3,$4,'use','allow')`,
		fx.http.e.tenant, fx.http.e.p1, fx.http.matter, fx.http.e.users["alice"])
	pp10E3RequireSQLPermissionDenied(t, custody, fx, "read-grant-append",
		`INSERT INTO synthetic_read_grants(tenant_id,request_id) VALUES($1,$2)`,
		fx.http.e.tenant, fx.http.e.p1)
	pp10E3RequireSQLPermissionDenied(t, custody, fx, "read-grant-approve-column",
		`UPDATE synthetic_read_grants SET approved_at=clock_timestamp() WHERE tenant_id=$1`, fx.http.e.tenant)

	// (b) No effect authority, AC layer, library path: the recovery peer holds
	// no AC peer credential; the client refuses locally before any network
	// effect (client.go:71-84).
	appendRequest := &authority.AppendRequest{
		Kind:      authority.KindRecoveryAdmission,
		TenantID:  fx.http.e.tenant,
		Admission: &authority.AdmissionBinding{Kind: "recovery", ID: recoveryID, Generation: generation},
	}
	if _, _, err := recoveryClassClient.Append(fx.http.ctx, appendRequest); err == nil {
		t.Fatal("E3: recovery-class client appended a control record to the AC")
	} else if !strings.Contains(err.Error(), "no exactly-one peer credential") {
		t.Fatalf("E3: recovery-class AC append refusal not the pinned client error: %v", err)
	}
	custody.record(t, map[string]any{"event": "client-append-refusal"})

	// (b) AC layer, wire path: even the raw bytes a recovery peer would send —
	// mTLS client, zero peer proof — are refused by the AC itself with the
	// pinned 401 unauthorized / exactly one peer class required
	// (server.go:890-894, authenticate first at :792-806).
	wireBody, err := json.Marshal(appendRequest)
	if err != nil {
		t.Fatalf("E3 zero-credential append encoding: %v", err)
	}
	status, responseBody := pp10E3PostAppendNoPeer(t, r, fx.http.ctx, wireBody)
	if status != http.StatusUnauthorized || !strings.Contains(responseBody, `"unauthorized"`) || !strings.Contains(responseBody, "exactly one peer class required") {
		t.Fatalf("E3: AC answered a zero-credential append with status=%d body=%q (want 401 unauthorized / exactly one peer class required)", status, responseBody)
	}
	custody.record(t, map[string]any{"event": "wire-append-refusal", "status": status})

	// Effect invariant: unchanged authority head, unchanged markers, unchanged
	// audit census — the refusal window had zero AC effect.
	pp10E3RequireBaselineUnchanged(t, fx, base)
	custody.record(t, map[string]any{"event": "census-unchanged"})

	t.Logf("E3_RECOVERY_ISOLATION PASS row=D-08-RECOVERY-PRINCIPAL-ISOLATION content_refused=2 db_effect_refused=3 ac_append_refused=2 operator_control=recovery-admission serving_control=M-I-L-A-documents-holds-revoke census_unchanged=true")
	return fmt.Sprintf("recovery principal isolation on the physical mTLS rig: the dedicated charter_synthetic_recovery member login was refused content read-through (synthetic_membership_documents and holds, SQLSTATE 42501) while the serving class served M/I/L/A plus the exact document/hold content and appended an exact +1 approve/revoke; the recovery peer could not fabricate a membership-audit allow, mint a read grant, or touch a non-granted approval column (SQLSTATE 42501) and held no AC peer credential — the client refused locally and the AC itself answered the raw zero-credential append 401 unauthorized / exactly one peer class required; authority head, markers, held recovery control slot and audit census stayed byte-identical across the refusal window; recovery authorization still required the operator peer (pinned NewService refusal for the unbound and lineage clients, exact operator admission readback, control slot deliberately left held); D-8.01 cell 4 content read-through and effect authority boundary executed — the historical-identity (A11) and separate-credential composition cells remain covered by their existing selectors")
}
