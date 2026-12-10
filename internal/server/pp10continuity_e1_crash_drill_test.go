//go:build pp10continuity && pp10drill

// SPDX-License-Identifier: Apache-2.0

// D-09 crash-boundary / crash-ancestry pair (Charter #74 r4, batch E1, rows
// D-9.01 cell 4 + D-11.01 cell 2; topology/batch-selectors-r4.md §4 lines
// 220/228, classification NEW_FIXTURE_NEEDED gate-dependent on Ruling 2).
//
// CONTROLLER-RULINGS-r4.md Ruling 2 authorizes this instrument as NEW rows
// distinct from the reserved Q-35 CRASH arm. Constraint 1 is honored: no
// Q-35 reserved-arm fixture machinery (RACE, PG-UNKNOWN, SURFACES-LATER,
// HISTORICAL-GRANT, CRASH arms) is imported, copied, modified, enabled or
// executed — the q35DropHandoffTerminal transport, handoff.AckFault and the
// handoff composition are NOT used. The Q-35-HANDOFF-TERMINAL-ACK
// dropped-reply seam (pp10continuity_q35_terminal_ack_drill_test.go:37-59)
// was read ONLY as the anchor for the boundary semantics "durable state
// committed before the acknowledgment, caller/terminal absent afterwards";
// the boundary instrumented here is the different, recovery-family seam the
// packet names: the S6-appended/pre-completion boundary documented by the
// accepted Q-21-S6-WITNESS row (pp10continuity_q21_s6_witness_drill_test.go
// :45-52, recovery.CompleteFault — internal/recovery/recovery.go:1179-1190,
// "the S6 receipt is committed but the AC recovery_complete append is lost").
//
// Crash design WITHOUT script changes (scripts/pp10_drill.sh stays
// byte-identical at f130b054df800ffd9b823b5818cbc127659e87b1):
//
//	Invocation A (D-09-CRASH-BOUNDARY, row alone, expected non-zero exit BY
//	DESIGN): the go runner parks the fixture recovery at the deterministic
//	S6-appended/pre-completion boundary via recovery.CompleteFault (S6
//	receipt/audit/markers committed, terminal append absent), verifies the
//	exact boundary (Q-21 readback pattern), takes the PRE-S6 pgA snapshot via
//	the EXISTING `q07-snapshot` marker (snapshot dir snaps/q07,
//	pp10_drill.sh:307-319: SNAP=${name%%-*}) and the boundary pgA snapshot
//	via the EXISTING `q08-snapshot` marker (snaps/q08), emits the grep-able
//	E1-BOUNDARY-STATE + E1-DESIGNED-CRASH lines plus the machine-readable
//	bridge receipt (e1-crash-boundary.json next to the results file), and
//	then terminates ITSELF with os.Exit(23). The runner container dies with
//	the test binary — a real process crash of the go-runner. The script's
//	wait fails, logs "drill test FAILED; retaining attempt during cleanup"
//	(pp10_drill.sh:551-554) and exits non-zero; the controller records the
//	DESIGNED-CRASH evidence from the exit code + the pre-kill log lines.
//
//	Invocation B (D-09-CRASH-ANCESTRY, row alone, GREEN): a fresh rig; the
//	controller stages invocation A's snaps/q07 and snaps/q08 into this
//	invocation's W/snaps and the bridge receipt into W/out (controller
//	staging obligation, disclosed in the custody contract; invocation
//	grouping is controller-owned). The row re-drives the pinned recovery
//	protocol on its own supplement fixture — including the anti-rollback
//	anchor mechanics of TestRecoveryProgressDoesNotAcceptRestoredEarlierCursor
//	(internal/recovery/recovery_protocol_test.go:268-322) and the Q-21c
//	idempotent resume of the exact committed S6 receipt
//	(internal/recovery/recovery.go:1093-1127,1192-1203) — then restores the
//	boundary snapshot via the EXISTING `q08-rollback` marker
//	(pp10_drill.sh:320-334) and asserts the crashed-boundary state is
//	recognized exactly (S6 append present, completion absent,
//	cryptographically rebound), and as the positive control restores the
//	PRE-S6 snapshot via the EXISTING `q07-rollback` marker and asserts every
//	recognition discriminator flips (the recognition assertions would fail
//	if the state were rolled back).
//
// AC-host continuity across invocations is impossible with the existing
// markers (the script provisions a fresh AC store and genesis per
// invocation; no marker restores an AC store) and the pinned protocol
// cryptographically binds the completion chain to that AC, so the restored
// boundary image is asserted from its own durable bytes plus the recorded
// AC-side absence evidence in the bridge receipt; the live protocol
// re-drive runs on invocation B's own rig. This scoping is disclosed in the
// authoring receipt and the row notes.
package server

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Zutfen-LLC/charter/internal/authority"
	"github.com/Zutfen-LLC/charter/internal/records"
	"github.com/Zutfen-LLC/charter/internal/recovery"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func init() {
	pp10DrillExtensions = append(pp10DrillExtensions,
		struct {
			id string
			fn func(*testing.T, *drillRig) string
		}{"D-09-CRASH-BOUNDARY", drillRowE1CrashBoundary},
		struct {
			id string
			fn func(*testing.T, *drillRig) string
		}{"D-09-CRASH-ANCESTRY", drillRowE1CrashAncestry},
	)
}

const e1CrashBridgeFile = "e1-crash-boundary.json"

// e1CrashBridgeTuple is the durable identity of one observation of the
// boundary (or pre-S6) state, exact bytes included.
type e1CrashBridgeTuple struct {
	Position uint64 `json:"position"`
	Acked    uint64 `json:"acked"`
	Digest   string `json:"digest"`
	Root     string `json:"root"`
}

type e1CrashBridgeCensus struct {
	Receipts          int    `json:"receipts"`
	CompletionAudits  int    `json:"completion_audits"`
	RecoveryAuditRows int    `json:"recovery_audit_rows"`
	Steps             int    `json:"steps"`
	Invalidations     int    `json:"invalidations"`
	Governing         string `json:"governing"`
}

type e1CrashBridgeACEvidence struct {
	Head             authority.HeadInfo `json:"head"`
	ChainLen         int                `json:"chain_len"`
	ChainTailDigest  string             `json:"chain_tail_digest"`
	OwnerStage       string             `json:"owner_stage"`
	CompletionAbsent bool               `json:"completion_absent"`
	CompletionCount  uint64             `json:"completion_count"`
	GateState        string             `json:"gate_state"`
}

type e1CrashBridge struct {
	Version             string                  `json:"version"`
	Producer            string                  `json:"producer_sha"`
	BoundarySnapshot    string                  `json:"boundary_snapshot"`
	PreS6Snapshot       string                  `json:"pre_s6_snapshot"`
	RestoreMarkers      []string                `json:"restore_markers"`
	SnapshotNaming      string                  `json:"snapshot_marker_naming"`
	Tenant              string                  `json:"tenant"`
	SystemID            string                  `json:"pg_system_identifier"`
	Credentials         e1CrashPoolCredentials  `json:"credentials"`
	RecoveryID          string                  `json:"recovery_id"`
	Generation          uint64                  `json:"generation"`
	FenceID             string                  `json:"fence_id"`
	AttestationPosition uint64                  `json:"attestation_position"`
	AttestationDigest   string                  `json:"attestation_digest"`
	AttestationPayload  json.RawMessage         `json:"attestation_payload"`
	S6Payload           []byte                  `json:"s6_payload"`
	S6ReceiptDigest     string                  `json:"s6_receipt_digest"`
	S6AuditID           int64                   `json:"s6_audit_id"`
	Markers             e1CrashBridgeTuple      `json:"markers"`
	PreS6Markers        e1CrashBridgeTuple      `json:"pre_s6_markers"`
	PreS6Census         e1CrashBridgeCensus     `json:"pre_s6_census"`
	BoundaryCensus      e1CrashBridgeCensus     `json:"boundary_census"`
	ACEvidence          e1CrashBridgeACEvidence `json:"ac_evidence"`
}

type e1CrashPoolCredentials struct {
	Schema   string       `json:"schema"`
	Tenant   string       `json:"tenant"`
	Records  e1CrashLogin `json:"records"`
	Identity e1CrashLogin `json:"identity"`
	Owner    e1CrashLogin `json:"owner"`
	Guarded  e1CrashLogin `json:"guarded"`
}

// e1CrashLogin records only the login role name. The bridge receipt is
// retained and hashed as evidence, so it must carry no secrets (#78): the
// password is never serialized, and invocation B takes the owner secret
// from CHARTER_TEST_DATABASE_URL in its own environment (e1CrashBridgePool).
type e1CrashLogin struct {
	User string `json:"user"`
}

// e1CrashRegisterCustody registers the F-row custody contract FIRST (before
// any acquisition) so partial setups still emit the machine-readable
// contract with cleanup_proven:false and the controller obligations
// (pattern: the E3 custody contract, internal/server row structure; both
// crash rows carry the expected-non-zero-invocation disclosure and the
// snapshot/restore bridging obligations).
func e1CrashRegisterCustody(t *testing.T, row string, selfTerminating bool) {
	t.Helper()
	t.Cleanup(func() {
		contract := map[string]any{
			"version":      "pp10-e1-crash-custody-v1",
			"row_id":       row,
			"producer_sha": os.Getenv("PP10_PRODUCER_SHA"),
			"invocation_disclosure": map[string]any{
				"self_terminating": selfTerminating,
				"note":             "D-09-CRASH-BOUNDARY self-terminates the runner (os.Exit 23) after recording boundary state: the results JSON is intentionally absent for that invocation and verify_selected_rows is intentionally not reached (scripts/pp10_drill.sh:551-554); t.Cleanup never runs past os.Exit by design, so rig teardown is the script trap's obligation on the non-zero exit and the attempt directory (snaps/q07, snaps/q08, out/e1-crash-boundary.json) is retained as evidence",
			},
			"controller_obligations": []string{
				"capture-exact-owned-acquisitions",
				"preserve-and-hash-evidence",
				"remove-only-exact-owned-resources",
				"verify-each-runtime-absence",
				"fail-closed-on-unknown",
				"invocation-A-alone: run D-09-CRASH-BOUNDARY as the only row of its drill invocation and record DESIGNED-CRASH evidence from the non-zero exit plus the E1-BOUNDARY-STATE/E1-DESIGNED-CRASH log lines",
				"bridge-staging: copy invocation A's W/snaps/q07 and W/snaps/q08 into the ancestry invocation's W/snaps, and invocation A's W/out/e1-crash-boundary.json into the ancestry invocation's W/out, BEFORE running D-09-CRASH-ANCESTRY",
				"ancestry-invocation-alone: run D-09-CRASH-ANCESTRY as the only row of its drill invocation; no *-snapshot marker may fire in that invocation before it (a later snapshot would overwrite the staged boundary snapshots)",
			},
			"cleanup_proven": false,
			"test_failed":    t.Failed(),
		}
		data, err := json.MarshalIndent(contract, "", "  ")
		if err != nil {
			t.Errorf("E1 custody contract encoding: %v", err)
			return
		}
		t.Logf("E1_CUSTODY %s", data)
	})
}

// e1CrashChainState is the AC-side evidence at one observation point.
type e1CrashChainState struct {
	head            authority.HeadInfo
	chainLen        int
	chainTailDigest authority.Digest
	attestation     *authority.Record
	terminalCount   int
}

func e1CrashReadChain(t *testing.T, fx *pp10ContinuityFixture, recoveryID string) e1CrashChainState {
	t.Helper()
	ctx, tenant := fx.http.ctx, fx.http.e.tenant
	head, err := fx.operator.Head(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	chain, err := fx.operator.Chain(ctx, tenant, 0)
	if err != nil || fx.operator.VerifyChain(chain, head) != nil {
		t.Fatalf("E1 crash chain verify: %v", err)
	}
	if len(chain) == 0 || uint64(len(chain)) != head.SlotHead {
		t.Fatalf("E1 crash chain does not span the reported slot head: len=%d slot=%d", len(chain), head.SlotHead)
	}
	state := e1CrashChainState{head: head, chainLen: len(chain), chainTailDigest: chain[len(chain)-1].Digest}
	for i := range chain {
		switch chain[i].Kind {
		case authority.KindRecoveryAttestation:
			var p authority.RecoveryAttestationPayload
			if json.Unmarshal(chain[i].Payload, &p) == nil && p.RecoveryID == recoveryID {
				x := chain[i]
				state.attestation = &x
			}
		case authority.KindRecoveryComplete:
			var p authority.RecoveryCompletePayload
			if json.Unmarshal(chain[i].Payload, &p) == nil && p.RecoveryID == recoveryID {
				state.terminalCount++
			}
		}
	}
	return state
}

// e1CrashS6Readback is the committed S6 acknowledgment/receipt/root/audit
// tuple (Q-21 readback pattern), with the receipt digest and the folded
// root recomputed from the payload itself.
type e1CrashS6Readback struct {
	payload authority.RecoveryCompletePayload
	raw     []byte
	receipt []byte
	auditID int64
	markers e1CrashBridgeTuple
}

func e1CrashReadS6(t *testing.T, fx *pp10ContinuityFixture, att authority.Record, recoveryID string, generation uint64, fenceID string) e1CrashS6Readback {
	t.Helper()
	ctx, tenant := fx.http.ctx, fx.http.e.tenant
	var rb e1CrashS6Readback
	var raw, recorded, receiptDigest, root, detail []byte
	var rowPos uint64
	var auditID int64
	var action, outcome string
	if err := fx.audit.QueryRow(ctx, `SELECT c.position,c.record_digest,c.receipt_digest,c.completion_root,c.audit_id,c.completion_payload,a.action,a.outcome,a.detail_digest FROM synthetic_control_acknowledgments c JOIN synthetic_recovery_audit a ON a.tenant_id=c.tenant_id AND a.id=c.audit_id WHERE c.tenant_id=$1 AND c.kind='recovery_attestation' AND c.position=$2`, tenant, att.Position).Scan(&rowPos, &recorded, &receiptDigest, &root, &auditID, &raw, &action, &outcome, &detail); err != nil {
		t.Fatalf("E1 crash boundary S6 readback: %v", err)
	}
	if json.Unmarshal(raw, &rb.payload) != nil || rb.payload.RecoveryID != recoveryID || rb.payload.Generation != generation || rb.payload.FenceID != fenceID || rb.payload.ImageGeneration == "" || rb.payload.CompletionID == "" || rb.payload.AttestationPosition != att.Position || rb.payload.AttestationDigest != att.Digest || rowPos != att.Position || rb.payload.AuditID != fmt.Sprint(auditID) || action != "completion" || outcome != "allow" {
		t.Fatalf("E1 crash boundary committed S6 identity/audit mismatch: payload=%+v attestation=%d/%s action=%s outcome=%s", rb.payload, att.Position, att.Digest, action, outcome)
	}
	tuple := authority.CompletionTuple{RecoveryID: rb.payload.RecoveryID, FenceID: rb.payload.FenceID, ImageGeneration: rb.payload.ImageGeneration, AttestationPosition: att.Position, AttestationDigest: att.Digest, CompletionID: rb.payload.CompletionID, ReceiptDigest: rb.payload.ReceiptDigest, AuditID: rb.payload.AuditID}
	pos, ack, ackDigest, ackRoot := pp10ImageMarkers(t, fx)
	if !bytes.Equal(recorded, att.Digest[:]) || !bytes.Equal(receiptDigest, rb.payload.ReceiptDigest[:]) || !bytes.Equal(root, rb.payload.NewRoot[:]) || !bytes.Equal(detail, receiptDigest) || authority.CompletionReceiptDigest(tuple) != rb.payload.ReceiptDigest || authority.FoldRoot(rb.payload.PriorRoot, tuple) != rb.payload.NewRoot || pos != att.Position || ack != att.Position || !bytes.Equal(ackDigest, recorded) || !bytes.Equal(ackRoot, root) {
		t.Fatal("E1 crash boundary S6 receipt/root/position/audit bytes mismatch")
	}
	if n := pp10RowCount(t, fx, `SELECT count(*) FROM synthetic_control_acknowledgments WHERE tenant_id=$1 AND kind='recovery_attestation'`, tenant); n != 1 {
		t.Fatalf("E1 crash boundary expected exactly one recovery attestation receipt, got %d", n)
	}
	rb.raw = append([]byte(nil), raw...)
	rb.receipt = append([]byte(nil), receiptDigest...)
	rb.auditID = auditID
	rb.markers = e1CrashBridgeTuple{Position: pos, Acked: ack, Digest: hex.EncodeToString(ackDigest), Root: hex.EncodeToString(ackRoot)}
	return rb
}

// e1CrashCensus is the durable-state inventory bridged across invocations.
type e1CrashCensus struct {
	receipts          int
	completionAudits  int
	recoveryAuditRows int
	steps             int
	invalidations     int
	governing         authority.Digest
}

func e1CrashCensusRead(t *testing.T, pool *pgxpool.Pool, ctx context.Context, tenant string) e1CrashCensus {
	t.Helper()
	var c e1CrashCensus
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM synthetic_control_acknowledgments WHERE tenant_id=$1`, tenant).Scan(&c.receipts); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM synthetic_recovery_audit WHERE tenant_id=$1 AND action='completion'`, tenant).Scan(&c.completionAudits); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM synthetic_recovery_audit WHERE tenant_id=$1`, tenant).Scan(&c.recoveryAuditRows); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM synthetic_recovery_steps WHERE tenant_id=$1`, tenant).Scan(&c.steps); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM synthetic_grant_invalidations WHERE tenant_id=$1`, tenant).Scan(&c.invalidations); err != nil {
		t.Fatal(err)
	}
	gov, err := records.GoverningDigest(ctx, pool, tenant)
	if err != nil {
		t.Fatal(err)
	}
	c.governing = gov
	return c
}

func e1CrashCensusBridge(c e1CrashCensus) e1CrashBridgeCensus {
	return e1CrashBridgeCensus{
		Receipts: c.receipts, CompletionAudits: c.completionAudits,
		RecoveryAuditRows: c.recoveryAuditRows, Steps: c.steps,
		Invalidations: c.invalidations, Governing: hex.EncodeToString(c.governing[:]),
	}
}

func e1CrashRequireCensusEqual(t *testing.T, phase string, want e1CrashCensus, got e1CrashCensus) {
	t.Helper()
	if want.receipts != got.receipts || want.completionAudits != got.completionAudits || want.recoveryAuditRows != got.recoveryAuditRows || want.steps != got.steps || want.invalidations != got.invalidations || want.governing != got.governing {
		t.Fatalf("E1 %s durable-state inventory drifted: want=%+v got=%+v", phase, want, got)
	}
}

func e1CrashCredentials(t *testing.T, fx *pp10ContinuityFixture) e1CrashPoolCredentials {
	t.Helper()
	login := func(pool *pgxpool.Pool) e1CrashLogin {
		c := pool.Config().ConnConfig
		return e1CrashLogin{User: c.User}
	}
	schema := fx.http.records.Config().ConnConfig.RuntimeParams["search_path"]
	if schema == "" {
		t.Fatal("E1 crash credentials: fixture schema unavailable")
	}
	return e1CrashPoolCredentials{
		Schema:   schema,
		Tenant:   fx.http.e.tenant,
		Records:  login(fx.http.records),
		Identity: login(fx.http.identity),
		Owner:    login(fx.http.e.st.DB),
		Guarded:  login(fx.guarded),
	}
}

func e1CrashBridgePool(t *testing.T, cred e1CrashLogin, schema, app string) *pgxpool.Pool {
	t.Helper()
	u, err := url.Parse(os.Getenv("CHARTER_TEST_DATABASE_URL"))
	if err != nil || u.Host == "" {
		t.Fatalf("E1 bridge pool: CHARTER_TEST_DATABASE_URL unavailable: %v", err)
	}
	// The bridge carries no passwords (#78), so the only login invocation B
	// can open is the owner login of its own CHARTER_TEST_DATABASE_URL. Fail
	// closed if the bridged role is not that login rather than guessing.
	if u.User == nil || u.User.Username() != cred.User {
		t.Fatalf("E1 bridge pool: bridged login %q is not the CHARTER_TEST_DATABASE_URL owner login; only the owner can be reopened from the environment", cred.User)
	}
	cfg, err := pgxpool.ParseConfig(u.String())
	if err != nil {
		t.Fatalf("E1 bridge pool config: %v", err)
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	cfg.ConnConfig.RuntimeParams["application_name"] = app
	pool, err := pgxpool.NewWithConfig(context.Background(), cfg)
	if err != nil {
		t.Fatalf("E1 bridge pool connect: %v", err)
	}
	t.Cleanup(pool.Close)
	return pool
}

func e1CrashCount(t *testing.T, pool *pgxpool.Pool, ctx context.Context, query string, args ...any) int {
	t.Helper()
	var n int
	if err := pool.QueryRow(ctx, query, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// e1AncestryTrackFixture registers, immediately AFTER a fixture is built,
// the re-creation of that fixture's own namespace and logins. The restores
// in this row replace pgA wholesale with the crashed run's image, so this
// invocation's fixture schemas and synthetic logins no longer exist when the
// harness drop-cleanups run (testdb.Unmigrated's DROP SCHEMA and
// testdb.SyntheticRuntime's DROP ROLE both t.Errorf on missing names).
// Re-creating the empty names keeps every harness cleanup exactly as it is
// — no existing file is modified — and the harness still owns all further
// disposal. Registered after fixture construction so cleanup LIFO runs this
// before the fixture's own drop-cleanups. A re-creation failure is logged,
// not asserted: it is harness housekeeping, and the harness cleanup reports
// the precise cause if a name is still missing.
func e1AncestryTrackFixture(t *testing.T, fx *pp10ContinuityFixture, label string) {
	t.Helper()
	schema := fx.http.records.Config().ConnConfig.RuntimeParams["search_path"]
	recordsLogin := fx.http.records.Config().ConnConfig.User
	identityLogin := fx.http.identity.Config().ConnConfig.User
	owner := fx.http.e.st.DB
	t.Cleanup(func() {
		ctx := context.Background()
		if _, err := owner.Exec(ctx, `CREATE SCHEMA IF NOT EXISTS `+pgx.Identifier{schema}.Sanitize()); err != nil {
			t.Logf("E1 ancestry %s post-restore schema re-creation failed: %v", label, err)
			return
		}
		for _, role := range []string{recordsLogin, identityLogin} {
			// PostgreSQL has no CREATE ROLE IF NOT EXISTS (42710 on
			// re-creation). A role that still exists in the restored
			// cluster needs nothing — the harness DROP ROLE cleanup
			// targets exactly that surviving name — so only create
			// genuinely absent roles. (crashB2: the unconditional
			// CREATE ROLE logged a benign 42710 for each surviving
			// charter_syn_rec_*/charter_syn_id_* role; t.Logf only,
			// never a test failure, but it masked real failures.)
			var exists bool
			if err := owner.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_roles WHERE rolname=$1)`, role).Scan(&exists); err != nil {
				t.Logf("E1 ancestry %s post-restore role existence check failed (%s): %v", label, role, err)
				continue
			}
			if exists {
				continue
			}
			if _, err := owner.Exec(ctx, `CREATE ROLE `+pgx.Identifier{role}.Sanitize()+` NOLOGIN`); err != nil {
				t.Logf("E1 ancestry %s post-restore role re-creation failed (%s): %v", label, role, err)
			}
		}
	})
}

// drillRowE1CrashBoundary is invocation A: park at the deterministic
// S6-appended/pre-completion boundary, snapshot both sides of the boundary
// with the EXISTING pgA snapshot markers, prove the boundary in grep-able
// pre-kill log lines, and self-terminate the runner (expected non-zero exit).
func drillRowE1CrashBoundary(t *testing.T, r *drillRig) string {
	e1CrashRegisterCustody(t, "D-09-CRASH-BOUNDARY", true)
	fx := newPP10DrillFixture(t, r, r.lineage)
	ctx, tenant := fx.http.ctx, fx.http.e.tenant
	surfaces := pp10AllSurfaces(t, fx)
	for _, s := range surfaces {
		pp10SurfaceRead(t, fx, s, 200)
	}
	_, systemID := q11DatabaseIdentity(t, fx, fx.audit)
	svc := replayRecovery(t, fx)
	rid, generation, err := svc.Admission(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	var barrier pp10BarrierReceipt
	cap := pp10CompleteEmptyRecovery(t, fx, svc, rid, generation, &barrier)
	if len(cap.Gap) != 0 || len(cap.UnresolvedIntents) != 0 {
		t.Fatalf("E1 crash boundary fixture recovery was not empty: gap=%d intents=%d", len(cap.Gap), len(cap.UnresolvedIntents))
	}
	if err := svc.Attest(ctx, tenant, rid, generation); err != nil {
		t.Fatalf("E1 crash boundary attestation: %v", err)
	}
	pre := e1CrashReadChain(t, fx, rid)
	if pre.attestation == nil || pre.terminalCount != 0 {
		t.Fatalf("E1 crash boundary pre-state: attestation present=%t terminals=%d", pre.attestation != nil, pre.terminalCount)
	}
	att := *pre.attestation
	// Pinned pre-S6 marker precondition (internal/recovery/recovery.go:1129):
	// position == attestation position - 1 and the acknowledgment has not
	// reached the attestation.
	prePos, preAck, preDigest, preRoot := pp10ImageMarkers(t, fx)
	if prePos != att.Position-1 || preAck >= att.Position {
		t.Fatalf("E1 crash boundary pre-S6 markers are not the pinned pre-attestation image: position=%d acked=%d attestation=%d", prePos, preAck, att.Position)
	}
	preCensus := e1CrashCensusRead(t, fx.audit, ctx, tenant)
	// PRE-S6 snapshot: the existing q07-snapshot marker (pgA data dir copied
	// to snaps/q07; scripts/pp10_drill.sh:307-319).
	drillSignal(t, r, "q07-snapshot", "")
	drillWait(t, r, "q07-snapshot")
	fx.http.records.Reset()
	fx.http.identity.Reset()
	fx.guarded.Reset()
	fx.audit.Reset()
	// Post-barrier allow baseline (permitted identities only): the owner
	// pool is pre-established and not drained, so this readback rides the
	// corr-3 discipline; the comparison below pins the refusal-side
	// invariant of the closed boundary window — zero surface allows
	// committed across the S6 boundary.
	boundaryAllows := make([]int, len(surfaces))
	for i, s := range surfaces {
		boundaryAllows[i] = pp10SurfaceAllows(t, fx, s)
	}
	// Deterministic boundary: the S6 receipt/audit/markers commit, then the
	// test-only seam fires before the AC recovery_complete append
	// (internal/recovery/recovery.go:1179-1190; accepted Q-21 precedent).
	seamCalls := 0
	recovery.CompleteFault = func() bool { seamCalls++; return true }
	completeErr := svc.Complete(ctx, tenant, rid, generation)
	recovery.CompleteFault = nil
	if completeErr == nil || seamCalls != 1 {
		t.Fatalf("E1 crash boundary seam not observed exactly once: calls=%d err=%v", seamCalls, completeErr)
	}
	// Boundary proof (Q-21 pattern): S6 append present and exact, completion
	// absent, exact recovery owner retained at stage "attested".
	post := e1CrashReadChain(t, fx, rid)
	if post.attestation == nil || post.attestation.Digest != att.Digest || post.attestation.Position != att.Position {
		t.Fatal("E1 crash boundary attestation changed across the S6 commit")
	}
	if post.terminalCount != 0 || !post.head.RecoveryActive || post.head.ControlSlot.Kind != "recovery" || post.head.ControlSlot.ID != rid || post.head.ControlSlot.Generation != generation || post.head.ControlSlot.Stage != "attested" {
		t.Fatalf("E1 crash boundary completion-absence/owner proof failed: terminals=%d slot=%+v", post.terminalCount, post.head.ControlSlot)
	}
	if post.head.CompletionCount != pre.head.CompletionCount || post.head.SlotHead != pre.head.SlotHead || post.chainLen != pre.chainLen || post.chainTailDigest != pre.chainTailDigest {
		t.Fatalf("E1 crash boundary AC chain advanced without the terminal: slot=%d->%d len=%d->%d", pre.head.SlotHead, post.head.SlotHead, pre.chainLen, post.chainLen)
	}
	rb := e1CrashReadS6(t, fx, att, rid, generation, cap.FenceID)
	if state := records.NewAuthorityGate(fx.serving).GateStateFor(ctx, fx.guarded, tenant); state != records.GateRecoveryPending {
		t.Fatalf("E1 crash boundary guarded readiness at the S6 boundary: got %s, want %s", state, records.GateRecoveryPending)
	}
	// Post-barrier discipline (Q-27 corr-3 pattern): the first completion's
	// positive drain disabled the serving identity BY DESIGN — the
	// PP10_POSITIVE_DRAIN receipt above IS the designed reconnect-refusal
	// proof (reconnect_sqlstate 28000, role sessions terminated,
	// remaining_backends 0) — so this closed window cannot ride the serving
	// product path: a release attempt now fails at LOGIN (28000), not at
	// the gate. The previous drillRequireClosedRelease loop opened exactly
	// such a serving-identity dial after the barrier (the inv1b :502
	// failure: "role ... is not permitted to log in"), while the authoring
	// census arithmetic below pins recoveryAuditRows pre+1 — i.e. NO
	// refusal rows in the boundary inventory — so the loop was both
	// unexecutable post-drain and inconsistent with the row's own census.
	// The closed-window refusal evidence rides the permitted identities
	// instead: the guarded recovery peer classifies the gate
	// RECOVERY_PENDING off the AC head (asserted above; under it every
	// protected release refuses before the store), and the durable
	// per-surface readback below (owner pool, pre-established and not
	// drained) pins zero allows across the boundary window. The per-surface
	// HTTP refusal shape itself remains proven on restoreable images by the
	// Q-25/Q-30 closed-window rows, whose rollbacks restore pre-drain
	// logins.
	for i, s := range surfaces {
		if n := pp10SurfaceAllows(t, fx, s); n != boundaryAllows[i] {
			t.Fatalf("E1 crash boundary window committed a surface allow under the closed gate: %s allows %d want %d", s.ID, n, boundaryAllows[i])
		}
	}
	postCensus := e1CrashCensusRead(t, fx.audit, ctx, tenant)
	// The S6 commit adds exactly one receipt and one completion audit; every
	// other inventory class is unchanged.
	expectedBoundary := preCensus
	expectedBoundary.receipts++
	expectedBoundary.completionAudits++
	expectedBoundary.recoveryAuditRows++
	e1CrashRequireCensusEqual(t, "boundary-vs-pre-S6", expectedBoundary, postCensus)
	// BOUNDARY snapshot: the existing q08-snapshot marker (snaps/q08).
	drillSignal(t, r, "q08-snapshot", "")
	drillWait(t, r, "q08-snapshot")
	fx.http.records.Reset()
	fx.http.identity.Reset()
	fx.guarded.Reset()
	fx.audit.Reset()
	bridge := e1CrashBridge{
		Version:             "pp10-e1-crash-boundary-v1",
		Producer:            os.Getenv("PP10_PRODUCER_SHA"),
		BoundarySnapshot:    "q08",
		PreS6Snapshot:       "q07",
		RestoreMarkers:      []string{"q08-rollback", "q07-rollback"},
		SnapshotNaming:      "SNAP=${name%%-*}: snaps/q08 (boundary) and snaps/q07 (pre-S6), scripts/pp10_drill.sh:307-334",
		Tenant:              tenant,
		SystemID:            systemID,
		Credentials:         e1CrashCredentials(t, fx),
		RecoveryID:          rid,
		Generation:          generation,
		FenceID:             cap.FenceID,
		AttestationPosition: att.Position,
		AttestationDigest:   hex.EncodeToString(att.Digest[:]),
		AttestationPayload:  mustPP10JSON(t, att),
		S6Payload:           rb.raw,
		S6ReceiptDigest:     hex.EncodeToString(rb.receipt),
		S6AuditID:           rb.auditID,
		Markers:             rb.markers,
		PreS6Markers:        e1CrashBridgeTuple{Position: prePos, Acked: preAck, Digest: hex.EncodeToString(preDigest), Root: hex.EncodeToString(preRoot)},
		PreS6Census:         e1CrashCensusBridge(preCensus),
		BoundaryCensus:      e1CrashCensusBridge(postCensus),
		ACEvidence: e1CrashBridgeACEvidence{
			Head:             post.head,
			ChainLen:         post.chainLen,
			ChainTailDigest:  hex.EncodeToString(post.chainTailDigest[:]),
			OwnerStage:       post.head.ControlSlot.Stage,
			CompletionAbsent: post.terminalCount == 0,
			CompletionCount:  post.head.CompletionCount,
			GateState:        string(records.GateRecoveryPending),
		},
	}
	bridgePath := filepath.Join(filepath.Dir(r.results), e1CrashBridgeFile)
	data, err := json.MarshalIndent(bridge, "", "  ")
	if err != nil {
		t.Fatalf("E1 crash bridge encoding: %v", err)
	}
	if err := os.WriteFile(bridgePath, append(data, '\n'), 0o600); err != nil {
		t.Fatalf("E1 crash bridge write: %v", err)
	}
	// Grep-able pre-kill evidence lines: the S6 append id/position, the
	// snapshot names and the completion-absence proof are all on the line.
	t.Logf("E1-BOUNDARY-STATE row=D-09-CRASH-BOUNDARY snapshot=q08 pre_s6_snapshot=q07 recovery_id=%s generation=%d fence_id=%s attestation_position=%d attestation_digest=0x%s completion_id=%s receipt_digest=0x%s audit_id=%d completion_root=0x%s markers=%d/%d s6_append=present completion=absent owner=attested completion_count=%d gate=%s bridge=%s",
		rid, generation, cap.FenceID, att.Position, hex.EncodeToString(att.Digest[:]), rb.payload.CompletionID, hex.EncodeToString(rb.receipt), rb.auditID, rb.markers.Root, rb.markers.Position, rb.markers.Acked, post.head.CompletionCount, records.GateRecoveryPending, e1CrashBridgeFile)
	t.Logf("E1-DESIGNED-CRASH row=D-09-CRASH-BOUNDARY self-terminating the runner at the deterministic S6-appended/pre-completion boundary (os.Exit 23, non-zero BY DESIGN); controller: record DESIGNED-CRASH evidence from this exit, retain the attempt, bridge snaps/q07 + snaps/q08 + %s into the D-09-CRASH-ANCESTRY invocation", e1CrashBridgeFile)
	// Let the testing output dispatcher flush the marker lines before the
	// process dies (the lines above are the designed evidence).
	time.Sleep(500 * time.Millisecond)
	os.Exit(23)
	return "unreachable: the crash invocation never returns (designed self-termination)"
}

// drillRowE1CrashAncestry is invocation B (GREEN): re-drive the pinned
// protocol across the boundary on this rig, restore the boundary snapshot
// via the EXISTING q08-rollback marker and recognize the crashed state
// exactly, then restore the PRE-S6 snapshot via the EXISTING q07-rollback
// marker and prove every recognition discriminator flips (the positive
// control).
func drillRowE1CrashAncestry(t *testing.T, r *drillRig) string {
	e1CrashRegisterCustody(t, "D-09-CRASH-ANCESTRY", false)
	// Fail-closed bridge read: without invocation A's receipt there is no
	// ancestry to assert.
	bridgePath := filepath.Join(filepath.Dir(r.results), e1CrashBridgeFile)
	rawBridge, err := os.ReadFile(bridgePath)
	if err != nil {
		t.Fatalf("E1 crash ancestry requires the staged bridge receipt out/%s (controller obligation: copy invocation A's out/%s into this invocation's out/): %v", e1CrashBridgeFile, e1CrashBridgeFile, err)
	}
	var bridge e1CrashBridge
	if json.Unmarshal(rawBridge, &bridge) != nil || bridge.Version != "pp10-e1-crash-boundary-v1" || bridge.Producer != os.Getenv("PP10_PRODUCER_SHA") || bridge.BoundarySnapshot != "q08" || bridge.PreS6Snapshot != "q07" || bridge.RecoveryID == "" || bridge.SystemID == "" || len(bridge.S6Payload) == 0 || !bridge.ACEvidence.CompletionAbsent || bridge.ACEvidence.OwnerStage != "attested" {
		t.Fatalf("E1 crash ancestry bridge receipt malformed, foreign or completion-absence evidence missing: version=%s producer_match=%t boundary=%s preS6=%s completion_absent=%t owner_stage=%s", bridge.Version, bridge.Producer == os.Getenv("PP10_PRODUCER_SHA"), bridge.BoundarySnapshot, bridge.PreS6Snapshot, bridge.ACEvidence.CompletionAbsent, bridge.ACEvidence.OwnerStage)
	}
	var boundaryPayload authority.RecoveryCompletePayload
	// PriorRoot is NOT required non-zero (round-4 correction): the bridged
	// S6 payload is the FIRST completion on this chain (completion_count=0
	// at Complete, so prior = h.CompletionRoot = ZeroDigest;
	// internal/recovery/recovery.go Complete), and FoldRoot(ZeroDigest,
	// tuple) still rebinds to the non-zero NewRoot — observed live in
	// crashB (PriorRoot 0x00..0, NewRoot 0434efef...). A zero PriorRoot is
	// therefore legitimate ancestry, proven — not assumed — by the exact
	// recomputation guard immediately below: the receipt digest and the
	// folded root must rebind from the payload's own tuple (built exactly
	// as in e1CrashRequireBoundaryImage). NewRoot non-zero stays required.
	if json.Unmarshal(bridge.S6Payload, &boundaryPayload) != nil || boundaryPayload.RecoveryID != bridge.RecoveryID || boundaryPayload.CompletionID == "" || boundaryPayload.NewRoot == authority.ZeroDigest {
		t.Fatalf("E1 crash ancestry bridge S6 payload unusable: %+v", boundaryPayload)
	}
	boundaryTuple := authority.CompletionTuple{RecoveryID: boundaryPayload.RecoveryID, FenceID: boundaryPayload.FenceID, ImageGeneration: boundaryPayload.ImageGeneration, AttestationPosition: boundaryPayload.AttestationPosition, AttestationDigest: boundaryPayload.AttestationDigest, CompletionID: boundaryPayload.CompletionID, ReceiptDigest: boundaryPayload.ReceiptDigest, AuditID: boundaryPayload.AuditID}
	if authority.CompletionReceiptDigest(boundaryTuple) != boundaryPayload.ReceiptDigest || authority.FoldRoot(boundaryPayload.PriorRoot, boundaryTuple) != boundaryPayload.NewRoot {
		t.Fatalf("E1 crash ancestry bridge S6 payload does not rebind its receipt digest and folded root: %+v", boundaryPayload)
	}
	attDigest, err := hex.DecodeString(bridge.AttestationDigest)
	if err != nil || len(attDigest) != len(authority.Digest{}) || bridge.AttestationPosition == 0 {
		t.Fatalf("E1 crash ancestry bridge attestation identity unusable: %v", err)
	}
	receiptDigest, err := hex.DecodeString(bridge.S6ReceiptDigest)
	if err != nil || len(receiptDigest) != len(authority.Digest{}) {
		t.Fatalf("E1 crash ancestry bridge receipt digest unusable: %v", err)
	}
	// ---------- Leg 1: the pinned protocol re-drives the exact boundary on
	// this rig (live, before any restore touches this invocation's pgA).
	e1CrashProtocolRedrive(t, r, bridge.Producer)
	// ---------- Leg 2: restore the BOUNDARY snapshot (q08-rollback) and
	// recognize the crashed-boundary state exactly.
	fx := newPP10DrillFixture(t, r, r.lineage)
	e1AncestryTrackFixture(t, fx, "ancestry-main")
	drillSignal(t, r, "q08-rollback", "")
	drillWait(t, r, "q08-rollback")
	fx.http.records.Reset()
	fx.http.identity.Reset()
	fx.guarded.Reset()
	fx.audit.Reset()
	owner := e1CrashBridgePool(t, bridge.Credentials.Owner, bridge.Credentials.Schema, "e1-crash-ancestry-owner")
	var system string
	if err := owner.QueryRow(fx.http.ctx, `SELECT system_identifier::text FROM pg_control_system()`).Scan(&system); err != nil {
		t.Fatalf("E1 ancestry restored-image identity read: %v", err)
	}
	if system != bridge.SystemID {
		t.Fatalf("E1 ancestry restored image is not the crashed pgA: system=%s want=%s", system, bridge.SystemID)
	}
	e1CrashRequireBoundaryImage(t, owner, &bridge, boundaryPayload, receiptDigest, attDigest)
	t.Logf("E1-CRASH-ANCESTRY-RECOGNIZED row=D-09-CRASH-ANCESTRY snapshot=%s system=%s s6_append=present completion=absent receipt_digest=0x%s markers=%d/%d recompute_receipt=true recompute_root=true census_exact=true", bridge.BoundarySnapshot, system, bridge.S6ReceiptDigest, bridge.Markers.Position, bridge.Markers.Acked)
	// ---------- Leg 3: positive control — restore the PRE-S6 snapshot
	// (q07-rollback) and prove every recognition discriminator flips.
	drillSignal(t, r, "q07-rollback", "")
	drillWait(t, r, "q07-rollback")
	fx.http.records.Reset()
	fx.http.identity.Reset()
	fx.guarded.Reset()
	fx.audit.Reset()
	ownerPre := e1CrashBridgePool(t, bridge.Credentials.Owner, bridge.Credentials.Schema, "e1-crash-ancestry-pres6")
	var systemPre string
	if err := ownerPre.QueryRow(fx.http.ctx, `SELECT system_identifier::text FROM pg_control_system()`).Scan(&systemPre); err != nil {
		t.Fatal(err)
	}
	if systemPre != bridge.SystemID {
		t.Fatalf("E1 ancestry pre-S6 image is not the crashed pgA: system=%s want=%s", systemPre, bridge.SystemID)
	}
	e1CrashRequirePreS6Image(t, ownerPre, &bridge, boundaryPayload)
	t.Logf("E1-CRASH-ANTIROLLBACK-CONTROL row=D-09-CRASH-ANCESTRY snapshot=%s s6_append=absent receipt_rows=0 completion_audit_rows=0 markers=%d/%d root=0x%s governing_unchanged=true discriminators_flipped=4", bridge.PreS6Snapshot, bridge.PreS6Markers.Position, bridge.PreS6Markers.Acked, bridge.PreS6Markers.Root)
	return "crash ancestry: the boundary snapshot restored through the existing q08-rollback marker carries exactly the crashed S6-appended/pre-completion state (single receipt row, single completion audit, markers at the attestation position with the folded completion root, inventory classes exact, receipt digest and folded root recomputed from the restored payload bytes, AC-side absence evidence shape-checked) while the pre-S6 snapshot restored through q07-rollback flips every discriminator (no receipt, no completion audit, markers short of the attestation, no completion root) with the governing digest unchanged on both images — the recognition is non-vacuous; the pinned protocol re-drive on this rig proved the earlier-cursor refusal mechanics (receipts/invalidations deleted to the authenticated pre-step cursor, the same prepared step re-applied exactly to the exact after-state, receipts restored to exactly one) and the Q-21c idempotent resume (faulted Complete leaves the committed S6 receipt with the terminal absent, the exact retry appends exactly one terminal from the durable receipt, binding the same tuple, clearing the owner, and leaving the signed prefix intact); the reserved Q-35 CRASH arm was not imported, copied, modified, enabled or executed"
}

// e1CrashRequireBoundaryImage asserts the restored boundary image carries
// the crashed state exactly: S6 append present (single receipt row + single
// completion audit binding the bridge tuple), markers at the attestation
// position with the folded completion root, inventory classes exact, and
// the receipt/root recomputed from the restored payload bytes themselves.
func e1CrashRequireBoundaryImage(t *testing.T, owner *pgxpool.Pool, bridge *e1CrashBridge, payload authority.RecoveryCompletePayload, receiptDigest, attDigest []byte) {
	t.Helper()
	ctx, tenant := context.Background(), bridge.Tenant
	var raw, recorded, storedReceipt, storedRoot, detail []byte
	var rowPos uint64
	var auditID int64
	var action, outcome string
	if err := owner.QueryRow(ctx, `SELECT c.position,c.record_digest,c.receipt_digest,c.completion_root,c.audit_id,c.completion_payload,a.action,a.outcome,a.detail_digest FROM synthetic_control_acknowledgments c JOIN synthetic_recovery_audit a ON a.tenant_id=c.tenant_id AND a.id=c.audit_id WHERE c.tenant_id=$1 AND c.kind='recovery_attestation' AND c.position=$2`, tenant, bridge.AttestationPosition).Scan(&rowPos, &recorded, &storedReceipt, &storedRoot, &auditID, &raw, &action, &outcome, &detail); err != nil {
		t.Fatalf("E1 ancestry boundary receipt readback: %v", err)
	}
	var restoredPayload authority.RecoveryCompletePayload
	if json.Unmarshal(raw, &restoredPayload) != nil || restoredPayload != payload || !bytes.Equal(raw, bridge.S6Payload) {
		t.Fatal("E1 ancestry restored S6 payload differs from the bridged boundary payload")
	}
	if rowPos != bridge.AttestationPosition || !bytes.Equal(recorded, attDigest) || !bytes.Equal(storedReceipt, receiptDigest) || !bytes.Equal(detail, receiptDigest) || auditID != bridge.S6AuditID || action != "completion" || outcome != "allow" {
		t.Fatalf("E1 ancestry boundary receipt bytes mismatch: pos=%d audit=%d action=%s outcome=%s", rowPos, auditID, action, outcome)
	}
	tuple := authority.CompletionTuple{RecoveryID: restoredPayload.RecoveryID, FenceID: restoredPayload.FenceID, ImageGeneration: restoredPayload.ImageGeneration, AttestationPosition: restoredPayload.AttestationPosition, AttestationDigest: restoredPayload.AttestationDigest, CompletionID: restoredPayload.CompletionID, ReceiptDigest: restoredPayload.ReceiptDigest, AuditID: restoredPayload.AuditID}
	if authority.CompletionReceiptDigest(tuple) != restoredPayload.ReceiptDigest || authority.FoldRoot(restoredPayload.PriorRoot, tuple) != restoredPayload.NewRoot {
		t.Fatal("E1 ancestry restored payload does not rebind its own receipt digest and folded root")
	}
	var pos, ack uint64
	var ackDigest, ackRoot []byte
	if err := owner.QueryRow(ctx, `SELECT position,acked_position,acked_digest,completion_root FROM synthetic_authority_position WHERE tenant_id=$1`, tenant).Scan(&pos, &ack, &ackDigest, &ackRoot); err != nil {
		t.Fatal(err)
	}
	if pos != bridge.Markers.Position || ack != bridge.Markers.Acked || pos != bridge.AttestationPosition || ack != bridge.AttestationPosition || !bytes.Equal(ackDigest, attDigest) || !bytes.Equal(ackRoot, restoredPayload.NewRoot[:]) {
		t.Fatalf("E1 ancestry boundary markers mismatch: position=%d acked=%d digest_match=%t root_match=%t", pos, ack, bytes.Equal(ackDigest, attDigest), bytes.Equal(ackRoot, restoredPayload.NewRoot[:]))
	}
	if n := e1CrashCount(t, owner, ctx, `SELECT count(*) FROM synthetic_control_acknowledgments WHERE tenant_id=$1 AND kind='recovery_attestation' AND position=$2`, tenant, bridge.AttestationPosition); n != 1 {
		t.Fatalf("E1 ancestry boundary receipt rows=%d want 1", n)
	}
	if n := e1CrashCount(t, owner, ctx, `SELECT count(*) FROM synthetic_recovery_audit WHERE tenant_id=$1 AND id::text=$2 AND action='completion' AND outcome='allow'`, tenant, restoredPayload.AuditID); n != 1 {
		t.Fatalf("E1 ancestry boundary completion audit rows=%d want 1", n)
	}
	if n := e1CrashCount(t, owner, ctx, `SELECT count(*) FROM synthetic_recovery_audit WHERE tenant_id=$1 AND action='completion' AND outcome='allow' AND detail_digest=$2`, tenant, receiptDigest); n != 1 {
		t.Fatalf("E1 ancestry boundary completion audit binding rows=%d want 1", n)
	}
	// Inventory classes exactly as recorded at the boundary (no additional
	// receipts, audits, steps or invalidations crossed the crash).
	census := e1CrashCensusRead(t, owner, ctx, tenant)
	if census.receipts != bridge.BoundaryCensus.Receipts || census.completionAudits != bridge.BoundaryCensus.CompletionAudits || census.recoveryAuditRows != bridge.BoundaryCensus.RecoveryAuditRows || census.steps != bridge.BoundaryCensus.Steps || census.invalidations != bridge.BoundaryCensus.Invalidations || census.governing.String() != strings.ToLower(bridge.BoundaryCensus.Governing) {
		t.Fatalf("E1 ancestry boundary inventory differs from the bridged census: got=%+v want=%+v", e1CrashCensusBridge(census), bridge.BoundaryCensus)
	}
	// The immutability triggers the Q-30 row requires are present on the
	// restored image (the boundary state cannot be silently rewritten).
	enabled := e1CrashCount(t, owner, ctx, `SELECT count(*) FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=current_schema() AND t.tgenabled IN ('O','A') AND ((c.relname='synthetic_control_acknowledgments' AND t.tgname='control_ack_immutable') OR (c.relname='synthetic_recovery_audit' AND t.tgname='recovery_audit_immutable'))`)
	if enabled != 2 {
		t.Fatalf("E1 ancestry restored image lacks the required immutability triggers: count=%d", enabled)
	}
}

// e1CrashRequirePreS6Image is the positive control: on the restored PRE-S6
// image every boundary-recognition discriminator is flipped, while the
// governing digest is identical — proving the recognition assertions fail
// if the state were rolled back and that the discriminators, not the
// governing digest, detect the rollback.
func e1CrashRequirePreS6Image(t *testing.T, owner *pgxpool.Pool, bridge *e1CrashBridge, payload authority.RecoveryCompletePayload) {
	t.Helper()
	ctx, tenant := context.Background(), bridge.Tenant
	if n := e1CrashCount(t, owner, ctx, `SELECT count(*) FROM synthetic_control_acknowledgments WHERE tenant_id=$1 AND kind='recovery_attestation' AND position=$2`, tenant, bridge.AttestationPosition); n != 0 {
		t.Fatalf("E1 ancestry pre-S6 control unexpectedly carries the S6 receipt (rows=%d)", n)
	}
	census := e1CrashCensusRead(t, owner, ctx, tenant)
	if census.receipts != bridge.PreS6Census.Receipts || census.receipts != bridge.BoundaryCensus.Receipts-1 {
		t.Fatalf("E1 ancestry pre-S6 receipt total=%d want bridged pre-S6 %v", census.receipts, bridge.PreS6Census.Receipts)
	}
	if n := e1CrashCount(t, owner, ctx, `SELECT count(*) FROM synthetic_recovery_audit WHERE tenant_id=$1 AND id::text=$2`, tenant, payload.AuditID); n != 0 {
		t.Fatalf("E1 ancestry pre-S6 control unexpectedly carries the completion audit (rows=%d)", n)
	}
	if census.completionAudits != bridge.PreS6Census.CompletionAudits || census.completionAudits != bridge.BoundaryCensus.CompletionAudits-1 {
		t.Fatalf("E1 ancestry pre-S6 completion-audit total=%d want bridged pre-S6 %v", census.completionAudits, bridge.PreS6Census.CompletionAudits)
	}
	if census.steps != bridge.PreS6Census.Steps || census.invalidations != bridge.PreS6Census.Invalidations {
		t.Fatalf("E1 ancestry pre-S6 inventory drifted from the bridged pre-S6 census: got=%+v want=%+v", e1CrashCensusBridge(census), bridge.PreS6Census)
	}
	var pos, ack uint64
	var ackDigest, ackRoot []byte
	if err := owner.QueryRow(ctx, `SELECT position,acked_position,acked_digest,completion_root FROM synthetic_authority_position WHERE tenant_id=$1`, tenant).Scan(&pos, &ack, &ackDigest, &ackRoot); err != nil {
		t.Fatal(err)
	}
	if pos != bridge.PreS6Markers.Position || ack != bridge.PreS6Markers.Acked || pos != bridge.AttestationPosition-1 || ack >= bridge.AttestationPosition || !bytes.Equal(ackRoot, e1DecodeHex(t, bridge.PreS6Markers.Root)) || bytes.Equal(ackRoot, payload.NewRoot[:]) {
		t.Fatalf("E1 ancestry pre-S6 markers mismatch: position=%d acked=%d root=%s want %d/%d root=%s", pos, ack, hex.EncodeToString(ackRoot), bridge.PreS6Markers.Position, bridge.PreS6Markers.Acked, bridge.PreS6Markers.Root)
	}
	// The governing digest is identical on both images: the discriminators,
	// not the governing digest, detect the rollback.
	if census.governing.String() != strings.ToLower(bridge.BoundaryCensus.Governing) {
		t.Fatalf("E1 ancestry pre-S6 governing digest is expected to equal the boundary's (the S6 commit does not touch governing state): got=%s want=%s", census.governing, bridge.BoundaryCensus.Governing)
	}
}

func e1DecodeHex(t *testing.T, s string) []byte {
	t.Helper()
	raw, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("E1 bridge hex digest unusable: %v", err)
	}
	return raw
}

// e1CrashProtocolRedrive re-drives the pinned recovery protocol on this
// invocation's own rig across the exact crash boundary and the earlier-
// cursor refusal, so invocation B executes the protocol semantics the
// restored bytes were recorded under:
//
//   - a real behind-head gap is replayed as a prepared step built in
//     the replayEarlierCursorCases shape (replayStepPlan uncertain
//     membership invalidation + wrapped read-grant revoke + cursor
//     CAS); the step receipt and the grant invalidation are then
//     deleted, and the revoked grant row and cursor restored, exactly
//     modelling the restore to the authenticated pre-step cursor
//     (TestRecoveryProgressDoesNotAcceptRestoredEarlierCursor models
//     the receipt/invalidation deletion,
//     internal/recovery/recovery_protocol_test.go:277-303;
//     pp10RecoveryBoundaryCase models the grant/cursor restore) — the
//     protocol must refuse the rolled-back cursor as final and
//     re-apply the same authenticated plan to the exact after-state
//     (recovery_protocol_test.go:305-321);
//   - the completion is faulted at the S6 seam (CompleteFault) leaving the
//     committed receipt with the terminal absent, and the exact retry
//     resumes from the durable receipt (Q-21c,
//     internal/recovery/recovery.go:1093-1127,1192-1203): one terminal, the
//     same tuple, owner cleared, signed prefix intact.
func e1CrashProtocolRedrive(t *testing.T, r *drillRig, producer string) {
	t.Helper()
	fx := pp10SupplementFixture(t, r)
	e1AncestryTrackFixture(t, fx, "re-drive-supplement")
	ctx, tenant := fx.http.ctx, fx.http.e.tenant
	surfaces := pp10AllSurfaces(t, fx)
	target := pp10SurfaceByID(t, surfaces, "L")
	member := pp10SurfaceByID(t, surfaces, "M")
	source := replayAppendTransition(t, fx, "e1-ancestry-source", "revoke", target.Grant)
	svc := replayRecovery(t, fx)
	rid, generation, cap, barrier := replayBarrierStart(t, r, fx, svc, surfaces)
	if len(cap.Gap) != 1 || cap.Gap[0].Digest != source.Digest || cap.ImagePosition+1 != source.Position {
		t.Fatalf("E1 ancestry re-drive did not capture the exact one-record earlier cursor: gap=%d image=%d source=%d", len(cap.Gap), cap.ImagePosition, source.Position)
	}
	// Authenticated pre-step cursor (the replayEarlierCursorCases
	// pre-step readback): position/acked are exactly the captured
	// image position. Captured before any step apply so the
	// earlier-cursor restore simulation below can return the grant
	// row and cursor to this exact tuple.
	prePos, preAck, preDigest, preRoot := pp10ImageMarkers(t, fx)
	if prePos != cap.ImagePosition || preAck != cap.ImagePosition {
		t.Fatalf("E1 ancestry re-drive pre-step cursor is not the authenticated captured image: position=%d acked=%d image=%d", prePos, preAck, cap.ImagePosition)
	}
	// Step shape: replayEarlierCursorCases verbatim
	// (pp10continuity_replay_drill_test.go:738-776). The source here
	// is replayAppendTransition's AC-only revoke record, whose
	// TransitionPayload carries NO Applied after-image, so
	// pp10ReplayExactRevoke cannot be used: it reads the exact
	// revoked_at from Applied, a field only real product revokes
	// carry (captureRowState/rowStateQueries,
	// internal/records/synthetic_transition.go:75-78,99-100; the
	// Q-25/Q-11 callers create their sources through the revoke
	// endpoints and restore grant+cursor). That pairing was the
	// crashB2 failure ("source revoke 6 has no exact applied
	// timestamp"): neither a wrong column nor deletion order — the
	// timestamp is read at step construction, before any deletion,
	// from a source shape that never had one. The accepted
	// earlier-cursor machinery therefore never reads Applied: it
	// starts from replayStepPlan's uncertain membership
	// invalidation (one fixed created_at, previewed AfterDigest;
	// this is also what makes the exactly-one invalidation
	// observable real — pp10ReplayExactRevoke's Apply inserts no
	// invalidation) and wraps its Apply with the exact read-grant
	// revoke at one fixed timestamp plus the cursor CAS
	// prePos -> source.Position, previewing AfterDigest in a
	// rolled-back transaction. First apply and resume share the
	// same closure values, so both land byte-exact.
	step := replayStepPlan(t, fx, rid, "e1-ancestry-step", member.Grant, 0)
	originalApply := step.Apply
	revokedAt := time.Now().UTC().Truncate(time.Microsecond)
	step.Operation = "apply_narrowing"
	step.Affected = replayJSON(t, map[string]any{"source_position": source.Position, "source_digest": source.Digest, "grant_table": "synthetic_read_grants", "grant_id": target.Grant, "invalidated_membership": member.Grant})
	step.Rationale = "recorded revoke and uncertain membership narrowing"
	step.Apply = func(ctx context.Context, tx pgx.Tx) error {
		if err := originalApply(ctx, tx); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `UPDATE synthetic_read_grants SET revoked_at=$3 WHERE tenant_id=$1 AND id=$2 AND revoked_at IS NULL`, tenant, target.Grant, revokedAt)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return fmt.Errorf("E1 ancestry revoke changed %d rows", tag.RowsAffected())
		}
		tag, err = tx.Exec(ctx, `UPDATE synthetic_authority_position SET position=$3 WHERE tenant_id=$1 AND position=$2`, tenant, prePos, source.Position)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return fmt.Errorf("E1 ancestry cursor changed %d rows", tag.RowsAffected())
		}
		return nil
	}
	{
		tx, err := fx.http.e.st.DB.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err := step.Apply(ctx, tx); err != nil {
			_ = tx.Rollback(ctx)
			t.Fatal(err)
		}
		step.AfterDigest, err = records.GoverningDigest(ctx, tx, tenant)
		_ = tx.Rollback(ctx)
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := svc.Step(ctx, tenant, rid, cap.FenceID, step); err != nil {
		t.Fatalf("E1 ancestry re-drive prepared step: %v", err)
	}
	pp10CheckReplayStep(t, fx, rid, generation, cap.FenceID, step, true, true)
	// Anchor mechanics: model the restore to the authenticated pre-step
	// cursor (test-only trigger disable + delete, exactly
	// recovery_protocol_test.go:279-303) on this rig's own image.
	// That protocol shape's Apply is only the invalidation insert, so
	// deleting receipt+invalidation restores its before-state; this
	// step's wrapped Apply additionally revoked target and advanced
	// the cursor, so those two effects must be restored too —
	// pp10RestoreGrantAndCursor, exactly as pp10RecoveryBoundaryCase
	// restores grant+cursor before its exact retry — otherwise live
	// governing digest != step.BeforeDigest and the cursor CAS in
	// the wrapped Apply cannot re-fire on resume.
	for _, q := range []string{
		`ALTER TABLE synthetic_recovery_steps DISABLE TRIGGER recovery_step_immutable`,
		fmt.Sprintf(`DELETE FROM synthetic_recovery_steps WHERE tenant_id='%s' AND recovery_id='%s' AND step_id='%s'`, tenant, rid, step.ID),
		`ALTER TABLE synthetic_recovery_steps ENABLE TRIGGER recovery_step_immutable`,
		`ALTER TABLE synthetic_grant_invalidations DISABLE TRIGGER grant_invalidation_immutable`,
		fmt.Sprintf(`DELETE FROM synthetic_grant_invalidations WHERE tenant_id='%s' AND recovery_id='%s'`, tenant, rid),
		`ALTER TABLE synthetic_grant_invalidations ENABLE TRIGGER grant_invalidation_immutable`,
	} {
		if _, err := fx.http.e.st.DB.Exec(ctx, q); err != nil {
			t.Fatalf("E1 ancestry earlier-cursor restore simulation: %v", err)
		}
	}
	pp10RestoreGrantAndCursor(t, fx, "synthetic_read_grants", target.Grant, prePos, preAck, preDigest, preRoot)
	before, err := records.GoverningDigest(ctx, fx.http.e.st.DB, tenant)
	if err != nil || before != step.BeforeDigest {
		t.Fatalf("E1 ancestry restore simulation did not recover the exact before-state: got=%s want=%s err=%v", before, step.BeforeDigest, err)
	}
	if err := svc.Step(ctx, tenant, rid, cap.FenceID, step); err != nil {
		t.Fatalf("E1 ancestry refused the resume of the prepared step after the authenticated earlier cursor: %v", err)
	}
	var receipts, invalidations int
	if err := fx.http.e.st.DB.QueryRow(ctx, `SELECT count(*) FROM synthetic_recovery_steps WHERE tenant_id=$1 AND recovery_id=$2 AND step_id=$3`, tenant, rid, step.ID).Scan(&receipts); err != nil {
		t.Fatal(err)
	}
	if err := fx.http.e.st.DB.QueryRow(ctx, `SELECT count(*) FROM synthetic_grant_invalidations WHERE tenant_id=$1 AND recovery_id=$2`, tenant, rid).Scan(&invalidations); err != nil {
		t.Fatal(err)
	}
	after, err := records.GoverningDigest(ctx, fx.http.e.st.DB, tenant)
	if err != nil {
		t.Fatal(err)
	}
	if receipts != 1 || invalidations != 1 || after != step.AfterDigest {
		t.Fatalf("E1 ancestry earlier-cursor re-drive did not restore the exact state: receipts=%d invalidations=%d digest=%s want=%s", receipts, invalidations, after, step.AfterDigest)
	}
	if err := svc.Attest(ctx, tenant, rid, generation); err != nil {
		t.Fatalf("E1 ancestry re-drive attestation: %v", err)
	}
	// The same deterministic S6 boundary as invocation A.
	seamCalls := 0
	recovery.CompleteFault = func() bool { seamCalls++; return true }
	completeErr := svc.Complete(ctx, tenant, rid, generation)
	recovery.CompleteFault = nil
	if completeErr == nil || seamCalls != 1 {
		t.Fatalf("E1 ancestry re-drive seam not observed exactly once: calls=%d err=%v", seamCalls, completeErr)
	}
	boundary := e1CrashReadChain(t, fx, rid)
	if boundary.attestation == nil || boundary.terminalCount != 0 || boundary.head.ControlSlot.Stage != "attested" {
		t.Fatalf("E1 ancestry re-drive boundary state mismatch: terminals=%d stage=%s", boundary.terminalCount, boundary.head.ControlSlot.Stage)
	}
	// Q-21c idempotent resume from the durable receipt: one exact terminal.
	if err := svc.Complete(ctx, tenant, rid, generation); err != nil {
		t.Fatalf("E1 ancestry exact completion retry: %v", err)
	}
	done := e1CrashReadChain(t, fx, rid)
	if done.attestation == nil || done.attestation.Digest != boundary.attestation.Digest || done.terminalCount != 1 {
		t.Fatalf("E1 ancestry resume did not append exactly one terminal for the same attestation: terminals=%d", done.terminalCount)
	}
	if done.head.RecoveryActive || done.head.ControlSlot.Kind != "" || done.head.CompletionCount != boundary.head.CompletionCount+1 || done.head.SlotHead != boundary.head.SlotHead+1 || done.chainLen != boundary.chainLen+1 {
		t.Fatalf("E1 ancestry resume head mismatch: slot=%+v completions=%d->%d len=%d->%d", done.head.ControlSlot, boundary.head.CompletionCount, done.head.CompletionCount, boundary.chainLen, done.chainLen)
	}
	pp10ReopenAfterQualification(t, fx, barrier)
	pp10RequireGateState(t, fx, records.GateOpenCurrent)
	t.Logf("E1-CRASH-REDRIVE row=D-09-CRASH-ANCESTRY producer=%s earlier_cursor_refused_and_reapplied=true receipts=1 invalidations=1 s6_boundary_faulted=true exact_resume_terminal=1 owner_cleared=true", producer)
}

// TestE1CrashBridgeCarriesNoSecrets pins #78: the E1 and Q-26 pilot bridge
// receipts are retained and hashed as evidence, so the shared credential
// shape they serialize must hold role names only, never a password.
// Pure encoding check; needs no database.
func TestE1CrashBridgeCarriesNoSecrets(t *testing.T) {
	creds := e1CrashPoolCredentials{
		Schema: "s", Tenant: "t",
		Records: e1CrashLogin{User: "records_role"}, Identity: e1CrashLogin{User: "identity_role"},
		Owner: e1CrashLogin{User: "owner_role"}, Guarded: e1CrashLogin{User: "guarded_role"},
	}
	for name, v := range map[string]any{"credentials": creds, "e1": e1CrashBridge{Credentials: creds}, "q26pilot": q26pilotBridge{Credentials: creds}} {
		data, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(strings.ToLower(string(data)), "password") {
			t.Fatalf("%s bridge encoding carries a password field: %s", name, data)
		}
	}
}
