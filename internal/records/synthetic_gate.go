// SPDX-License-Identifier: Apache-2.0

package records

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/Zutfen-LLC/charter/internal/authority"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// GateState is the per-tenant continuity gate state (§10).
type GateState string

const (
	GateOpenCurrent      GateState = "OPEN_CURRENT"
	GateClosedUnverified GateState = "CLOSED_UNVERIFIED"
	GateClosedTransition GateState = "CLOSED_TRANSITION"
	GateClosedConflict   GateState = "CLOSED_CONFLICT"
	GateClosedLineage    GateState = "CLOSED_LINEAGE"
	GateRecoveryPending  GateState = "RECOVERY_PENDING"
)

// ErrGateClosed is the sanitized public refusal for every closed gate
// state; it maps to the existing unavailable response (D-6) and carries no
// protected detail.
var ErrGateClosed = ErrSyntheticUnavailable

// AuthorityGate is the fail-closed continuity gate (I-3): evaluated inside
// the shared tenant-fence transaction after syntheticActive, before the
// operation, on every protected release (D-5: C5 per release).
type AuthorityGate struct {
	client *authority.Client
}

// NewAuthorityGate binds the gate to a serving-lineage AC client.
func NewAuthorityGate(client *authority.Client) *AuthorityGate {
	return &AuthorityGate{client: client}
}

// gateSnapshot is the evaluated state plus the markers the caller needs.
type gateSnapshot struct {
	state           GateState
	head            authority.HeadInfo
	position, acked uint64
	ackedDigest     authority.Digest
	completionRoot  authority.Digest
	chain           []authority.Record
}

type authorityMarkers struct {
	position       uint64
	acked          uint64
	ackedDigest    authority.Digest
	completionRoot authority.Digest
	present        bool
}

func readAuthorityMarkers(ctx context.Context, tx pgx.Tx, tenant string) (authorityMarkers, error) {
	var m authorityMarkers
	var digest, root []byte
	err := tx.QueryRow(ctx, `SELECT position, acked_position, acked_digest, completion_root
		FROM synthetic_authority_position WHERE tenant_id=$1`, tenant).
		Scan(&m.position, &m.acked, &digest, &root)
	if errors.Is(err, pgx.ErrNoRows) {
		return m, nil
	}
	if err != nil {
		return m, err
	}
	m.present = true
	if len(digest) != 32 || len(root) != 32 {
		return m, errors.New("synthetic authority markers malformed")
	}
	copy(m.ackedDigest[:], digest)
	copy(m.completionRoot[:], root)
	return m, nil
}

// governingDigestRows are the canonical authority-bearing row sets of §5.1
// (D-5: all applicable authority-bearing fields, not only counters). The
// same canonical function binds every authority record and every C5
// recompute — it is the single definition of the rows-to-marker binding.
const governingDomain = "pp10-governing-v1"

var governingQueries = []string{
	// Full metadata records are encoded by synthetic_governing_row, a stable
	// SQL serializer pinned to UTC. Table tags plus deterministic primary-key
	// ordering frame every row; pending requests are excluded until a grant
	// makes them part of the governing authority set.
	`SELECT 'inspection_preserve_duty:'||synthetic_governing_row(r)
	 FROM synthetic_preserve_duties r WHERE tenant_id=$1 ORDER BY matter_id,actor_id`,
	`SELECT 'inspection_policy_revision:'||synthetic_governing_row(r)
	 FROM synthetic_inspection_policy_revisions r WHERE tenant_id=$1 ORDER BY matter_id,revision`,
	`SELECT 'inspection_approved_request:'||synthetic_governing_row(r)
	 FROM synthetic_inspection_requests r WHERE tenant_id=$1 AND grant_id IS NOT NULL ORDER BY id`,
	`SELECT 'membership_policy:'||synthetic_governing_row(r)
	 FROM synthetic_membership_policies r WHERE tenant_id=$1 ORDER BY project_id`,
	`SELECT 'membership_approved_request:'||synthetic_governing_row(r)
	 FROM synthetic_membership_requests r WHERE tenant_id=$1 AND EXISTS
	   (SELECT 1 FROM synthetic_membership_grants g WHERE g.tenant_id=r.tenant_id AND g.request_id=r.id) ORDER BY id`,
	`SELECT 'membership_grant:'||synthetic_governing_row(r)
	 FROM synthetic_membership_grants r WHERE tenant_id=$1 ORDER BY id`,
	`SELECT 'read_policy:'||synthetic_governing_row(r)
	 FROM synthetic_read_policies r WHERE tenant_id=$1 ORDER BY project_id,matter_id`,
	`SELECT 'read_approved_request:'||synthetic_governing_row(r)
	 FROM synthetic_read_requests r WHERE tenant_id=$1 AND EXISTS
	   (SELECT 1 FROM synthetic_read_grants g WHERE g.tenant_id=r.tenant_id AND g.request_id=r.id) ORDER BY id`,
	`SELECT 'read_grant:'||synthetic_governing_row(r)
	 FROM synthetic_read_grants r WHERE tenant_id=$1 ORDER BY id`,
	`SELECT 'tenant_role:'||synthetic_governing_row(r)
	 FROM tenant_roles r WHERE tenant_id=$1 ORDER BY user_id,role`,
	`SELECT 'grant_invalidation:'||synthetic_governing_row(r)
	 FROM synthetic_grant_invalidations r WHERE tenant_id=$1 ORDER BY grant_table,grant_id`,
	`SELECT 'user_authority:'||synthetic_governing_row(r)
	 FROM users r WHERE tenant_id=$1 ORDER BY id`,
	`SELECT 'project_authority:'||synthetic_governing_row(r)
	 FROM projects r WHERE tenant_id=$1 ORDER BY id`,
}

// GoverningDigest computes the canonical governing digest of the tenant's
// authority-bearing rows as visible inside the caller's transaction or
// pool. This is the single canonical serialization: the transitions, the
// handoff grant, the recovery fence/attestation and every C5 recompute all
// bind through it.
func GoverningDigest(ctx context.Context, q interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}, tenant string) (authority.Digest, error) {
	h := sha256.New()
	h.Write([]byte(governingDomain))
	h.Write([]byte{0})
	h.Write([]byte(tenant))
	h.Write([]byte{0})
	for _, query := range governingQueries {
		rows, err := q.Query(ctx, query, tenant)
		if err != nil {
			return authority.Digest{}, err
		}
		for rows.Next() {
			var line string
			if err := rows.Scan(&line); err != nil {
				rows.Close()
				return authority.Digest{}, err
			}
			h.Write([]byte(line))
			h.Write([]byte{'\n'})
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return authority.Digest{}, err
		}
		rows.Close()
	}
	var d authority.Digest
	copy(d[:], h.Sum(nil))
	return d, nil
}

// VerifiedGoverningImage reads the exact ordered canonical rows from the caller's
// consistent, fenced image transaction and releases them only if their digest
// matches an independently authenticated image digest. The caller is responsible
// for authenticating that digest and preserving the transaction boundary. This
// primitive does not interpret identities, prove uniqueness, classify grants, or
// provide durable custody; those obligations belong to the recovery consumer.
// Its resource limits fail closed rather than returning a partial image.
func VerifiedGoverningImage(ctx context.Context, tx pgx.Tx, tenant string, expected *authority.Digest) ([]string, error) {
	const maxRows = 100000
	const maxBytes = 64 << 20
	if expected == nil || *expected == (authority.Digest{}) || tenant == "" {
		return nil, errors.New("governing image: missing expected digest or tenant")
	}
	h := sha256.New()
	h.Write([]byte(governingDomain))
	h.Write([]byte{0})
	h.Write([]byte(tenant))
	h.Write([]byte{0})
	var image []string
	bytes := 0
	for _, query := range governingQueries {
		rows, err := tx.Query(ctx, query, tenant)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var line string
			if err := rows.Scan(&line); err != nil {
				rows.Close()
				return nil, err
			}
			if len(image) >= maxRows || len(line) > maxBytes-bytes {
				rows.Close()
				return nil, errors.New("governing image: resource limit exceeded")
			}
			bytes += len(line)
			image = append(image, line)
			h.Write([]byte(line))
			h.Write([]byte{'\n'})
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return nil, err
		}
		rows.Close()
	}
	var actual authority.Digest
	copy(actual[:], h.Sum(nil))
	if actual != *expected {
		return nil, errors.New("governing image: digest mismatch")
	}
	return image, nil
}

// bindGenesis performs the first-boot genesis binding (I-5): a tenant with
// no markers and an empty acknowledged chain binds position 0 to the pinned
// genesis digest. It refuses to bind anything else.
func (g *AuthorityGate) bindGenesis(ctx context.Context, tx pgx.Tx, tenant string, head authority.HeadInfo) error {
	if head.AuthorityHead != 0 || len(head.UnresolvedIntents) != 0 {
		return errors.New("synthetic authority genesis binding refused: chain is not empty")
	}
	if _, err := tx.Exec(ctx, `INSERT INTO synthetic_authority_position(tenant_id,position,acked_position,acked_digest)
		VALUES ($1,0,0,$2) ON CONFLICT (tenant_id) DO NOTHING`, tenant, head.GenesisDigest[:]); err != nil {
		return err
	}
	// instance.deployment_id is bound by the guarded handoff's target
	// acknowledgment (the guarded writer owns that column), never by the
	// serving login.
	return nil
}

// gateRefusalAudit writes the tenant-scoped continuity refusal ledger row
// (the durable `unknown/authority_unproven` signal of §7.3; Q rows count
// this ledger). Best-effort: an unwritable ledger never widens access.
func gateRefusalAudit(ctx context.Context, tx pgx.Tx, tenant string, state GateState, head authority.HeadInfo) {
	detail, err := json.Marshal([]any{string(state), head.AuthorityHead, head.AuthorityHeadDigest.String()})
	if err != nil {
		return
	}
	sum := sha256.Sum256(detail)
	_, _ = tx.Exec(ctx, `INSERT INTO synthetic_recovery_audit(tenant_id,action,outcome,detail_digest)
		VALUES ($1,'refusal','unknown',$2)`, tenant, sum[:])
}

// evaluate runs C1–C8 inside the caller's tenant-fence transaction (§5.3,
// §7.3). It performs no writes except the first-boot genesis binding.
func (g *AuthorityGate) evaluate(ctx context.Context, tx pgx.Tx, tenant string) (*gateSnapshot, error) {
	head, err := g.client.Head(ctx, tenant)
	snap := &gateSnapshot{head: head}
	headFailed := err != nil
	classify := func() error {
		m, err := readAuthorityMarkers(ctx, tx, tenant)
		if err != nil {
			snap.state = GateClosedUnverified
			gateStateDebug(GateClosedUnverified, tenant, "markers-read")
			return ErrGateClosed
		}
		snap.position, snap.acked, snap.ackedDigest, snap.completionRoot = m.position, m.acked, m.ackedDigest, m.completionRoot

		// C8 first: an active recovery admission/fence closes every lineage.
		if head.ControlSlot.Kind != "" || head.RecoveryActive {
			snap.state = GateRecoveryPending
			return ErrGateClosed
		}
		// C7: the caller's lineage must be the active binding; the AC
		// rejects the gated read for any other lineage with a snapshot.
		if headFailed {
			gateStateDebug(GateClosedLineage, tenant, "lineage")
			snap.state = GateClosedLineage
			gateStateDebug(GateClosedLineage, tenant, "lineage-head")
			return ErrGateClosed
		}
		if !m.present {
			if head.AuthorityHead == 0 && len(head.UnresolvedIntents) == 0 && head.LineageStatus == "active" {
				if err := g.bindGenesis(ctx, tx, tenant, head); err != nil {
					snap.state = GateClosedUnverified
					gateStateDebug(GateClosedUnverified, tenant, "genesis-bind")
					return ErrGateClosed
				}
				snap.acked = 0
				copy(snap.ackedDigest[:], head.GenesisDigest[:])
				copy(snap.completionRoot[:], head.CompletionRoot[:])
			} else {
				// Never bootstrapped against a non-empty chain: conflict,
				// never re-bootstrapped from PostgreSQL rows (Q-10).
				snap.state = GateClosedConflict
				gateStateDebug(GateClosedConflict, tenant, "never-bootstrapped-nonempty")
				return ErrGateClosed
			}
		}

		// C6 (fence) and C1 (pending), distinguished from conflict by
		// whether the chain suffix is this image's in-flight work.
		pending := m.position > m.acked
		if len(head.UnresolvedIntents) > 0 || pending {
			explained, explainErr := g.explainsPending(ctx, tx, tenant, head, m)
			if explainErr != nil {
				snap.state = GateClosedUnverified
				return ErrGateClosed
			}
			if explained {
				snap.state = GateClosedTransition
				gateStateDebug(GateClosedTransition, tenant, "unexplained-transition")
			} else {
				snap.state = GateClosedConflict
				gateStateDebug(GateClosedConflict, tenant, "intent-unexplained")
			}
			return ErrGateClosed
		}
		// C2: PostgreSQL is behind the acknowledged history (the restore
		// case), or ahead of the AC (lost chain).
		if head.AuthorityHead != m.acked {
			snap.state = GateClosedConflict
			gateStateDebug(GateClosedConflict, tenant, "C2-head-vs-acked")
			return ErrGateClosed
		}
		// C3: digest agreement at the acknowledged position; position 0 is
		// the pinned genesis.
		expected := head.AuthorityHeadDigest
		if m.acked == 0 {
			expected = head.GenesisDigest
		}
		if m.ackedDigest != expected {
			gateStateDebug(GateClosedConflict, tenant, "C3 markers digest mismatch")
			snap.state = GateClosedConflict
			gateStateDebug(GateClosedConflict, tenant, "C3-blank")
			return ErrGateClosed
		}
		// C4: the full chain from genesis verifies under the pinned key.
		chain, cerr := g.client.Chain(ctx, tenant, 0)
		if cerr != nil {
			snap.state = GateClosedUnverified
			gateStateDebug(GateClosedUnverified, tenant, "C4-chain-fetch")
			return ErrGateClosed
		}
		snap.chain = chain
		if err := g.client.VerifyChain(chain, head); err != nil {
			gateStateDebug(GateClosedConflict, tenant, "C4 "+err.Error())
			snap.state = GateClosedConflict
			gateStateDebug(GateClosedConflict, tenant, "C5-blank")
			return ErrGateClosed
		}
		// C5 (per release, D-5): the live rows must be the rows that
		// produced the acknowledged position — the governing digest BOUND
		// in the authority record at the acknowledged position (never the
		// record's own chain digest); an attestation head compares against
		// its post-recovery digest.
		want := head.PostRecoveryDigest
		if !head.AttestationHead {
			for i := range chain {
				if chain[i].Position == head.AuthorityHead {
					want = chain[i].GoverningDigest
				}
			}
		}
		got, derr := GoverningDigest(ctx, tx, tenant)
		if derr != nil || got != want {
			gateStateDebug(GateClosedConflict, tenant, "C5 governing digest mismatch")
			snap.state = GateClosedConflict
			gateStateDebug(GateClosedConflict, tenant, "C8-blank")
			return ErrGateClosed
		}
		// C8: exact completion-history agreement, never a numeric >=.
		if err := verifyCompletionLedger(ctx, tx, tenant, chain, head, m); err != nil {
			gateStateDebug(GateClosedConflict, tenant, "C8 "+err.Error())
			snap.state = GateClosedConflict
			gateStateDebug(GateClosedConflict, tenant, "post-C8")
			return ErrGateClosed
		}
		snap.state = GateOpenCurrent
		return nil
	}
	if err != nil {
		// Head itself failed: unverified (unreachable/timing out/genesis
		// mismatch) or, with a snapshot, lineage/recovery classification.
		var api *authority.APIError
		if errors.As(err, &api) && (api.Code == "forbidden" || api.Code == "cas_stale") {
			return snap, classify()
		}
		snap.state = GateClosedUnverified
		gateStateDebug(GateClosedUnverified, tenant, "head-error")
		return snap, ErrGateClosed
	}
	return snap, classify()
}

// verifyCompletionLedger is C8's receipt/audit check: every completed
// recovery in the chain has an exact control acknowledgment row in this
// image, and the cumulative root agrees (no unchecked >=, §9.4).
type completionWantTuple struct {
	attest   authority.Digest
	payload  authority.RecoveryCompletePayload
	raw      json.RawMessage
	root     authority.Digest
	foldRoot authority.Digest
}

func verifyCompletionLedger(ctx context.Context, tx pgx.Tx, tenant string, chain []authority.Record, head authority.HeadInfo, m authorityMarkers) error {
	// want binds each completion to its EXACT tuple: the recovery_complete
	// payload (receipt digest, audit identity, roots, serialization) at
	// the acknowledged position.
	want := map[uint64]*completionWantTuple{}
	prior := authority.Digest{}
	for i := range chain {
		r := &chain[i]
		if r.Kind != authority.KindRecoveryComplete {
			continue
		}
		var p authority.RecoveryCompletePayload
		if err := json.Unmarshal(r.Payload, &p); err != nil {
			return err
		}
		tuple := authority.CompletionTuple{RecoveryID: p.RecoveryID, FenceID: p.FenceID, AttestationPosition: p.AttestationPosition, AttestationDigest: p.AttestationDigest, CompletionID: p.CompletionID, ReceiptDigest: p.ReceiptDigest, AuditID: p.AuditID, ImageGeneration: p.ImageGeneration}
		if p.FenceID == "" || p.ImageGeneration == "" || authority.CompletionReceiptDigest(tuple) != p.ReceiptDigest {
			return errors.New("completion receipt does not bind exact fence and image generation")
		}
		root := authority.FoldRoot(prior, tuple)
		want[p.AttestationPosition] = &completionWantTuple{attest: p.AttestationDigest, payload: p, raw: r.Payload, root: p.NewRoot, foldRoot: root}
		if p.PriorRoot != prior {
			return errors.New("completion root chain disagrees with the prior completion")
		}
		prior = p.NewRoot
	}
	if uint64(len(want)) != head.CompletionCount {
		return errors.New("completion count disagrees with the chain")
	}
	// Only recovery acknowledgments belong to the completion ledger;
	// lineage-grant acknowledgments prove C7's grant binding instead.
	rows, err := tx.Query(ctx, `SELECT a.position, a.record_digest, a.receipt_digest, a.audit_id, a.completion_root, a.completion_payload,
        EXISTS(SELECT 1 FROM synthetic_recovery_audit r WHERE r.tenant_id=a.tenant_id AND r.id=a.audit_id AND r.action='completion' AND r.outcome='allow' AND r.detail_digest=a.receipt_digest)
        FROM synthetic_control_acknowledgments a WHERE a.tenant_id=$1 AND a.kind='recovery_attestation'`, tenant)
	if err != nil {
		return err
	}
	defer rows.Close()
	got := map[uint64]authority.Digest{}
	for rows.Next() {
		var pos uint64
		var digest, receipt, root, cpJSON []byte
		var auditID int64
		var auditPresent bool
		if err := rows.Scan(&pos, &digest, &receipt, &auditID, &root, &cpJSON, &auditPresent); err != nil {
			return err
		}
		if len(digest) != 32 {
			return errors.New("control acknowledgment digest malformed")
		}
		var d authority.Digest
		copy(d[:], digest)
		got[pos] = d
		w, ok := want[pos]
		if !ok {
			continue
		}
		// C8 is exact completion-history agreement, never numeric: each
		// durable receipt must bind the exact recovery_complete tuple —
		// receipt digest, audit identity, roots and the serialized
		// payload — and the folded root must equal the recorded root.
		if len(receipt) != 32 || !bytesEqual(receipt, w.payload.ReceiptDigest[:]) {
			return errors.New("completion receipt digest disagrees with the chain")
		}
		if !auditPresent {
			return errors.New("completion audit row missing or disagrees with receipt")
		}
		if fmt.Sprint(auditID) != w.payload.AuditID {
			return errors.New("completion audit identity disagrees with the chain")
		}
		if len(root) != 32 || !bytesEqual(root, w.payload.NewRoot[:]) || w.foldRoot != w.payload.NewRoot || w.root != w.foldRoot {
			return errors.New("completion root disagrees with the chain")
		}
		var cp authority.RecoveryCompletePayload
		if json.Unmarshal(cpJSON, &cp) != nil || cp != w.payload {
			return errors.New("durable completion payload disagrees with the chain")
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if len(got) > len(want) {
		return errors.New("control acknowledgment ledger has an unbound completion")
	}
	bridged, err := verifiedHistoricalBridgePositions(chain, want, got)
	if err != nil {
		return err
	}
	for pos, w := range want {
		if got[pos] != (authority.Digest{}) {
			if got[pos] != w.attest {
				return errors.New("control acknowledgment mismatch")
			}
			continue
		}
		if !bridged[pos] {
			return errors.New("historical completion lacks local receipt and authenticated superseding bridge")
		}
	}
	if m.completionRoot != head.CompletionRoot || prior != head.CompletionRoot {
		return errors.New("completion root disagrees with the head")
	}
	return nil
}

func verifiedHistoricalBridgePositions(chain []authority.Record, want map[uint64]*completionWantTuple, got map[uint64]authority.Digest) (map[uint64]bool, error) {
	// One bounded pass builds the position/slot indexes and the replay-history
	// digests of exactly the recoveries whose completions committed bridges
	// name, so bridge resolution stays near-linear in chain length instead of
	// rescanning the chain per completion and per entry. Recoveries outside
	// that set are not verified here, exactly as the per-recovery verifier was
	// only ever invoked for bridged entries.
	attestationsByPosition := map[uint64]authority.Record{}
	completionsBySlot := map[uint64]authority.Record{}
	for i := range chain {
		switch chain[i].Kind {
		case authority.KindRecoveryAttestation:
			attestationsByPosition[chain[i].Position] = chain[i]
		case authority.KindRecoveryComplete:
			completionsBySlot[chain[i].Slot] = chain[i]
		}
	}
	targeted := map[string]bool{}
	for i := range chain {
		if chain[i].Kind != authority.KindRecoveryAttestation {
			continue
		}
		var att authority.RecoveryAttestationPayload
		if json.Unmarshal(chain[i].Payload, &att) != nil || len(att.CompletionProvenance) == 0 {
			continue
		}
		if want[chain[i].Position] == nil {
			continue
		}
		receipt, present := got[chain[i].Position]
		if !present || receipt == (authority.Digest{}) || receipt != chain[i].Digest {
			continue
		}
		var bridge authority.HistoricalCompletionBridge
		if json.Unmarshal(att.CompletionProvenance, &bridge) != nil {
			continue
		}
		for _, entry := range bridge.Completions {
			targeted[entry.RecoveryID] = true
		}
	}
	replayDigests, err := authority.HistoricalReplayDigestsFor(chain, targeted)
	if err != nil {
		return nil, err
	}
	bridged := map[uint64]bool{}
	for _, attRec := range chain {
		if attRec.Kind != authority.KindRecoveryAttestation {
			continue
		}
		var att authority.RecoveryAttestationPayload
		if json.Unmarshal(attRec.Payload, &att) != nil || len(att.CompletionProvenance) == 0 {
			continue
		}
		if want[attRec.Position] == nil {
			// An attestation without a bound completion in the chain (a
			// mid-recovery attestation) cannot credit anything by itself.
			continue
		}
		receipt, present := got[attRec.Position]
		if !present || receipt == (authority.Digest{}) {
			// Orphan bridge: its anchoring attestation has no committed local
			// S6 receipt, so the bridge cannot open C8 by itself. The
			// positions it names must instead be covered by a later
			// superseding committed bridge or by their own local receipts;
			// the ledger loop below decides that.
			continue
		}
		if receipt != attRec.Digest {
			return nil, errors.New("historical bridge is not bound by its committed current S6 receipt")
		}
		var bridge authority.HistoricalCompletionBridge
		if json.Unmarshal(att.CompletionProvenance, &bridge) != nil || bridge.Version != "pp10-historical-completion-bridge-v1" || bridge.CurrentProjectedDigest != att.PostRecoveryDigest || len(bridge.Completions) == 0 {
			return nil, errors.New("historical completion bridge is malformed or unbound")
		}
		for _, entry := range bridge.Completions {
			target := want[entry.AttestationPosition]
			if target == nil || entry.AttestationPosition >= attRec.Position || target.payload.RecoveryID != entry.RecoveryID || target.payload.FenceID != entry.FenceID || target.payload.AttestationPosition != entry.AttestationPosition || target.payload.AttestationDigest != entry.AttestationDigest || target.payload.ReceiptDigest != entry.CompletionReceipt || target.payload.NewRoot != entry.CompletionRoot {
				return nil, errors.New("historical bridge does not bind the exact prior completion tuple")
			}
			targetAtt, attFound := attestationsByPosition[entry.AttestationPosition]
			if !attFound || targetAtt.Digest != entry.AttestationDigest || targetAtt.Kind != authority.KindRecoveryAttestation {
				return nil, errors.New("historical bridge root ancestry is absent")
			}
			targetComplete, completeFound := completionsBySlot[entry.CompletionSlot]
			if !completeFound || targetComplete.Digest != entry.CompletionDigest || targetComplete.Kind != authority.KindRecoveryComplete {
				return nil, errors.New("historical bridge root ancestry is absent")
			}
			var oldAtt authority.RecoveryAttestationPayload
			var oldComplete authority.RecoveryCompletePayload
			if json.Unmarshal(targetAtt.Payload, &oldAtt) != nil || json.Unmarshal(targetComplete.Payload, &oldComplete) != nil || oldAtt.PostRecoveryDigest != entry.PostRecoveryDigest || oldAtt.PostRecoveryDigest != bridge.CurrentProjectedDigest || oldComplete.RecoveryID != entry.RecoveryID || oldComplete.NewRoot != entry.CompletionRoot || oldComplete.ReceiptDigest != entry.CompletionReceipt {
				return nil, errors.New("historical bridge prior post-state or completion record mismatch")
			}
			replayDigest, digested := replayDigests[entry.AttestationPosition]
			if !digested || replayDigest != entry.ReplayHistoryDigest {
				return nil, errors.New("historical bridge replay history mismatch")
			}
			bridged[entry.AttestationPosition] = true
		}
	}
	return bridged, nil
}

// Startup is the I-5 constructor check: the AC must be reachable with the
// pinned genesis; the constructor refuses otherwise (matching #71's
// composition-startup-refusal semantics).

// SetGateStateDebug installs a diagnostic callback for closed-gate states.
// It exists for the tagged qualification harness and tests; production never
// installs a callback.
func SetGateStateDebug(fn func(state GateState, tenant, detail string)) { gateStateDebug = fn }

var gateStateDebug = func(state GateState, tenant, detail string) {}

func (g *AuthorityGate) Startup(ctx context.Context) error {
	_, err := g.client.Head(ctx, "startup-probe")
	if err == nil {
		return nil
	}
	var api *authority.APIError
	if errors.As(err, &api) {
		// The AC answered for this deployment only if its head snapshot
		// carries the client's genesis; a genesis mismatch (or an answer
		// without a matching snapshot, e.g. a re-provisioned AC) refuses
		// outright (D-5, Q-10).
		if api.Head != nil && api.Head.GenesisDigest == g.client.Genesis() {
			return nil
		}
		return ErrSyntheticUnavailable
	}
	return ErrSyntheticUnavailable
}

// GateStateFor reports the per-tenant gate state for readiness (I-5). It
// never mutates: a closed tenant is reported, not failed (§10).
func (g *AuthorityGate) GateStateFor(ctx context.Context, pool *pgxpool.Pool, tenant string) GateState {
	tx, err := pool.Begin(ctx)
	if err != nil {
		return GateClosedUnverified
	}
	defer tx.Rollback(context.Background()) //nolint:errcheck
	snap, _ := g.evaluate(ctx, tx, tenant)
	return snap.state
}

func bytesEqual(a []byte, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
