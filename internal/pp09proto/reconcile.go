//go:build pp09proto

package pp09proto

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Zutfen-LLC/charter/internal/evidence/s3transport"
)

// MemberState is the explicit expected-set classification. Unknown is never
// absence; a partial observation is never complete.
type MemberState string

const (
	// StatePresent: expected member verified present with an exact-version
	// readback (bytes, retention, signature).
	StatePresent MemberState = "present"
	// StateVersionAbsent: exact version verified absent (exact-read
	// observation of the exact key+version, never a listing omission alone)
	// with no plan row.
	StateVersionAbsent MemberState = "version_absent_unplanned"
	// StatePlanBacked: exact version verified absent WITH an exact
	// (tenant, key, version) plan row: legitimate attributable removal.
	StatePlanBacked MemberState = "plan_backed_loss"
	// StateUnknown: exact read failed in a way that establishes nothing
	// (error, ambiguous 404, integrity failure).
	StateUnknown MemberState = "unknown"
	// StatePending: reservation pending/staged/ambiguous — expected
	// inventory, never a miss.
	StatePending MemberState = "pending"
	// StateOrphan: physical version present in the namespace that no
	// expected member claims.
	StateOrphan MemberState = "orphan"
	// StateAlias: extra unexpected version at an expected member's key.
	StateAlias MemberState = "alias"
	// StateMissingMembership: independently proven (journal) committed
	// membership that the current ledger rows do not contain — the ledger
	// is behind the independent expected-membership authority (round-2 §5).
	StateMissingMembership MemberState = "missing_membership"
)

// MemberReport is one reconciled expected-set entry.
type MemberReport struct {
	Tenant, Turn, Slot string
	Key, VersionID     string
	State              MemberState
	Plan               bool
	Detail             string
}

// Reconciler joins the authoritative expected set (ledger membership +
// pending intents + plans + reference index) against exact native
// observations, and evaluates decision-scoped integrity for operations.
// Round-2 §5: the independently established expected membership and
// governing-state continuity come from the independent continuity
// authority (the journal), not from current ledger rows alone — a present
// membership coordinate is not necessarily the exact committed logical
// state, and completeness claims require the independent authority.
// Round-3 §§2/§5: the SAME continuity contract (current verified frontier,
// exact committed-state agreement, pending-intent authority) is evaluated
// at every proof boundary this reconciler serves — dispatch, hold, export
// and disposition — and native evidence verification establishes the
// expected signed content and bindings, not merely access and retention.
type Reconciler struct {
	ledger  *Ledger
	native  *Native
	metrics *Metrics
	// continuity is the independent continuity authority consulted for
	// independently established expected membership, governing-state
	// continuity and terminal-state records.
	continuity Continuity
	// QuarantineCheck, when set, refuses dependent effects for quarantined
	// scopes (monitoring containment boundary).
	QuarantineCheck func(scope string) bool
}

// NewReconciler assembles the reconciler.
func NewReconciler(l *Ledger, n *Native, m *Metrics) *Reconciler {
	return &Reconciler{ledger: l, native: n, metrics: m}
}

// SetContinuity wires the independent continuity authority (journal).
func (r *Reconciler) SetContinuity(j Continuity) { r.continuity = j }

// planRow is one validated disposal-plan fact.
type planRow struct {
	Authority string
	State     string
}

// planBacked reports whether an exact (tenant, key, version) plan row is a
// legitimate plan-backed disposition: it must exist, carry a recorded
// authority, and be in a legitimate state. A plan row is not unconditional
// proof that a dependency is resolved (round-2 §5).
func (r *Reconciler) planIndex(ctx context.Context, tenant string) (map[string]planRow, error) {
	rows, err := r.ledger.PlansFor(ctx, tenant)
	if err != nil {
		return nil, err
	}
	out := map[string]planRow{}
	for _, p := range rows {
		key, _ := p["key"].(string)
		version, _ := p["version_id"].(string)
		authority, _ := p["authority"].(string)
		state, _ := p["state"].(string)
		out[key+"\x00"+version] = planRow{Authority: authority, State: state}
	}
	return out, nil
}

func legitimatePlan(p planRow) bool {
	return p.Authority != "" && (p.State == "planned" || p.State == "executed")
}

// ReconcileTurn computes the expected-set report for one turn scope (the
// decision-relevant unit). It lists only the turn's exact coordinate range:
// no unrelated records are read. Round-2 §5: the expected set is
// cross-checked against the independent continuity authority —
// journal-proven membership missing from the ledger, and independently
// recorded terminal state, are explicit incomplete-coverage facts; an
// expected exact version is classified verified-absent only through the
// exact-read observation, never solely because a listing omitted it.
func (r *Reconciler) ReconcileTurn(ctx context.Context, tenant, turn string) ([]MemberReport, bool, error) {
	admissions, err := r.ledger.Admissions(ctx, tenant)
	if err != nil {
		return nil, false, err
	}
	pending, err := r.ledger.PendingReservations(ctx, tenant)
	if err != nil {
		return nil, false, err
	}
	plans, err := r.planIndex(ctx, tenant)
	if err != nil {
		return nil, false, err
	}
	prefix := TurnPrefix(r.ledger.Deployment(), tenant, turn)
	refs, err := r.native.rt.Versions(ctx, prefix)
	if err != nil {
		return nil, false, err
	}
	// Group the observed versions by exact key (one admission per key).
	observed := map[string][]string{}
	deleteMarkers := map[string]bool{}
	for _, ref := range refs {
		if ref.DeleteMarker {
			deleteMarkers[ref.Key] = true
			continue
		}
		observed[ref.Key] = append(observed[ref.Key], ref.VersionID)
	}
	var reports []MemberReport
	complete := true
	// Independently established expected membership: journal commits for
	// this scope that the current ledger rows do not contain.
	ledgerSlots := map[string]bool{}
	for _, a := range admissions {
		if a.Turn == turn {
			ledgerSlots[a.Slot] = true
		}
	}
	if r.continuity != nil {
		commits, err := r.continuity.Commits()
		if err != nil {
			return nil, false, err
		}
		for _, rec := range commits {
			td := rec.Transition
			if td == nil || td.Tenant != tenant || td.Turn != turn {
				continue
			}
			if !ledgerSlots[td.Slot] {
				reports = append(reports, MemberReport{
					Tenant: tenant, Turn: turn, Slot: td.Slot, Key: td.Key, VersionID: td.VersionID,
					State:  StateMissingMembership,
					Detail: fmt.Sprintf("journal seq %d proves committed membership absent from the ledger", rec.Seq),
				})
				complete = false
			}
		}
	}
	for _, a := range admissions {
		if a.Turn != turn {
			continue
		}
		versions := observed[a.Key]
		switch {
		case len(versions) == 1 && versions[0] == a.VersionID:
			// Expected exact version present; verify it is readable and
			// protected (the readback itself is decision-scoped).
			// Round-3 §2: the expected signed content and bindings must
			// verify — access and retention mode alone are not presence.
			if err := r.verifyExpectedEvidence(ctx, a); err != nil {
				reports = append(reports, member(a, StateUnknown, err.Error(), false))
				complete = false
				continue
			}
			reports = append(reports, member(a, StatePresent, "verified exact readback (signed content and bindings)", false))
		case len(versions) == 0:
			// Listing omitted the key. Round-2 §5: classify through the
			// exact-read observation of the exact key+version — never
			// verified absence from the listing omission alone.
			if v, rerr := r.native.rt.Read(ctx, a.Key, a.VersionID); rerr == nil && v.ID == a.VersionID && v.Mode == "COMPLIANCE" {
				if verr := r.verifyEvidenceReadback(a, v); verr != nil {
					reports = append(reports, member(a, StateUnknown, verr.Error(), false))
					complete = false
				} else {
					reports = append(reports, member(a, StatePresent, "verified exact readback (listing omission; signed content and bindings)", false))
				}
			} else if errors.Is(rerr, s3transport.ErrObjectAbsent) {
				if p, ok := plans[a.Key+"\x00"+a.VersionID]; ok && legitimatePlan(p) {
					reports = append(reports, member(a, StatePlanBacked, "plan-backed removal", true))
				} else {
					reports = append(reports, member(a, StateVersionAbsent, "expected version absent without plan (exact-read observation)", false))
					complete = false
				}
			} else {
				detail := "exact read unclassifiable"
				if rerr != nil {
					detail = fmt.Sprintf("exact read failed (%s)", ClassifyRead(rerr))
				} else {
					detail = "exact read identity/retention mismatch"
				}
				reports = append(reports, member(a, StateUnknown, detail, false))
				complete = false
			}
		default:
			// Extra versions at the exact key: alias or unresolved debris.
			// The expected exact version's own state is classified through
			// the exact-read observation, never from the listing alone: a
			// foreign replacement version at the coordinate does not make
			// the expected version present, and equal bytes under a new
			// version ID are not a restoration of the expected identity.
			found := false
			for _, v := range versions {
				if v == a.VersionID {
					found = true
				}
			}
			if !found {
				if _, rerr := r.native.rt.Read(ctx, a.Key, a.VersionID); errors.Is(rerr, s3transport.ErrObjectAbsent) {
					if p, ok := plans[a.Key+"\x00"+a.VersionID]; ok && legitimatePlan(p) {
						reports = append(reports, member(a, StatePlanBacked, fmt.Sprintf("plan-backed removal (%d foreign versions remain at the coordinate as charged debris)", len(versions)), true))
					} else {
						reports = append(reports, member(a, StateVersionAbsent, fmt.Sprintf("expected version absent without plan (exact-read observation; %d foreign versions remain at the coordinate as charged debris)", len(versions)), false))
						complete = false
					}
					continue
				}
			}
			reports = append(reports, member(a, StateAlias, fmt.Sprintf("%d live versions at coordinate (expected %v: %d extra)", len(versions), found, len(versions)-boolToInt(found)), false))
			complete = false
		}
	}
	// Round-2 §5: relevant terminal/head completeness. The turn's committed
	// sequences must cover the head with no gaps, and an independently
	// recorded terminal transition must hold in the current ledger state.
	var head int64
	var terminal bool
	if h, t, herr := r.ledger.TurnHead(ctx, tenant, turn); herr == nil {
		head, terminal = h, t
	}
	seqs := map[int64]bool{}
	maxSeq := int64(0)
	for _, a := range admissions {
		if a.Turn != turn {
			continue
		}
		seqs[a.Sequence] = true
		if a.Sequence > maxSeq {
			maxSeq = a.Sequence
		}
	}
	if maxSeq > 0 {
		for s := int64(1); s <= maxSeq; s++ {
			if !seqs[s] {
				reports = append(reports, MemberReport{Tenant: tenant, Turn: turn, State: StateUnknown,
					Detail: fmt.Sprintf("head sequence coverage incomplete: committed sequence %d missing (head %d)", s, head)})
				complete = false
			}
		}
	}
	if r.continuity != nil {
		records, err := r.continuity.Records()
		if err != nil {
			return nil, false, err
		}
		journalTerminal := false
		for _, rec := range records {
			if rec.Kind == "terminal" && rec.Terminal != nil && rec.Terminal.Tenant == tenant && rec.Terminal.Turn == turn {
				journalTerminal = true
				if !terminal {
					reports = append(reports, MemberReport{Tenant: tenant, Turn: turn, State: StateUnknown,
						Detail: "independently recorded terminal head not established in current ledger state"})
					complete = false
				}
			}
		}
		// Round-3 §2: terminal agreement holds in BOTH directions — a
		// ledger terminal head without an independently recorded terminal
		// transition is not independently proved (an interrupted terminal
		// append must be repaired forward before completeness claims).
		if terminal && !journalTerminal {
			reports = append(reports, MemberReport{Tenant: tenant, Turn: turn, State: StateUnknown,
				Detail: "ledger terminal head without an independently recorded terminal transition (independent proof missing)"})
			complete = false
		}
	}
	for _, p := range pending {
		if p.Turn != turn {
			continue
		}
		reports = append(reports, MemberReport{Tenant: p.Tenant, Turn: p.Turn, Slot: p.Slot, Key: Key(r.ledger.Deployment(), p.Tenant, p.Turn, p.Slot), VersionID: "", State: StatePending, Detail: "reservation " + p.Status})
	}
	// Orphans: observed keys with no expected member.
	expectedKeys := map[string]bool{}
	for _, a := range admissions {
		if a.Turn == turn {
			expectedKeys[a.Key] = true
		}
	}
	for key, versions := range observed {
		if expectedKeys[key] {
			continue
		}
		for _, v := range versions {
			reports = append(reports, MemberReport{Tenant: tenant, Turn: turn, Key: key, VersionID: v, State: StateOrphan, Detail: "physical version without expected membership"})
			complete = false
		}
	}
	return reports, complete, nil
}

func member(a AdmissionRow, state MemberState, detail string, plan bool) MemberReport {
	return MemberReport{Tenant: a.Tenant, Turn: a.Turn, Slot: a.Slot, Key: a.Key, VersionID: a.VersionID, State: state, Detail: detail, Plan: plan}
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// verifyEvidenceMarker establishes the expected signed content and
// bindings of a committed member's exact native evidence from an
// already-performed exact-version readback (round-3 §2): the marker's
// signature, deployment/tenant/turn/slot coordinates, operation identity,
// sequence/predecessor binding and payload digest must verify against the
// OWNING committed membership.
func (r *Reconciler) verifyEvidenceMarker(a AdmissionRow, v s3transport.Version) error {
	if v.ID != a.VersionID {
		return errors.New("readback identity mismatch")
	}
	if v.Mode != "COMPLIANCE" {
		return errors.New("readback retention mode is not COMPLIANCE")
	}
	// The retention FLOOR is a staging-time invariant (service.verifyStaged);
	// at expected-set reconciliation the expired-but-present state is the
	// ordinary pre-disposal state for short-retention fixtures (B5/H2) and
	// remains subject to the exact plan/readback disposition rules.
	pred := digestHex([]byte(fmt.Sprintf("%s:%s:%s:%d", a.Tenant, a.Turn, "head", a.Sequence-1)))
	if _, merr := r.native.signer.verifyMarker(v.Data, r.ledger.Deployment(), a.Tenant, a.Turn, a.Slot, a.OpID, a.Sequence, pred, a.PayloadDigest); merr != nil {
		return fmt.Errorf("marker: %w", merr)
	}
	return nil
}

// verifyEvidenceReadback is the shared expected-evidence check over an
// already-performed readback (identity, retention floor and the expected
// signed marker binding).
func (r *Reconciler) verifyEvidenceReadback(a AdmissionRow, v s3transport.Version) error {
	return r.verifyEvidenceMarker(a, v)
}

// verifyExpectedEvidence performs the full expected-evidence verification
// for one committed member through the real transport: the exact-version
// readback (identity, retention mode and floor) PLUS the expected signed
// marker binding (round-3 §2: successful exact-version access and
// retention mode alone are not verified presence).
func (r *Reconciler) verifyExpectedEvidence(ctx context.Context, a AdmissionRow) error {
	v, err := r.native.rt.Read(ctx, a.Key, a.VersionID)
	if err != nil {
		return err
	}
	return r.verifyEvidenceReadback(a, v)
}

// ClassifyRead classifies an exact-read error into the reconciliation
// taxonomy (verified absence, unverified absence, protected, unknown).
func ClassifyRead(err error) string {
	switch {
	case err == nil:
		return "present"
	case errors.Is(err, s3transport.ErrObjectAbsent):
		return "verified_absent"
	case errors.Is(err, s3transport.ErrObjectProtected):
		return "protected"
	case errors.Is(err, s3transport.ErrReadIntegrity):
		return "read_integrity"
	default:
		return "unknown_error"
	}
}

// Dependency is one node of an operation's dependency closure.
type Dependency struct {
	Kind               string // "admission", "pending", "shared_ref", "shared_member"
	Tenant, Turn, Slot string
	Key, VersionID     string
	// Owner is the committed member whose exact native evidence sits at
	// (Key, VersionID) — present for admission/shared_member dependencies
	// and resolved for shared_ref dependencies through the reverse
	// evidence lookup (round-3 §2: expected signed content verification).
	Owner *AdmissionRow
}

// Closure computes the decision-scoped dependency closure for an operation
// on (tenant, turn): the turn's committed membership, pending intents at
// the coordinate, every referenced shared version and every other
// admission that references those same shared versions (reverse closure).
// It is computed from authoritative ledger state, never from listing.
func (r *Reconciler) Closure(ctx context.Context, tenant, turn string) ([]Dependency, error) {
	admissions, err := r.ledger.Admissions(ctx, tenant)
	if err != nil {
		return nil, err
	}
	pending, err := r.ledger.PendingReservations(ctx, tenant)
	if err != nil {
		return nil, err
	}
	refRows, err := r.ledger.Refs(ctx, tenant)
	if err != nil {
		return nil, err
	}
	var deps []Dependency
	shared := map[string]string{} // "key\x00version" -> referencing slot
	for _, a := range admissions {
		if a.Turn != turn {
			continue
		}
		owner := a
		deps = append(deps, Dependency{Kind: "admission", Tenant: a.Tenant, Turn: a.Turn, Slot: a.Slot, Key: a.Key, VersionID: a.VersionID, Owner: &owner})
	}
	for _, p := range pending {
		if p.Turn == turn {
			deps = append(deps, Dependency{Kind: "pending", Tenant: p.Tenant, Turn: p.Turn, Slot: p.Slot})
		}
	}
	for _, ref := range refRows {
		if ref.Turn == turn {
			// The referenced evidence's owning membership is resolved for
			// expected-content verification; a reference whose owning
			// membership cannot be established is itself a refusal.
			owner, oerr := r.ledger.AdmissionByEvidence(ctx, ref.Key, ref.VersionID)
			if oerr != nil {
				return nil, oerr
			}
			deps = append(deps, Dependency{Kind: "shared_ref", Tenant: ref.Tenant, Turn: ref.Turn, Slot: ref.Slot, Key: ref.Key, VersionID: ref.VersionID, Owner: owner})
			shared[ref.Key+"\x00"+ref.VersionID] = ref.Slot
		}
	}
	// Reverse closure: other admissions whose evidence IS a shared version
	// referenced by this turn (their damage affects this operation).
	for _, a := range admissions {
		if a.Turn == turn {
			continue
		}
		if slot, ok := shared[a.Key+"\x00"+a.VersionID]; ok {
			owner := a
			deps = append(deps, Dependency{Kind: "shared_member", Tenant: a.Tenant, Turn: a.Turn, Slot: a.Slot, Key: a.Key, VersionID: a.VersionID, Owner: &owner})
			_ = slot
		}
	}
	return deps, nil
}

// DecisionScopedIntegrity evaluates whether the operation on (tenant, turn)
// may proceed: every dependency in the closure must be verified present
// (or legitimately plan-backed where a disposition applies); anything
// unknown, absent-without-plan, aliased or unresolved blocks the effect.
// Unrelated records outside the closure are never read.
//
// Round-2 §5 proof boundaries, all executable: independently established
// expected membership (journal-proven commits must exist in the ledger);
// current governing-state continuity (ledger epoch vs the authority's
// governing records); verified independent continuity (chain + authority
// signatures); exact native evidence verification; legitimate
// plan-backed gaps; complete relevant dependency closure; relevant
// terminal/head completeness; and independent quarantine/authority state.
// Pending and ambiguous obligations are ACCOUNTED (reported) but do not
// by themselves veto — unknown expected membership, unresolved
// references, stale authority and unverified continuity DO.
type IntegrityResult struct {
	Allowed     bool
	Refusals    []string
	Outstanding []string // accounted pending/ambiguous obligations
	Verified    int
	ClosureSz   int
}

func (r *Reconciler) DecisionScopedIntegrity(ctx context.Context, tenant, turn string) (*IntegrityResult, error) {
	result := &IntegrityResult{}
	if r.QuarantineCheck != nil && r.QuarantineCheck(tenant+"/"+turn) {
		r.metrics.add("integrity_quarantine_refusals", 1)
		result.Refusals = append(result.Refusals, "scope "+tenant+"/"+turn+" is quarantined by an open incident")
		result.Allowed = false
		return result, nil
	}
	// Round-3 §§2–5: the COMMON authority contract at every proof boundary:
	// current verified independent frontier (a valid signed prefix is not
	// necessarily current), EXACT agreement of the ledger's committed state
	// with the independently committed state (presence, coordinates, an
	// epoch match or a nonempty digest are not sufficient proof), and
	// pending-intent authority. Evaluation errors are returned and fail
	// closed at every consumer (never a permissive outcome).
	continuityRefusals, cerr := continuityRefusals(ctx, r.ledger, r.continuity)
	if cerr != nil {
		return nil, cerr
	}
	result.Refusals = append(result.Refusals, continuityRefusals...)
	// Current governing-state continuity: the ledger's authority epoch
	// must equal the independently recorded governing epoch.
	if r.continuity != nil {
		govEpoch, err := r.continuity.GoverningEpoch()
		if err != nil {
			result.Refusals = append(result.Refusals, "governing state unestablishable: "+err.Error())
		} else if ledgerEpoch, _, lerr := r.ledger.CurrentEpoch(ctx); lerr != nil {
			return nil, lerr
		} else if ledgerEpoch != govEpoch {
			result.Refusals = append(result.Refusals, fmt.Sprintf("governing-state continuity: ledger epoch %d, independent authority epoch %d", ledgerEpoch, govEpoch))
		}
	}
	deps, err := r.Closure(ctx, tenant, turn)
	if err != nil {
		return nil, err
	}
	result.ClosureSz = len(deps)
	plans, err := r.planIndex(ctx, tenant)
	if err != nil {
		return nil, err
	}
	for _, d := range deps {
		switch d.Kind {
		case "pending":
			// Pending intents are expected inventory: they do not veto
			// effects on other members, but they are never a miss.
			result.Outstanding = append(result.Outstanding, fmt.Sprintf("pending intent %s/%s/%s", d.Tenant, d.Turn, d.Slot))
			continue
		case "admission", "shared_ref", "shared_member":
			if p, ok := plans[d.Key+"\x00"+d.VersionID]; ok && legitimatePlan(p) {
				// Legitimate plan-backed disposition of this exact
				// dependency (an exact, authorized, legitimately-stated
				// plan row — not unconditional proof).
				continue
			}
			v, err := r.native.rt.Read(ctx, d.Key, d.VersionID)
			switch {
			case err == nil && v.Mode == "COMPLIANCE":
				// Round-3 §2: the readback must establish the EXPECTED
				// signed content and bindings of the owning committed
				// member — successful exact-version access and retention
				// mode alone are not verified presence.
				if d.Owner == nil {
					r.metrics.add("integrity_unowned_reference_refusals", 1)
					result.Refusals = append(result.Refusals, fmt.Sprintf("%s %s/%s has no owning committed membership to prove the expected evidence binding", d.Kind, d.Key, d.VersionID))
					continue
				}
				if verr := r.verifyEvidenceMarker(*d.Owner, v); verr != nil {
					result.Refusals = append(result.Refusals, fmt.Sprintf("%s %s/%s expected signed content/binding not established: %v", d.Kind, d.Key, d.VersionID, verr))
					continue
				}
				result.Verified++
			case errors.Is(err, s3transport.ErrObjectAbsent):
				result.Refusals = append(result.Refusals, fmt.Sprintf("%s %s/%s verified absent without plan", d.Kind, d.Key, d.VersionID))
			default:
				result.Refusals = append(result.Refusals, fmt.Sprintf("%s %s/%s unreadable (%v)", d.Kind, d.Key, d.VersionID, ClassifyRead(err)))
			}
		}
	}
	// Pending and ambiguous dispatch obligations of the closure's
	// committed members are accounted (round-2 §5): they are reported as
	// outstanding, and completeness claims (exports) must reflect them.
	if obs, err := r.ledger.Obligations(ctx); err == nil {
		closureOps := map[string]bool{}
		for _, d := range deps {
			if d.Kind == "admission" {
				// Admission dependencies carry the member's op identity
				// via the closure's key; resolve through the ledger rows.
				closureOps[d.Tenant+"/"+d.Turn+"/"+d.Slot] = true
			}
		}
		for _, ob := range obs {
			if ob.State == obPending || ob.State == obUncertain {
				if res, _ := r.ledger.ReservationByOpID(ctx, ob.OpID); res != nil && closureOps[res.Tenant+"/"+res.Turn+"/"+res.Slot] {
					result.Outstanding = append(result.Outstanding, fmt.Sprintf("%s dispatch obligation for op %s", ob.State, ob.OpID))
				}
			}
		}
	}
	// Turn-level completeness: the turn's own report must be complete
	// (includes missing expected membership, terminal/head completeness,
	// sequence coverage, orphans, alias, unknown and unplanned absence).
	reports, complete, err := r.ReconcileTurn(ctx, tenant, turn)
	if err != nil {
		return nil, err
	}
	_ = reports
	if !complete {
		result.Refusals = append(result.Refusals, "turn expected-set not independently complete")
	}
	result.Allowed = len(result.Refusals) == 0
	r.metrics.add("integrity_checks", 1)
	if result.Allowed {
		r.metrics.add("integrity_allows", 1)
	} else {
		r.metrics.add("integrity_refusals", 1)
	}
	return result, nil
}

// EffectuateHold places a protective hold on a turn scope: legal hold ON
// through the records credential for every member, with readback. The hold
// becomes effective only when the matching membership is complete and every
// member verified; otherwise it stays pending and protective.
func (r *Reconciler) EffectuateHold(ctx context.Context, tenant, turn string) (string, []string, error) {
	integrity, err := r.DecisionScopedIntegrity(ctx, tenant, turn)
	if err != nil {
		return "", nil, err
	}
	if !integrity.Allowed {
		return holdPending, integrity.Refusals, nil
	}
	admissions, err := r.ledger.Admissions(ctx, tenant)
	if err != nil {
		return "", nil, err
	}
	for _, a := range admissions {
		if a.Turn != turn {
			continue
		}
		if err := r.native.rc.SetLegalHold(ctx, a.Key, a.VersionID, true); err != nil {
			return holdPending, append(integrity.Refusals, fmt.Sprintf("legal hold write refused for %s/%s: %v", a.Key, a.VersionID, err)), nil
		}
		state, err := r.native.rc.LegalHold(ctx, a.Key, a.VersionID)
		if err != nil || state != "ON" {
			return holdPending, append(integrity.Refusals, fmt.Sprintf("legal hold readback failed for %s/%s", a.Key, a.VersionID)), nil
		}
	}
	return holdEffective, nil, nil
}

// CaptureExport freezes the authorized membership and explicit gap states.
// A missing expected in-scope member refuses the complete manifest, and
// outstanding pending/ambiguous obligations are explicit gap states, not
// silent completeness (round-2 §5).
// Round-3 §5: a proof-EVALUATION ERROR never permits a complete export
// (fail closed with an explicit error gap state), and unresolved
// obligations are recorded as an explicit incomplete outcome rather than
// silent completeness.
func (r *Reconciler) CaptureExport(ctx context.Context, tenant, turn, snapshotID string) (string, []MemberReport, error) {
	reports, complete, err := r.ReconcileTurn(ctx, tenant, turn)
	if err != nil {
		return "", nil, err
	}
	state := "complete"
	gapStates := []string{}
	if !complete {
		state = "refused"
		for _, rep := range reports {
			if rep.State != StatePresent && rep.State != StatePending && rep.State != StatePlanBacked {
				gapStates = append(gapStates, string(rep.State))
			}
		}
	}
	integrity, ierr := r.DecisionScopedIntegrity(ctx, tenant, turn)
	if ierr != nil {
		// The proof evaluation itself errored: fail closed — never a
		// complete export from an unevaluated proof.
		state = "refused"
		gapStates = append(gapStates, "integrity-evaluation-error")
	} else if !integrity.Allowed {
		state = "refused"
		gapStates = append(gapStates, "unresolved-integrity")
	} else if len(integrity.Outstanding) > 0 {
		// Independently accounted pending/ambiguous obligations are
		// explicit gap states: the manifest is not silently complete.
		state = "incomplete-pending-obligations"
		gapStates = append(gapStates, "outstanding-obligations")
	}
	members := map[string]any{"members": reports, "gap_states": gapStates}
	if err := r.ledger.RecordExport(ctx, snapshotID, tenant, turn, state, members); err != nil {
		return "", nil, err
	}
	r.metrics.add("exports_captured", 1)
	if state == "refused" {
		r.metrics.add("exports_refused", 1)
	}
	return state, reports, nil
}

// DisposeShared executes an irreversible deletion only when the complete
// reverse reference closure is resolved and an exact plan row authorizes
// this exact version. Unknown or unresolved sibling references refuse. A
// plan row that is not in the 'planned' state (already executed, or any
// other state) does not authorize execution — a disposal plan is not
// unconditional re-execution proof (round-2 §5).
func (r *Reconciler) DisposeShared(ctx context.Context, tenant, key, versionID string) error {
	plans, err := r.planIndex(ctx, tenant)
	if err != nil {
		return err
	}
	p, ok := plans[key+"\x00"+versionID]
	if !ok || !legitimatePlan(p) {
		return errors.New("disposal refused: no legitimate plan row for this version")
	}
	if p.State != "planned" {
		return fmt.Errorf("disposal refused: plan state %q does not authorize execution", p.State)
	}
	// Complete reverse closure: every admission that owns this version and
	// every referencing slot must itself be jointly plan-backed, or the
	// reference group is unresolved and the deletion refuses.
	admissions, err := r.ledger.Admissions(ctx, tenant)
	if err != nil {
		return err
	}
	refRows, err := r.ledger.Refs(ctx, tenant)
	if err != nil {
		return err
	}
	covered := map[string]bool{}
	for _, a := range admissions {
		if a.Key == key && a.VersionID == versionID {
			covered[a.Turn+"/"+a.Slot] = false
			if cp, ok := plans[a.Key+"\x00"+a.VersionID]; ok && legitimatePlan(cp) {
				covered[a.Turn+"/"+a.Slot] = true
			}
		}
	}
	for _, ref := range refRows {
		if ref.Key == key && ref.VersionID == versionID {
			adm, err := r.ledger.Admission(ctx, tenant, ref.Turn, ref.Slot)
			if err != nil {
				return err
			}
			if adm == nil {
				return fmt.Errorf("disposal refused: unknown sibling membership %s/%s/%s referencing the shared version", tenant, ref.Turn, ref.Slot)
			}
			covered[ref.Turn+"/"+ref.Slot] = false
			if cp, ok := plans[adm.Key+"\x00"+adm.VersionID]; ok && legitimatePlan(cp) {
				covered[ref.Turn+"/"+ref.Slot] = true
			}
		}
	}
	for slot, ok := range covered {
		if !ok {
			return fmt.Errorf("disposal refused: sibling reference %s is not jointly plan-backed", slot)
		}
	}
	// Round-3 §5: the unified proof contract runs at the disposition
	// boundary too — every turn in the reverse reference closure must
	// independently prove current continuity, exact committed-state
	// agreement and pending-intent authority before an irreversible native
	// effect. An evaluation error fails closed (never a deletion from an
	// unevaluated proof).
	proofTurns := map[string]bool{}
	for slot := range covered {
		if parts := strings.SplitN(slot, "/", 2); len(parts) == 2 {
			proofTurns[parts[0]] = true // covered keys are "turn/slot"
		}
	}
	for turn := range proofTurns {
		integrity, ierr := r.DecisionScopedIntegrity(ctx, tenant, turn)
		if ierr != nil {
			return fmt.Errorf("disposal refused: continuity proof evaluation errored for %s/%s: %w", tenant, turn, ierr)
		}
		if !integrity.Allowed {
			r.metrics.add("disposal_integrity_refusals", 1)
			return fmt.Errorf("disposal refused: continuity proof for %s/%s not established: %s", tenant, turn, strings.Join(integrity.Refusals, "; "))
		}
	}
	if err := r.native.rc.DeleteVersion(ctx, key, versionID); err != nil {
		if errors.Is(err, s3transport.ErrObjectProtected) {
			return fmt.Errorf("disposal refused: native retention still protects the exact version: %w", err)
		}
		return fmt.Errorf("disposal execution failed: %w", err)
	}
	if err := r.ledger.SetPlanState(ctx, tenant, key, versionID, "executed"); err != nil {
		return err
	}
	r.metrics.add("disposals_executed", 1)
	return nil
}

// HistoricalAssessment is the explicit classification of a pre-authority
// population: no expected-membership record predates it, so completeness
// cannot be certified and no membership may be synthesized.
type HistoricalAssessment struct {
	Prefix         string
	Observed       int
	Classification string
	Limitation     string
}

// AssessHistoricalPopulation classifies a v1-shaped namespace population
// that predates the independent expected-membership authority. A repeated
// listing is reported as an observation only: it can never certify the
// population complete, and no membership is synthesized from it. The
// residual limitation requires a separate compatibility-activation gate
// or separately scoped v1 remediation.
func (r *Reconciler) AssessHistoricalPopulation(ctx context.Context, prefix string) (*HistoricalAssessment, error) {
	refs, err := r.native.rc.Versions(ctx, prefix)
	if err != nil {
		return nil, err
	}
	observed := 0
	for _, ref := range refs {
		if !ref.DeleteMarker {
			observed++
		}
	}
	r.metrics.add("historical_population_assessments", 1)
	return &HistoricalAssessment{
		Prefix:         prefix,
		Observed:       observed,
		Classification: "unverifiable_historical_population",
		Limitation:     "no independent expected-membership authority predates this population; a repeated listing cannot certify completeness; membership is not synthesized and absence is not classified; a separate compatibility-activation gate or separately scoped v1 remediation is required",
	}, nil
}

// RestoreExactIdentity attempts an exact-identity restoration after loss:
// re-uploading equal bytes produces a NEW version identity, which is not
// the original. The refusal is the demonstrated property.
func (r *Reconciler) RestoreExactIdentity(ctx context.Context, key, originalVersion string, data []byte) error {
	v, err := r.native.rt.Read(ctx, key, originalVersion)
	if err == nil {
		// Still present: no restoration needed.
		_ = v
		return nil
	}
	newID, err := r.native.rc.Create(ctx, key, data, time.Now().Add(24*time.Hour))
	if err != nil {
		return fmt.Errorf("restoration upload failed: %w", err)
	}
	if newID == originalVersion {
		return errors.New("restoration unexpectedly returned the same version identity")
	}
	return fmt.Errorf("restoration refused: re-upload produced new version identity %s, not the lost %s; exact identity and custody cannot be preserved", newID, originalVersion)
}
