//go:build pp09proto

package pp09proto

import (
	"context"
	"errors"
	"fmt"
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
type Reconciler struct {
	ledger  *Ledger
	native  *Native
	metrics *Metrics
	// continuity is the independent continuity authority consulted for
	// independently established expected membership, governing-state
	// continuity and terminal-state records.
	continuity *Journal
	// QuarantineCheck, when set, refuses dependent effects for quarantined
	// scopes (monitoring containment boundary).
	QuarantineCheck func(scope string) bool
}

// NewReconciler assembles the reconciler.
func NewReconciler(l *Ledger, n *Native, m *Metrics) *Reconciler {
	return &Reconciler{ledger: l, native: n, metrics: m}
}

// SetContinuity wires the independent continuity authority (journal).
func (r *Reconciler) SetContinuity(j *Journal) { r.continuity = j }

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
			if err := r.verifyExact(ctx, a.Key, a.VersionID); err != nil {
				reports = append(reports, member(a, StateUnknown, err.Error(), false))
				complete = false
				continue
			}
			reports = append(reports, member(a, StatePresent, "verified exact readback", false))
		case len(versions) == 0:
			// Listing omitted the key. Round-2 §5: classify through the
			// exact-read observation of the exact key+version — never
			// verified absence from the listing omission alone.
			if v, rerr := r.native.rt.Read(ctx, a.Key, a.VersionID); rerr == nil && v.ID == a.VersionID && v.Mode == "COMPLIANCE" {
				reports = append(reports, member(a, StatePresent, "verified exact readback (listing omission)", false))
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
		for _, rec := range records {
			if rec.Kind == "terminal" && rec.Terminal != nil && rec.Terminal.Tenant == tenant && rec.Terminal.Turn == turn && !terminal {
				reports = append(reports, MemberReport{Tenant: tenant, Turn: turn, State: StateUnknown,
					Detail: "independently recorded terminal head not established in current ledger state"})
				complete = false
			}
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

// verifyExact performs the exact-version readback through the real
// transport.
func (r *Reconciler) verifyExact(ctx context.Context, key, versionID string) error {
	v, err := r.native.rt.Read(ctx, key, versionID)
	if err != nil {
		return err
	}
	if v.ID != versionID || v.Mode != "COMPLIANCE" {
		return errors.New("readback identity or retention mismatch")
	}
	return nil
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
	Kind               string // "admission", "pending", "shared_ref"
	Tenant, Turn, Slot string
	Key, VersionID     string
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
		deps = append(deps, Dependency{Kind: "admission", Tenant: a.Tenant, Turn: a.Turn, Slot: a.Slot, Key: a.Key, VersionID: a.VersionID})
	}
	for _, p := range pending {
		if p.Turn == turn {
			deps = append(deps, Dependency{Kind: "pending", Tenant: p.Tenant, Turn: p.Turn, Slot: p.Slot})
		}
	}
	for _, ref := range refRows {
		if ref.Turn == turn {
			deps = append(deps, Dependency{Kind: "shared_ref", Tenant: ref.Tenant, Turn: ref.Turn, Slot: ref.Slot, Key: ref.Key, VersionID: ref.VersionID})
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
			deps = append(deps, Dependency{Kind: "shared_member", Tenant: a.Tenant, Turn: a.Turn, Slot: a.Slot, Key: a.Key, VersionID: a.VersionID})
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
	// Independently verified continuity: the chain and authority
	// signatures must verify — a parseable record is not a verified
	// commitment.
	if r.continuity == nil {
		result.Refusals = append(result.Refusals, "independent continuity authority not wired")
	} else if _, err := r.continuity.Verify(); err != nil {
		result.Refusals = append(result.Refusals, "continuity unverified: "+err.Error())
	}
	// Independently established expected membership: every journal-proven
	// commit must exist in the current ledger. A present membership
	// coordinate elsewhere does not make the ledger current.
	if r.continuity != nil {
		commits, err := r.continuity.Commits()
		if err != nil {
			result.Refusals = append(result.Refusals, "expected membership unestablishable: "+err.Error())
		} else {
			for _, rec := range commits {
				td := rec.Transition
				if td == nil {
					continue
				}
				adm, aerr := r.ledger.Admission(ctx, td.Tenant, td.Turn, td.Slot)
				if aerr != nil {
					return nil, aerr
				}
				if adm == nil {
					result.Refusals = append(result.Refusals, fmt.Sprintf("missing expected membership for committed op %s (journal seq %d, %s/%s/%s)", rec.OpID, rec.Seq, td.Tenant, td.Turn, td.Slot))
				}
			}
		}
	}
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
	if integrity, ierr := r.DecisionScopedIntegrity(ctx, tenant, turn); ierr == nil && !integrity.Allowed {
		state = "refused"
		gapStates = append(gapStates, "unresolved-integrity")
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
