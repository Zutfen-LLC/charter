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
	// StateVersionAbsent: exact version verified absent (native NoSuchKey /
	// NoSuchVersion) with no plan row.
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
type Reconciler struct {
	ledger  *Ledger
	native  *Native
	metrics *Metrics
	// QuarantineCheck, when set, refuses dependent effects for quarantined
	// scopes (monitoring containment boundary).
	QuarantineCheck func(scope string) bool
}

// NewReconciler assembles the reconciler.
func NewReconciler(l *Ledger, n *Native, m *Metrics) *Reconciler {
	return &Reconciler{ledger: l, native: n, metrics: m}
}

// ReconcileTurn computes the expected-set report for one turn scope (the
// decision-relevant unit). It lists only the turn's exact coordinate range:
// no unrelated records are read.
func (r *Reconciler) ReconcileTurn(ctx context.Context, tenant, turn string) ([]MemberReport, bool, error) {
	admissions, err := r.ledger.Admissions(ctx, tenant)
	if err != nil {
		return nil, false, err
	}
	pending, err := r.ledger.PendingReservations(ctx, tenant)
	if err != nil {
		return nil, false, err
	}
	plans, err := r.ledger.PlansFor(ctx, tenant)
	if err != nil {
		return nil, false, err
	}
	planSet := map[string]bool{}
	for _, p := range plans {
		planSet[p["key"].(string)+"\x00"+p["version_id"].(string)] = true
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
			// No live version at the expected key: verified physical
			// absence (the listing itself is the absence observation when
			// the key is entirely unlisted).
			if planSet[a.Key+"\x00"+a.VersionID] {
				reports = append(reports, member(a, StatePlanBacked, "plan-backed removal", true))
			} else {
				reports = append(reports, member(a, StateVersionAbsent, "expected version absent without plan", false))
				complete = false
			}
		default:
			// Extra versions at the exact key: alias or unresolved debris.
			found := false
			for _, v := range versions {
				if v == a.VersionID {
					found = true
				}
			}
			reports = append(reports, member(a, StateAlias, fmt.Sprintf("%d live versions at coordinate (expected %v: %d extra)", len(versions), found, len(versions)-boolToInt(found)), false))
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
// (or plan-backed where a legitimate disposition applies); anything
// unknown, absent-without-plan, aliased or unresolved blocks the effect.
// Unrelated records outside the closure are never read.
type IntegrityResult struct {
	Allowed   bool
	Refusals  []string
	Verified  int
	ClosureSz int
}

func (r *Reconciler) DecisionScopedIntegrity(ctx context.Context, tenant, turn string) (*IntegrityResult, error) {
	if r.QuarantineCheck != nil && r.QuarantineCheck(tenant+"/"+turn) {
		r.metrics.add("integrity_quarantine_refusals", 1)
		return &IntegrityResult{Refusals: []string{"scope " + tenant + "/" + turn + " is quarantined by an open incident"}}, nil
	}
	deps, err := r.Closure(ctx, tenant, turn)
	if err != nil {
		return nil, err
	}
	result := &IntegrityResult{ClosureSz: len(deps)}
	plans, err := r.ledger.PlansFor(ctx, tenant)
	if err != nil {
		return nil, err
	}
	planSet := map[string]bool{}
	for _, p := range plans {
		planSet[p["key"].(string)+"\x00"+p["version_id"].(string)] = true
	}
	for _, d := range deps {
		switch d.Kind {
		case "pending":
			// Pending intents are expected inventory: they do not veto
			// effects on other members, but they are never a miss.
			continue
		case "admission", "shared_ref", "shared_member":
			if planSet[d.Key+"\x00"+d.VersionID] {
				// Legitimate plan-backed disposition of this exact
				// dependency.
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
	// Turn-level completeness: the turn's own report must be complete.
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
// A missing expected in-scope member refuses the complete manifest.
func (r *Reconciler) CaptureExport(ctx context.Context, tenant, turn, snapshotID string) (string, []MemberReport, error) {
	reports, complete, err := r.ReconcileTurn(ctx, tenant, turn)
	if err != nil {
		return "", nil, err
	}
	state := "complete"
	if !complete {
		state = "refused"
	}
	members := map[string]any{"members": reports}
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
// this exact version. Unknown or unresolved sibling references refuse.
func (r *Reconciler) DisposeShared(ctx context.Context, tenant, key, versionID string) error {
	plans, err := r.ledger.PlansFor(ctx, tenant)
	if err != nil {
		return err
	}
	planSet := map[string]bool{}
	for _, p := range plans {
		planSet[p["key"].(string)+"\x00"+p["version_id"].(string)] = true
	}
	if !planSet[key+"\x00"+versionID] {
		return errors.New("disposal refused: no exact plan row for this version")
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
			covered[a.Turn+"/"+a.Slot] = planSet[a.Key+"\x00"+a.VersionID]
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
			covered[ref.Turn+"/"+ref.Slot] = planSet[adm.Key+"\x00"+adm.VersionID]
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
