//go:build pp09proto

package pp09proto

import (
	"context"
	"errors"
	"fmt"
	"sort"
)

// Continuity is the independent continuity authority as consumed by the
// service, the reconciler, the receiver and the monitor (round-3 §6/§7:
// one coherent contract at every entrypoint). *Journal implements it
// in-process; the separated authority daemon's client (remoteauthority.go)
// implements it over the authority's narrow service API.
type Continuity interface {
	Verify() (JournalRecord, error)
	Records() ([]JournalRecord, error)
	VerifiedRecords() ([]JournalRecord, error)
	Commits() ([]JournalRecord, error)
	Intents() ([]JournalRecord, error)
	Lookup(opID string) (JournalRecord, bool, error)
	LookupIntent(opID string) (JournalRecord, bool, error)
	Attempts(opID string) (int64, error)
	GoverningEpoch() (int64, error)
	ExpectedScopes() ([]string, error)
	Append(r JournalRecord) (JournalRecord, error)
	AuthorityPubHex() string
	Deployment() string
}

// ContinuityState classifies the deployment's independent continuity
// (round-3 §3: the minimum bounded mechanism distinguishing the required
// states). Exactly one classification is returned per assessment.
type ContinuityState string

const (
	// ContinuityCurrent: the authority is verified, its identity matches
	// the deployment binding, and its frontier is at or above the
	// deployment's acknowledged frontier (the journal may legitimately be
	// ahead — the crash window between append and binding advance).
	ContinuityCurrent ContinuityState = "current"
	// ContinuityUnbound: the deployment has no continuity binding; ordinary
	// operation refuses until EXPLICIT initialization binds the authority
	// identity and frontier.
	ContinuityUnbound ContinuityState = "unbound"
	// ContinuityStalePrefix: the chain verifies and the identity matches,
	// but the frontier is BELOW the acknowledged frontier — an
	// authenticated but stale or incomplete prefix (authority-side
	// rollback/truncation). Dependent operations refuse; never silently
	// re-bootstrapped.
	ContinuityStalePrefix ContinuityState = "stale-prefix"
	// ContinuityMissing: the authority's durable state is absent or empty
	// for a bound deployment. Recreating files does not resurrect
	// continuity; dependent operations refuse.
	ContinuityMissing ContinuityState = "missing-state"
	// ContinuityUnavailable: the authority is explicitly unavailable.
	ContinuityUnavailable ContinuityState = "unavailable"
	// ContinuityUnverified: the chain or authority signature does not
	// verify, or a record is bound to a foreign deployment.
	ContinuityUnverified ContinuityState = "unverified"
	// ContinuityIdentityMismatch: the available authority's identity does
	// not match the deployment's bound authority identity (for example a
	// regenerated key after authority-state loss).
	ContinuityIdentityMismatch ContinuityState = "identity-mismatch"
)

// ContinuityAssessment is the classified state plus the verified frontier.
type ContinuityAssessment struct {
	State         ContinuityState
	Frontier      JournalRecord
	Records       int
	BoundFrontier int64
	Detail        string
}

// ErrContinuityNotCurrent is the sentinel for a non-current continuity
// state at a decision boundary (admission or effect).
var ErrContinuityNotCurrent = errors.New("pp09proto: independent continuity not current")

// IsContinuityNotCurrent reports whether err carries the not-current
// sentinel.
func IsContinuityNotCurrent(err error) bool { return errors.Is(err, ErrContinuityNotCurrent) }

// assessContinuity classifies the deployment's independent continuity
// authority against the deployment's durable binding (round-3 §3):
//
//   - unbound deployment: explicit initialization required;
//   - verified chain, matching identity, frontier >= acknowledged: current;
//   - verified chain, matching identity, frontier < acknowledged: an
//     authenticated but stale or incomplete prefix;
//   - absent/empty authority state for a bound deployment: missing state
//     (no auto-bootstrap — recreating files under a surviving binding or
//     regenerating the authority key cannot restore continuity);
//   - unavailable / unverified / identity mismatch: existing classes,
//     each refusing dependent operations.
//
// The acknowledged frontier is a LOWER bound on the true frontier (it
// advances only through verified append readback), so the window between
// an append and its binding advance is the ordinary crash window: the
// journal ahead of the binding is classified current and the round-2
// recovery mechanisms reconcile it. Simultaneous compromise of the journal
// together with the ledger-side binding holder is the explicitly disclosed
// common-mode limitation (preserved, not solved).
func assessContinuity(ctx context.Context, l *Ledger, c Continuity) (*ContinuityAssessment, error) {
	binding, err := l.ContinuityBinding(ctx)
	if err != nil {
		return nil, fmt.Errorf("pp09proto: continuity binding unestablishable: %w", err)
	}
	if !binding.Bound {
		return &ContinuityAssessment{State: ContinuityUnbound, Detail: "deployment has no continuity binding; explicit initialization required"}, nil
	}
	records, err := c.Records()
	if err != nil {
		switch {
		case IsUnavailable(err):
			return &ContinuityAssessment{State: ContinuityUnavailable, BoundFrontier: binding.Frontier, Detail: err.Error()}, nil
		case IsMissingState(err):
			return &ContinuityAssessment{State: ContinuityMissing, BoundFrontier: binding.Frontier, Detail: "authority state missing for a bound deployment"}, nil
		default:
			return &ContinuityAssessment{State: ContinuityUnverified, BoundFrontier: binding.Frontier, Detail: err.Error()}, nil
		}
	}
	if len(records) == 0 {
		return &ContinuityAssessment{State: ContinuityMissing, BoundFrontier: binding.Frontier, Detail: "empty authority chain for a bound deployment (state lost or recreated)"}, nil
	}
	if pub := c.AuthorityPubHex(); pub != binding.Pub {
		return &ContinuityAssessment{State: ContinuityIdentityMismatch, Records: len(records), BoundFrontier: binding.Frontier,
			Detail: fmt.Sprintf("authority identity %s does not match the bound identity %s", shortHex(pub), shortHex(binding.Pub))}, nil
	}
	if dep := c.Deployment(); dep != "" && dep != l.Deployment() {
		return &ContinuityAssessment{State: ContinuityUnverified, Records: len(records), BoundFrontier: binding.Frontier,
			Detail: fmt.Sprintf("authority serves deployment %q, not %q", dep, l.Deployment())}, nil
	}
	if first := records[0]; first.Kind != "init" || first.Init == nil || first.Init.Deployment != l.Deployment() {
		return &ContinuityAssessment{State: ContinuityUnverified, Records: len(records), BoundFrontier: binding.Frontier,
			Detail: "authority chain is not bound by an initialization record for this deployment"}, nil
	}
	frontier := records[len(records)-1]
	a := &ContinuityAssessment{State: ContinuityCurrent, Frontier: frontier, Records: len(records), BoundFrontier: binding.Frontier}
	if frontier.Seq < binding.Frontier {
		a.State = ContinuityStalePrefix
		a.Detail = fmt.Sprintf("authenticated but stale or incomplete prefix: verified frontier %d is below the acknowledged frontier %d", frontier.Seq, binding.Frontier)
	}
	return a, nil
}

func shortHex(s string) string {
	if len(s) > 12 {
		return s[:12] + "…"
	}
	return s
}

// committedStateAxis names the first committed-state axis on which the
// ledger admission disagrees with the journal-proven transition ("" when
// they agree exactly). Shared by the reconciliation contract and the
// forward-repair path (round-3 §2).
func committedStateAxis(td *TransitionData, adm *AdmissionRow) string {
	if td == nil || adm == nil {
		return "transition"
	}
	switch {
	case adm.OpID != td.OpID:
		return "operation identity"
	case adm.RequestID != td.RequestID:
		return "request identity"
	case adm.RequestDigest != td.RequestDigest:
		return "request binding digest"
	case adm.SubjectDigest != td.SubjectDigest:
		return "subject identity"
	case adm.Key != td.Key:
		return "evidence key"
	case adm.VersionID != td.VersionID:
		return "exact native evidence identity"
	case adm.PayloadDigest != td.PayloadDigest:
		return "payload digest"
	case adm.Bytes != td.Bytes:
		return "byte accounting"
	case adm.Sequence != td.Sequence:
		return "committed sequence"
	}
	return ""
}

// committedDisagreements verifies EQUIVALENCE of the ledger's committed
// state to the independently committed state (round-3 §2): for every
// journal-proven commit, the ledger admission at the transition coordinate
// must agree exactly on the deployment, operation identity, both admission
// identity axes (request ID+digest and subject digest), the exact committed
// native evidence identities (key and version), payload digest, bytes, and
// committed sequence; the ledger's reference index for the coordinate must
// equal the journal-proven reference set; and every dispatch obligation
// must bind the exact journal sequence and commit digest of its proven
// commit. Row presence, matching coordinates, an epoch match or a nonempty
// digest are not sufficient proof. Each disagreement is returned as a
// refusal string (never silently accepted).
func committedDisagreements(ctx context.Context, l *Ledger, c Continuity) ([]string, error) {
	commits, err := c.Commits()
	if err != nil {
		return nil, err
	}
	var out []string
	for _, rec := range commits {
		td := rec.Transition
		if td == nil {
			continue
		}
		adm, aerr := l.Admission(ctx, td.Tenant, td.Turn, td.Slot)
		if aerr != nil {
			return nil, aerr
		}
		if adm == nil {
			out = append(out, fmt.Sprintf("missing expected membership for committed op %s (journal seq %d, %s/%s/%s)", rec.OpID, rec.Seq, td.Tenant, td.Turn, td.Slot))
			continue
		}
		if axis := committedStateAxis(td, adm); axis != "" {
			out = append(out, fmt.Sprintf("committed-state disagreement for op %s (journal seq %d, %s/%s/%s): %s axis differs from the independently committed state", rec.OpID, rec.Seq, td.Tenant, td.Turn, td.Slot, axis))
			continue
		}
		// Forward references: every journal-proven reference of the
		// committed transition must be present in the ledger's committed
		// reference index for the coordinate (round-3 §2). Reference rows
		// BEYOND the journal-proven set are not a disagreement: the ledger
		// is the AUTHORITATIVE owner of reference relationships (ADR
		// authorities table), so additional rows are closure members the
		// dependency verification must prove natively — never silently
		// excluded, never a silent veto.
		refs, rerr := l.RefsFor(ctx, td.Tenant, td.Turn, td.Slot)
		if rerr != nil {
			return nil, rerr
		}
		if !plannedRefsPresent(td.Refs, refs) {
			out = append(out, fmt.Sprintf("committed-reference disagreement for op %s (journal seq %d, %s/%s/%s): a journal-proven committed reference is missing from the ledger's committed state", rec.OpID, rec.Seq, td.Tenant, td.Turn, td.Slot))
		}
	}
	// Outstanding effect obligations must bind their proven commits exactly.
	obs, oerr := l.Obligations(ctx)
	if oerr != nil {
		return nil, oerr
	}
	for _, ob := range obs {
		rec, ok, lerr := c.Lookup(ob.OpID)
		if lerr != nil {
			return nil, lerr
		}
		if !ok {
			out = append(out, fmt.Sprintf("dispatch obligation for op %s has no journal-proven commit", ob.OpID))
			continue
		}
		if rec.Seq != ob.JournalSeq || rec.LogicalDigest != ob.GrantDigest {
			out = append(out, fmt.Sprintf("dispatch obligation for op %s disagrees with the journal-proven commit binding (ledger seq %d digest %s, journal seq %d digest %s)", ob.OpID, ob.JournalSeq, shortHex(ob.GrantDigest), rec.Seq, shortHex(rec.LogicalDigest)))
		}
	}
	return out, nil
}

// plannedRefsPresent reports whether every planned (journal-proven)
// reference is present in the ledger's reference rows (round-3 §2: the
// missing direction is a disagreement; extra ledger rows are closure
// members owned authoritatively by the ledger).
func plannedRefsPresent(planned, ledger []PlannedRef) bool {
	if len(planned) == 0 {
		return true
	}
	have := map[string]bool{}
	for _, r := range ledger {
		have[r.Key+"\x00"+r.VersionID] = true
	}
	for _, p := range planned {
		if !have[p.Key+"\x00"+p.VersionID] {
			return false
		}
	}
	return true
}

// refsEqual reports exact set equality (used by the intent-binding
// agreement, where both sides are authoritative pairs).
func refsEqual(a, b []PlannedRef) bool {
	if len(a) != len(b) {
		return false
	}
	key := func(r PlannedRef) string { return r.Key + "\x00" + r.VersionID }
	sa := make([]string, len(a))
	sb := make([]string, len(b))
	for i := range a {
		sa[i], sb[i] = key(a[i]), key(b[i])
	}
	sort.Strings(sa)
	sort.Strings(sb)
	for i := range sa {
		if sa[i] != sb[i] {
			return false
		}
	}
	return true
}

// intentIssues enforces pending-intent authority (round-3 §4):
// independently recorded pending obligations (intents without a commit
// record) remain authoritative BEFORE ordinary-domain reconciliation.
// An intent whose ledger reservation is ABSENT is an unaccounted pending
// obligation — recovery required before any new admission or dependent
// effect. An intent whose reservation DISAGREES with the recorded binding
// is an ordinary-domain disagreement and refuses identically.
func intentIssues(ctx context.Context, l *Ledger, c Continuity) ([]string, error) {
	intents, err := c.Intents()
	if err != nil {
		return nil, err
	}
	if len(intents) == 0 {
		return nil, nil
	}
	var out []string
	for _, irec := range intents {
		in := irec.Intent
		if in == nil {
			continue
		}
		if _, committed, cerr := c.Lookup(in.OpID); cerr == nil && committed {
			continue // completed: the commit/agreement checks govern it
		} else if cerr != nil {
			return nil, cerr
		}
		res, rerr := l.ReservationByOpID(ctx, in.OpID)
		if rerr != nil {
			return nil, rerr
		}
		if res == nil {
			out = append(out, fmt.Sprintf("unreconciled pending obligation for op %s (journal seq %d, %s/%s/%s): ledger reservation lost; recovery required", in.OpID, irec.Seq, in.Tenant, in.Turn, in.Slot))
			continue
		}
		if !intentAgrees(in, res) {
			out = append(out, fmt.Sprintf("intent binding disagreement for op %s (journal seq %d, %s/%s/%s): ledger reservation does not agree with the independently recorded intent binding", in.OpID, irec.Seq, in.Tenant, in.Turn, in.Slot))
		}
	}
	return out, nil
}

// intentAgrees verifies EXACT agreement of a ledger reservation with an
// independently recorded intent binding: both identity axes, the exact
// coordinate, the expected head, the epoch, the payload digest, byte size
// and the planned references (round-3 §4; the round-2 matcher compared a
// subset — the subject axis, expected head, epoch and references were
// silently accepted on disagreement).
func intentAgrees(in *IntentData, res *ReservationRow) bool {
	if in == nil || res == nil {
		return false
	}
	if in.Tenant != res.Tenant || in.Turn != res.Turn || in.Slot != res.Slot ||
		in.OpID != res.OpID || in.RequestID != res.RequestID || in.RequestDigest != res.RequestDigest ||
		in.SubjectDigest != res.SubjectDigest || in.PayloadDigest != res.PayloadDigest || in.Bytes != res.Bytes ||
		in.ExpectedHead != res.ExpectedHead || in.Epoch != res.Epoch {
		return false
	}
	return refsEqual(res.Refs, in.Refs)
}

// continuityRefusals is the common authority contract (round-3 §§2–5):
// current verified independent frontier, exact agreement of the committed
// state, and pending-intent authority. Every decision boundary (admission
// gate, dispatch, hold, export, disposition, monitoring containment)
// evaluates these refusals; none of them is optional at any entrypoint.
// Evaluation errors are returned (fail closed) rather than converted to a
// permissive outcome.
func continuityRefusals(ctx context.Context, l *Ledger, c Continuity) ([]string, error) {
	if c == nil {
		return []string{"independent continuity authority not wired"}, nil
	}
	a, err := assessContinuity(ctx, l, c)
	if err != nil {
		return nil, err
	}
	if a.State != ContinuityCurrent {
		return []string{fmt.Sprintf("independent continuity %s: %s", a.State, a.Detail)}, nil
	}
	disagreements, err := committedDisagreements(ctx, l, c)
	if err != nil {
		return nil, err
	}
	intentIssues, err := intentIssues(ctx, l, c)
	if err != nil {
		return nil, err
	}
	return append(disagreements, intentIssues...), nil
}

// advanceFrontierBound raises the deployment's acknowledged frontier after
// a verified append readback (round-3 §3). Required on the protocol path
// (the append is not complete until the bound frontier acknowledges it);
// incidents may advance best-effort (the incident receipt is already
// independently durable; a failed advance only weakens future staleness
// detection and is counted).
func advanceFrontierBound(ctx context.Context, l *Ledger, c Continuity, rec JournalRecord) error {
	if l == nil || c == nil || rec.Seq == 0 {
		return nil
	}
	return l.AdvanceContinuityFrontier(ctx, rec.Seq, rec.Chain)
}
