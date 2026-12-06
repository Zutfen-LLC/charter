package records

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/Zutfen-LLC/charter/internal/store"
	"github.com/jackc/pgx/v5"
)

// SyntheticSelection identifies one complete fixture event set. The fields
// are resolved against authoritative hold, item and project rows before use.
// This slice does not support attachments, detached object GETs, or views.
type SyntheticSelection struct {
	Project string `json:"project_id"`
	Matter  string `json:"matter_id"`
	Turn    string `json:"turn_id"`
	Hold    string `json:"hold_id"`
}

// SyntheticReadback is a trusted disposable fixture port, not a production
// storage adapter. Events must be the complete immutable fixture event array.
// Refs names its exact backing versions; ValidUntil bounds the fixture proof.
type SyntheticReadback func(context.Context, string, SyntheticSelection) (SyntheticEventSet, error)

type SyntheticEventSet struct {
	Events     json.RawMessage
	Refs       []VersionRef
	ValidUntil time.Time
}

type SyntheticInspection struct {
	service  *Service
	readback SyntheticReadback
	gate     *AuthorityGate
}

// A known selection whose coverage cannot be established. Preserve the
// existing not-found response for this class without pretending it is covered.
var errSyntheticCoverageUnverified = errors.New("synthetic coverage unverified")

// NewSyntheticInspectionStore composes the isolation-specific service. Only
// the synthetic HTTP constructor may mount it, after a credential check.
func NewSyntheticInspectionStore(service *Service, readback SyntheticReadback) (*SyntheticInspection, error) {
	if service == nil || service.Store == nil || service.Store.DB == nil || service.Backend == nil ||
		!service.Retained || service.Storage == nil || readback == nil {
		return nil, ErrSyntheticUnavailable
	}
	return &SyntheticInspection{service: service, readback: readback}, nil
}

// NewGatedSyntheticInspectionStore additionally mounts the protected-read
// continuity gate (I-3/I-5). The AC must be reachable with the pinned
// genesis at construction or the composition refuses outright
// (#71 composition-startup-refusal semantics); a per-tenant closure is
// reported as closed, not as a startup failure (§10).
func NewGatedSyntheticInspectionStore(ctx context.Context, service *Service, readback SyntheticReadback, gate *AuthorityGate) (*SyntheticInspection, error) {
	store, err := NewSyntheticInspectionStore(service, readback)
	if err != nil || gate == nil {
		return nil, ErrSyntheticUnavailable
	}
	if err := gate.Startup(ctx); err != nil {
		return nil, err
	}
	store.gate = gate
	return store, nil
}

func (s *SyntheticInspection) transaction(ctx context.Context, p store.Principal, op func(context.Context, pgx.Tx, store.Principal) error) error {
	p, ok := canonP(p)
	if !ok {
		return ErrNotFound
	}
	// Contain both DB lock waits and the cooperative synthetic fixture read.
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tx, err := s.service.Store.DB.Begin(ctx)
	if err != nil {
		return ErrSyntheticUnavailable
	}
	defer tx.Rollback(context.Background()) //nolint:errcheck
	var locked bool
	if err := tx.QueryRow(ctx, `SELECT true FROM tenants WHERE id=$1 FOR NO KEY UPDATE`, p.TenantID).Scan(&locked); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		return ErrSyntheticUnavailable
	}
	// The recheck advisory lock: taken INSIDE the tenant-locked transaction
	// before the authority recheck, exactly as the resolver and the fresh
	// transitions do. A control-owner fence that proceeded through the
	// prepared-holder path (records.AcquireTenantBoundary) holds this
	// advisory across its authority append, so this release window either
	// waits for that append to land (and then refuses on the active fence)
	// or the fence waits for this transaction's whole recheck-to-commit
	// window. No release can commit an allow row under a fence that landed
	// through the prepared-holder path (Q-24's ordering invariant).
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 7264))`, p.TenantID); err != nil {
		return ErrSyntheticUnavailable
	}
	// The durable pending-fence marker (F03): while a control-owner fence
	// append (recovery admission or handoff lineage fence) is in flight or
	// unresolved, this window fails closed before its authority recheck —
	// the marker is durable, so the refusal holds even if the controller
	// cancelled, crashed, or lost its PostgreSQL lock-owning session while
	// the signed append may still linearize.
	if err := refuseUnderPendingFence(ctx, tx, p.TenantID); err != nil {
		return err
	}
	active, err := syntheticActive(ctx, tx, p.TenantID, p.UserID)
	if err != nil {
		return ErrSyntheticUnavailable
	}
	if !active {
		return ErrNotFound
	}
	if s.gate != nil {
		snap, gerr := s.gate.evaluate(ctx, tx, p.TenantID)
		if gerr != nil {
			// Every closed gate state refuses with the sanitized body, no
			// protected output and no allow row (§7.3); the tenant-scoped
			// refusal is committed to the continuity ledger.
			gateRefusalAudit(ctx, tx, p.TenantID, snap.state, snap.head)
			if tx.Commit(ctx) != nil {
				return ErrSyntheticUnavailable
			}
			// §6.1 step 5: the refused release itself triggers the §7.1.1
			// auto-resolution pass, so the NEXT request finds the tenant
			// resolved (Q-02 refuses, Q-03 serves).
			s.resolveOutstanding(ctx, p.TenantID)
			return ErrGateClosed
		}
		ctx = withCursorAuthority(ctx, snap.head)
	}
	var refusal syntheticAuditedRefusal
	if err := op(ctx, tx, p); err != nil && !errors.As(err, &refusal) {
		if errors.Is(err, ErrNotFound) {
			return ErrNotFound
		}
		return ErrSyntheticUnavailable
	}
	if tx.Commit(ctx) != nil {
		return ErrSyntheticUnavailable
	}
	return refusal.response
}

func (v SyntheticSelection) valid() bool {
	for _, id := range []string{v.Project, v.Matter, v.Turn, v.Hold} {
		if canonical, ok := store.CanonicalID(id); !ok || canonical != id {
			return false
		}
	}
	return true
}

// verifiedSelection runs in the same authority transaction as its consumer.
// The lock order is tenant -> protection -> item -> matter epoch. Coverage
// of this turn needs the current complete report plus actual per-version
// protected claims, exact readonly inventory and fresh hold readback.
func (s *SyntheticInspection) verifiedSelection(ctx context.Context, tx pgx.Tx, tenant string, scope SyntheticSelection) (SyntheticEventSet, []byte, int64, error) {
	// An inspection never bootstraps a missing fence. In particular, the
	// commit of an audited refusal must not persist coverage scaffolding.
	var locked bool
	if err := tx.QueryRow(ctx, `SELECT true FROM tenant_protection WHERE tenant_id=$1 FOR UPDATE`, tenant).Scan(&locked); err != nil {
		return SyntheticEventSet{}, nil, 0, syntheticFenceFailure(err)
	}
	err := tx.QueryRow(ctx, `SELECT true FROM retention_items WHERE tenant_id=$1 AND turn_id=$2 FOR NO KEY UPDATE`, tenant, scope.Turn).Scan(&locked)
	if errors.Is(err, pgx.ErrNoRows) {
		return SyntheticEventSet{}, nil, 0, ErrNotFound
	}
	if err != nil {
		return SyntheticEventSet{}, nil, 0, err
	}
	item, known, err := s.service.Store.itemOf(ctx, tx, tenant, scope.Turn)
	if err != nil || !known || item.MatterID != scope.Matter || item.ProjectID != scope.Project || item.State != ItemActive {
		return SyntheticEventSet{}, nil, 0, errOrSyntheticDeny(err)
	}
	if err := tx.QueryRow(ctx, `SELECT true FROM matter_hold_epochs WHERE tenant_id=$1 AND matter_id=$2 FOR UPDATE`, tenant, scope.Matter).Scan(&locked); err != nil {
		return SyntheticEventSet{}, nil, 0, syntheticFenceFailure(err)
	}
	// Don't load or distinguish holds outside the already resolved scope.
	var scoped bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM holds WHERE tenant_id=$1 AND matter_id=$2 AND id=$3)`, tenant, scope.Matter, scope.Hold).Scan(&scoped); err != nil || !scoped {
		return SyntheticEventSet{}, nil, 0, errOrSyntheticDeny(err)
	}
	h, err := holdOfTx(ctx, tx, tenant, scope.Hold)
	if err != nil || h == nil || !Matches(h, item.MatterID, item.CustodianID, item.RecordedAt) {
		return SyntheticEventSet{}, nil, 0, errOrSyntheticDeny(err)
	}
	if h.State != HoldEffective || h.Report.ScopeEpoch != h.Epoch || h.Report.Error != "" ||
		h.Report.RepairError != "" || slices.Contains(h.Report.RepairPending, scope.Turn) ||
		slices.Contains(h.Report.DisposedBeforeHold, scope.Turn) || slices.Contains(h.Report.PartiallyDisposed, scope.Turn) ||
		slices.Contains(h.Report.Uncovered, scope.Turn) {
		return SyntheticEventSet{}, nil, 0, errSyntheticCoverageUnverified
	}
	plan, err := s.service.Store.planOf(ctx, tx, tenant, scope.Turn)
	if err != nil || len(plan) != 0 {
		return SyntheticEventSet{}, nil, 0, errOrSyntheticDeny(err)
	}
	refs, err := s.service.disposalRefs(ctx, tenant, scope.Turn)
	if err != nil || len(refs) == 0 || len(refs) > 128 {
		return SyntheticEventSet{}, nil, 0, ErrSyntheticUnavailable
	}
	count := 0
	for _, ri := range h.Report.Items {
		// pgx stores timestamptz at microsecond resolution; the report JSON
		// preserves the source timestamp's nanosecond precision.
		if ri.TurnID == scope.Turn && ri.Custodian == item.CustodianID && ri.RecordedAt.Truncate(time.Microsecond).Equal(item.RecordedAt) &&
			!ri.PartiallyDisposed && ri.MissingVersions == 0 && ri.Versions == len(refs) {
			count++
		}
	}
	if count != 1 {
		return SyntheticEventSet{}, nil, 0, errSyntheticCoverageUnverified
	}
	claims, err := claimsOfHold(ctx, tx, scope.Hold)
	if err != nil {
		return SyntheticEventSet{}, nil, 0, err
	}
	protected := make(map[VersionRef]bool, len(claims))
	for _, claim := range claims {
		protected[VersionRef{Key: claim.Key, Version: claim.Version}] = claim.TenantID == tenant && claim.State == "protected"
	}
	wanted := make(map[VersionRef]bool, len(refs))
	for _, ref := range refs {
		v := VersionRef(ref)
		if v.Key == "" || v.Version == "" || wanted[v] || !protected[v] || !slices.Contains(h.Report.ProtectedVersions, v) {
			return SyntheticEventSet{}, nil, 0, errSyntheticCoverageUnverified
		}
		if err := s.service.Storage.Head(ctx, v.Key, v.Version); err != nil {
			return SyntheticEventSet{}, nil, 0, ErrSyntheticUnavailable
		}
		on, err := s.service.Storage.LegalHold(ctx, v.Key, v.Version)
		if err != nil || on != "ON" {
			return SyntheticEventSet{}, nil, 0, ErrSyntheticUnavailable
		}
		wanted[v] = true
	}
	set, err := s.readback(ctx, tenant, scope)
	payload := bytes.TrimSpace(set.Events)
	if err != nil || len(payload) < 3 || len(payload) > 1<<20 || payload[0] != '[' || !json.Valid(payload) ||
		len(set.Refs) != len(wanted) || !set.ValidUntil.After(time.Now()) {
		return SyntheticEventSet{}, nil, 0, ErrSyntheticUnavailable
	}
	for _, ref := range set.Refs {
		if !wanted[ref] {
			return SyntheticEventSet{}, nil, 0, ErrSyntheticUnavailable
		}
		delete(wanted, ref)
	}
	// Authorize exactly these immutable fixture bytes and their canonical version
	// list, never a caller's assertion that a digest or version set matches.
	set.Events = bytes.Clone(set.Events)
	set.Refs = slices.Clone(set.Refs)
	slices.SortFunc(set.Refs, func(a, b VersionRef) int {
		if v := strings.Compare(a.Key, b.Key); v != 0 {
			return v
		}
		return strings.Compare(a.Version, b.Version)
	})
	encoded, err := json.Marshal([]any{tenant, scope, h.Epoch, set.Refs, sha256.Sum256(set.Events)})
	if err != nil {
		return SyntheticEventSet{}, nil, 0, ErrSyntheticUnavailable
	}
	digest := sha256.Sum256(encoded)
	return set, digest[:], h.Epoch, nil
}

func syntheticFenceFailure(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return errSyntheticCoverageUnverified
	}
	return err
}
