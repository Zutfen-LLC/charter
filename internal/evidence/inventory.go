package evidence

import (
	"context"
	"time"
)

// TurnIdentity names one admitted turn with the attributes hold matching
// (ADR 0001 section 7) and retention scheduling need. It is derived from the
// AUTHORITATIVE evidence backend, never from workspace tables, so lifecycle
// operations keep working after chats, projects or custodians are deleted.
type TurnIdentity struct {
	TenantID, ProjectID, MatterID, CustodianID, TurnID string
	RecordedAt                                         time.Time
}

// TurnInventory is implemented by backends that can enumerate every admitted
// turn of a tenant from authoritative storage (an exhaustive bounded scan for
// the retained profile; the append-only admission table for PostgreSQL).
type TurnInventory interface {
	InventoryTurns(ctx context.Context, tenantID string) ([]TurnIdentity, error)
}

// AdmissionGap names one admitted turn whose live enumeration is incomplete
// and whose loss must be reconciled from durable state instead of being
// silently skipped. Two loss shapes are reported:
//
//   - Event-zero gap (the original round-4 finding 2 shape): the admission
//     marker SURVIVES while its event-zero identity bytes are verifiably
//     gone (an interrupted disposal whose admission stayed protected while
//     the deletion loop deleted the event-zero data). TenantID, ProjectID
//     and TurnID are the admission commit's verified coordinates.
//
//   - Marker loss (issue #46, MarkerVanished): an admission marker version
//     whose exact bytes are verifiably gone while a non-delete-marker
//     listing ref for it survives. The listing proves the admission version
//     existed, but the commit bytes are unreadable, so ProjectID and TurnID
//     are EMPTY (unknowable from live storage); only a durable disposal plan
//     row naming the exact AdmissionKey and AdmissionVersion can authorize
//     the removal, and anything else must fail closed. A key with MULTIPLE
//     vanished listed versions contributes ONE GAP PER VERSION (review
//     round 2): each needs its own plan row, and a row authorizing one
//     version of the key never authorizes another. Delete markers are
//     deletion tombstones, never vanished admission data versions.
type AdmissionGap struct {
	// TenantID, ProjectID and TurnID are the admission commit's verified
	// coordinates (the signed admission marker names them exactly). For a
	// MarkerVanished gap only TenantID is known (from the key's tenant
	// path); ProjectID and TurnID are empty.
	TenantID, ProjectID, TurnID string
	// AdmissionKey and AdmissionVersion identify the admission marker
	// version itself: the surviving marker version for an event-zero gap,
	// the vanished LISTING ref's exact version for a MarkerVanished gap.
	AdmissionKey, AdmissionVersion string
	// Err is the verified loss cause (ErrObjectAbsent for a deleted
	// event-zero version or a vanished marker version).
	Err error
	// MarkerVanished marks the marker-loss shape of issue #46.
	MarkerVanished bool
}

// TurnInventoryGaps is implemented by backends that can enumerate the live
// inventory while separating admission gaps from hard failures: identities
// are returned WITHOUT the gap turns (a gap turn's coverage, fencing and
// disposal are governed by its durable disposal plan and lifecycle catalog),
// and each gap is reported for durable reconciliation, which fails closed
// when the loss is not plan-backed. Hard identity failures (corrupt,
// ambiguous, transient) still fail the whole inventory; a vanished admission
// marker is NEVER silently omitted from the population (#46).
type TurnInventoryGaps interface {
	InventoryTurnsWithGaps(ctx context.Context, tenantID string) (identities []TurnIdentity, gaps []AdmissionGap, err error)
}

// TurnsInventory returns the inventory when the backend implements it.
func TurnsInventory(b Backend) (TurnInventory, bool) {
	i, ok := b.(TurnInventory)
	return i, ok
}

// GapTolerantInventory returns the gap-separating inventory when the backend
// implements it.
func GapTolerantInventory(b Backend) (TurnInventoryGaps, bool) {
	g, ok := b.(TurnInventoryGaps)
	return g, ok
}

// VersionRef is one exact object version of the retained namespace.
type VersionRef struct{ Key, Version string }

// TurnVersions is implemented by backends that can enumerate the exact
// versions (admission marker, event slots, data events and referenced
// content-addressed objects) that make up one turn.
type TurnVersions interface {
	TurnVersionRefs(ctx context.Context, tenantID, turnID string) ([]VersionRef, error)
}

// VersionsOf returns the version enumerator when the backend implements it.
func VersionsOf(b Backend) (TurnVersions, bool) {
	v, ok := b.(TurnVersions)
	return v, ok
}

// DisposalVersions is implemented by backends that can enumerate a turn's
// versions for disposal (tolerating expired retention, since expired
// evidence is what disposal operates on).
type DisposalVersions interface {
	TurnDisposalRefs(ctx context.Context, tenantID, turnID string) ([]VersionRef, error)
}

// DisposalVersionsOf returns the disposal enumerator when implemented.
func DisposalVersionsOf(b Backend) (DisposalVersions, bool) {
	v, ok := b.(DisposalVersions)
	return v, ok
}

// NamespaceEnumeration is the fallback enumeration of a turn's own
// namespaces with its completeness classification (C07 round-2 finding 3).
type NamespaceEnumeration struct {
	Refs []VersionRef
	// UnknownAdmissions names the admission markers whose LISTING refs
	// survive while their exact versions are verifiably gone (#46): the
	// admission commit is the only place a turn's input objects are
	// referenced, so a vanished admission leaves its reference set
	// UNKNOWN - never silently absent. An unknown admission cannot be
	// decoded, so it may belong to ANY turn of the tenant: the
	// enumeration of the namespaces stays usable for the remaining refs
	// but carries this separately reported class of unknown admissions,
	// and the reconciling caller must resolve EACH listed ref against a
	// durable disposal plan row naming that exact key and version before
	// trusting the enumeration. A key with multiple vanished listed
	// versions contributes every version here; delete-marker tombstones
	// are never included (review round 2).
	UnknownAdmissions []VersionRef
	// Complete reports INDEPENDENT completeness only (review round 2,
	// finding 1): whether every listed, non-delete-marker, readable
	// event-slot version had its signed candidate VERIFIED and no
	// ambiguous admission claims the turn. When false, at least one
	// listed slot could be read but not verified: its object references
	// are UNKNOWN - the true reference set is a strict superset of Refs,
	// and an unreadable or unverifiable reference must never be treated
	// as an absent one. The vanished-admission class is a SEPARATE
	// condition (UnknownAdmissions): an enumeration may be independently
	// complete while still carrying unknown admissions, and the caller
	// must require BOTH Complete AND every unknown admission resolved
	// against durable state before treating Refs as the verified
	// reference set - resolving one class of uncertainty never resolves
	// the other. Slot versions that are GONE (not listed, absent between
	// listing and read, or only delete markers remain under the key) are
	// deleted slots, not unreadable ones: the enumeration of the
	// remaining references stays complete for them, and ErrNotFound
	// remains reserved for authoritatively nothing at all under the
	// namespaces (an incomplete enumeration always includes the listed
	// slot version itself or an unknown admission, so incompleteness is
	// never masked as absence).
	Complete bool
}

// NamespaceVersions is implemented by backends that can enumerate every
// version under a turn's own namespaces (event slots and data events) plus
// the object versions the still-decodable slots reference, WITHOUT chain
// verification. The shared-reference and required-version scans use it as
// the fallback for a sibling turn whose verified enumeration is
// unavailable (mid-deletion or a broken chain): the sibling must be
// neither silently treated as reference-free nor allowed to wedge every
// disposal in the tenant forever - a turn whose durable disposal plan
// exists resolves through the plan instead, and deleted slots (gone
// versions, delete markers, sequence holes) no longer fence because their
// references are unknowable through any verifiable path of that turn.
type NamespaceVersions interface {
	TurnNamespaceRefs(ctx context.Context, tenantID, turnID string) (NamespaceEnumeration, error)
}

// NamespaceVersionsOf returns the namespace enumerator when implemented.
func NamespaceVersionsOf(b Backend) (NamespaceVersions, bool) {
	v, ok := b.(NamespaceVersions)
	return v, ok
}

// TurnTerminal is implemented by backends that can report whether a turn's
// capture has reached a terminal event (turn_completed / turn_failed /
// turn_aborted). Disposal eligibility requires a verified terminal state: an
// admitted, actively executing turn must never be destroyed by ordinary
// expiry (C07 review finding 6A). Terminality is monotonic once observed.
type TurnTerminal interface {
	TurnTerminal(ctx context.Context, tenantID, turnID string) (bool, error)
}

// TerminalOf returns the terminality prober when implemented. Backends that
// cannot report terminality are treated as non-terminal (fail closed).
func TerminalOf(b Backend) (TurnTerminal, bool) {
	v, ok := b.(TurnTerminal)
	return v, ok
}
