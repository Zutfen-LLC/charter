// SPDX-License-Identifier: Apache-2.0

// Package authority implements the synthetic authority checkpoint (AC) from
// docs/pp10-protected-read-continuity.md §5: an append-only hash chain per
// (deployment, tenant) held outside the PostgreSQL rollback domain, with
// authority records (positioned) and fence records (unpositioned), the
// shared per-tenant control-operation slot, and the per-tenant conditional
// append CAS validated at the append linearization point.
//
// It is a synthetic qualification component. It has no production topology,
// no restore or delete API, and never rewinds. Two peer classes are
// authenticated: serving instances (lineage-key holders) and the guarded
// operator channel (the only class through which recovery and handoff
// records are accepted).
package authority

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// Kind enumerates the two record classes of §5.1 and §5.5.
type Kind string

const (
	KindFencePending           Kind = "fence_pending"
	KindFencePendingClear      Kind = "fence_pending_clear"
	KindIntent                 Kind = "intent"
	KindCancel                 Kind = "cancel"
	KindApprove                Kind = "approve"
	KindRevoke                 Kind = "revoke"
	KindEpochAdvance           Kind = "epoch_advance"
	KindRecoveryAttestation    Kind = "recovery_attestation"
	KindLineageGrant           Kind = "lineage_grant"
	KindLineageFence           Kind = "lineage_fence"
	KindLineageHandoffComplete Kind = "lineage_handoff_complete"
	KindRecoveryAdmission      Kind = "recovery_admission"
	KindRecoveryFence          Kind = "recovery_fence"
	KindReplayPrepare          Kind = "replay_prepare"
	KindReplayProgress         Kind = "replay_progress"
	KindRecoveryComplete       Kind = "recovery_complete"
)

// IsAuthority reports whether the kind occupies a position (§5.5).
func (k Kind) IsAuthority() bool {
	switch k {
	case KindApprove, KindRevoke, KindEpochAdvance, KindRecoveryAttestation, KindLineageGrant:
		return true
	}
	return false
}

// Digest is a 32-byte SHA-256 value with hex JSON encoding.
type Digest [32]byte

func (d Digest) MarshalJSON() ([]byte, error) {
	return []byte(`"` + hex.EncodeToString(d[:]) + `"`), nil
}

func (d *Digest) UnmarshalJSON(b []byte) error {
	if len(b) != 66 || b[0] != '"' || b[65] != '"' {
		return errors.New("authority: digest is not a 64-char hex string")
	}
	raw, err := hex.DecodeString(string(b[1:65]))
	if err != nil || len(raw) != 32 {
		return errors.New("authority: digest is not valid hex")
	}
	copy(d[:], raw)
	return nil
}

func (d Digest) String() string { return hex.EncodeToString(d[:]) }

// ZeroDigest is the zero lineage marker ("none").
var ZeroDigest Digest

func hash(b ...[]byte) Digest {
	h := sha256.New()
	for _, part := range b {
		h.Write(part)
	}
	var d Digest
	copy(d[:], h.Sum(nil))
	return d
}

// Genesis is pinned in the serving configuration and is the first link of
// every tenant chain (§5.1, T2, T3).
type Genesis struct {
	DeploymentID  string `json:"deployment_id"`
	VerifyingKey  string `json:"verifying_key"` // ed25519 public key, hex
	OperatorKey   string `json:"operator_key"`  // guarded operator public key, hex
	CreatedAt     string `json:"created_at"`
	GenesisDigest Digest `json:"genesis_digest"`
}

// DigestOf computes the genesis digest over its identity fields.
func (g Genesis) DigestOf() Digest {
	return hash([]byte("pp10-ac-genesis-v1"), []byte(g.DeploymentID), []byte(g.VerifyingKey), []byte(g.OperatorKey), []byte(g.CreatedAt))
}

// Record is one chain sequence slot. Authority records additionally carry a
// strictly increasing position; fence records never do (§5.5).
type Record struct {
	Slot            uint64          `json:"slot"`
	Kind            Kind            `json:"kind"`
	DeploymentID    string          `json:"deployment_id"`
	TenantID        string          `json:"tenant_id"`
	Position        uint64          `json:"position,omitempty"` // authority records only
	PrevDigest      Digest          `json:"prev_digest"`
	Payload         json.RawMessage `json:"payload"`
	GoverningDigest Digest          `json:"governing_digest,omitempty"` // authority records
	CompletionRoot  Digest          `json:"completion_root,omitempty"`  // authority records
	DBBinding       string          `json:"db_binding,omitempty"`
	Digest          Digest          `json:"digest"`
	Signature       []byte          `json:"signature"`
}

// DigestOf computes H(domain, slot, kind, deployment, tenant, position,
// prev_digest, payload, governing_digest, completion_root, db_binding).
func (r *Record) DigestOf() Digest {
	type frame struct {
		Slot            uint64          `json:"slot"`
		Kind            Kind            `json:"kind"`
		DeploymentID    string          `json:"deployment_id"`
		TenantID        string          `json:"tenant_id"`
		Position        uint64          `json:"position,omitempty"`
		PrevDigest      Digest          `json:"prev_digest"`
		Payload         json.RawMessage `json:"payload"`
		GoverningDigest Digest          `json:"governing_digest,omitempty"`
		CompletionRoot  Digest          `json:"completion_root,omitempty"`
		DBBinding       string          `json:"db_binding,omitempty"`
	}
	encoded, err := json.Marshal(frame{
		Slot: r.Slot, Kind: r.Kind, DeploymentID: r.DeploymentID, TenantID: r.TenantID,
		Position: r.Position, PrevDigest: r.PrevDigest, Payload: r.Payload,
		GoverningDigest: r.GoverningDigest, CompletionRoot: r.CompletionRoot, DBBinding: r.DBBinding,
	})
	if err != nil {
		return Digest{}
	}
	return hash([]byte("pp10-ac-record-v1"), encoded)
}

// VerifySignature checks the AC signature over the record digest.
func (r *Record) VerifySignature(pub ed25519.PublicKey) bool {
	if len(r.Signature) != ed25519.SignatureSize || pub == nil {
		return false
	}
	return ed25519.Verify(pub, r.Digest[:], r.Signature)
}

// Sign sets Digest and Signature using the AC signing key.
func (r *Record) Sign(priv ed25519.PrivateKey) {
	r.Digest = r.DigestOf()
	r.Signature = ed25519.Sign(priv, r.Digest[:])
}

// --- Payload types (§5.5). Deterministic JSON encoding; every field set
// must be validated by the server on append.

// TransitionPayload is the full transition payload carried by intent
// records and bound by the authority records that resolve them.
type TransitionPayload struct {
	Kind        string          `json:"kind"`               // approve|revoke|epoch_advance
	SubKind     string          `json:"sub_kind,omitempty"` // disable|re-enable|remap
	GrantTable  string          `json:"grant_table,omitempty"`
	GrantID     string          `json:"grant_id,omitempty"`
	ActorID     string          `json:"actor_id,omitempty"`
	RequestedBy string          `json:"requested_by,omitempty"`
	ProjectID   string          `json:"project_id,omitempty"`
	MatterID    string          `json:"matter_id,omitempty"`
	Applied     json.RawMessage `json:"applied,omitempty"`   // exact replayable values
	IntentID    string          `json:"intent_id,omitempty"` // set on resolving records
}

// IntentPayload is the Phase-0 pending fence.
type IntentPayload struct {
	IntentID   string            `json:"intent_id"`
	Transition TransitionPayload `json:"transition"`
}

// CancelPayload resolves an intent without application (§7.1.1).
type CancelPayload struct {
	IntentID string `json:"intent_id"`
	Reason   string `json:"reason"` // governance_refused|subject_absent|already_effect|not_carried_forward|superseded
	ActorID  string `json:"actor_id,omitempty"`
}

// LineageFencePayload acquires the shared control slot for a handoff.
type LineageFencePayload struct {
	HandoffID    string `json:"handoff_id"`
	Generation   uint64 `json:"generation"`
	PriorLineage Digest `json:"prior_lineage"` // fenced lineage; ZeroDigest at bootstrap
	Reason       string `json:"reason,omitempty"`
	ActorID      string `json:"actor_id,omitempty"`
}

// LineageGrantPayload is the positioned handoff grant (§7.7).
type LineageGrantPayload struct {
	HandoffID     string          `json:"handoff_id"`
	Generation    uint64          `json:"generation"`
	NewLineage    Digest          `json:"new_lineage"`
	FencedLineage Digest          `json:"fenced_lineage"`
	TargetImage   string          `json:"target_image,omitempty"`
	DrainEvidence json.RawMessage `json:"drain_evidence,omitempty"`
	ReceiptDigest Digest          `json:"receipt_digest,omitempty"`
	AuditID       string          `json:"audit_id,omitempty"`
	IntentID      string          `json:"intent_id,omitempty"`
}

// LineageHandoffCompletePayload is the terminal handoff completion.
type LineageHandoffCompletePayload struct {
	HandoffID     string `json:"handoff_id"`
	Generation    uint64 `json:"generation"`
	GrantPosition uint64 `json:"grant_position"`
	GrantDigest   Digest `json:"grant_digest"`
	TargetImage   string `json:"target_image,omitempty"`
	ReceiptDigest Digest `json:"receipt_digest,omitempty"`
	AuditID       string `json:"audit_id,omitempty"`
}

// RecoveryAdmissionPayload exclusively owns the tenant for a recovery.
type RecoveryAdmissionPayload struct {
	RecoveryID   string `json:"recovery_id"`
	Generation   uint64 `json:"generation"`
	PriorLineage Digest `json:"prior_lineage"`
	ActorID      string `json:"actor_id,omitempty"`
	ImageClaim   string `json:"image_claim,omitempty"`
}

// RecoveryFencePayload binds the verified baseline and gap capture (§9.3).
type RecoveryFencePayload struct {
	RecoveryID        string          `json:"recovery_id"`
	FenceID           string          `json:"fence_id"`
	Generation        uint64          `json:"generation"`
	ActorID           string          `json:"actor_id,omitempty"`
	ImagePosition     uint64          `json:"image_position"`
	ImageDigest       Digest          `json:"image_digest"`
	BaselineDigest    Digest          `json:"baseline_digest"`
	GapFrom           uint64          `json:"gap_from"` // first gap position
	GapTo             uint64          `json:"gap_to"`   // authority head at capture
	UnresolvedIntents []string        `json:"unresolved_intents"`
	Plan              json.RawMessage `json:"plan,omitempty"`
}

// ReplayPreparePayload durably precedes each recovery mutation (§9.4).
type ReplayPreparePayload struct {
	RecoveryID     string          `json:"recovery_id"`
	Generation     uint64          `json:"generation"`
	FenceID        string          `json:"fence_id"`
	StepID         string          `json:"step_id"`
	StepIndex      uint64          `json:"step_index"`
	Predecessor    string          `json:"predecessor,omitempty"`
	SourceIntentID string          `json:"source_intent_id,omitempty"`
	Operation      string          `json:"operation"` // apply_narrowing|invalidate_stale|no_op|resolve_intent
	BeforeDigest   Digest          `json:"before_digest"`
	AfterDigest    Digest          `json:"after_digest"`
	Affected       json.RawMessage `json:"affected,omitempty"`
	Rationale      string          `json:"rationale,omitempty"`
}

// ReplayProgressPayload records the committed PG receipt for one step and
// atomically resolves a named intent with its prepared disposition.
type ReplayProgressPayload struct {
	RecoveryID    string `json:"recovery_id"`
	Generation    uint64 `json:"generation"`
	FenceID       string `json:"fence_id"`
	StepID        string `json:"step_id"`
	PrepareDigest Digest `json:"prepare_digest"`
	ReceiptDigest Digest `json:"receipt_digest"`
	AfterDigest   Digest `json:"after_digest"`
	IntentID      string `json:"intent_id,omitempty"`
	Disposition   string `json:"disposition,omitempty"` // completed_in_recovery|not_carried_forward|subject_absent|already_effect|governance_refused
}

// RecoveryAttestationPayload is the positioned R7 attestation (§9.2).
type RecoveryAttestationPayload struct {
	RecoveryID           string          `json:"recovery_id"`
	FenceID              string          `json:"fence_id"`
	Generation           uint64          `json:"generation"`
	GapFrom              uint64          `json:"gap_from"`
	GapTo                uint64          `json:"gap_to"`
	DispositionDigest    Digest          `json:"disposition_digest"`
	PostRecoveryDigest   Digest          `json:"post_recovery_digest"`
	AuditGapDigest       Digest          `json:"audit_gap_digest"`
	RetainedDigest       Digest          `json:"retained_digest"`
	InvalidatedDigest    Digest          `json:"invalidated_digest"`
	NewLineage           Digest          `json:"new_lineage,omitempty"`
	CompletionProvenance json.RawMessage `json:"completion_provenance,omitempty"`
	IntentID             string          `json:"intent_id,omitempty"`
}

// RecoveryCompletePayload is the terminal durable completion (§9.4).
type RecoveryCompletePayload struct {
	RecoveryID          string `json:"recovery_id"`
	Generation          uint64 `json:"generation"`
	FenceID             string `json:"fence_id"`
	AttestationPosition uint64 `json:"attestation_position"`
	AttestationDigest   Digest `json:"attestation_digest"`
	CompletionID        string `json:"completion_id"`
	ReceiptDigest       Digest `json:"receipt_digest"`
	AuditID             string `json:"audit_id,omitempty"`
	PriorRoot           Digest `json:"prior_root"`
	NewRoot             Digest `json:"new_root"`
	ImageGeneration     string `json:"image_generation,omitempty"`
}

// CompletionTuple is the domain-separated tuple folded into the root.
type CompletionTuple struct {
	RecoveryID          string `json:"recovery_id"`
	FenceID             string `json:"fence_id"`
	AttestationPosition uint64 `json:"attestation_position"`
	AttestationDigest   Digest `json:"attestation_digest"`
	CompletionID        string `json:"completion_id"`
	ReceiptDigest       Digest `json:"receipt_digest"`
	AuditID             string `json:"audit_id"`
	ImageGeneration     string `json:"image_generation"`
}

// FoldRoot extends a prior completion root with one completion tuple.
func FoldRoot(prior Digest, t CompletionTuple) Digest {
	encoded, err := json.Marshal(t)
	if err != nil {
		return Digest{}
	}
	return hash([]byte("pp10-ac-completion-root-v1"), prior[:], encoded)
}

// --- shared JSON helpers ---

func jsonMarshal(v any) ([]byte, error) { return json.Marshal(v) }

func jsonDecode(r io.Reader, into any) error { return json.NewDecoder(r).Decode(into) }

// ValidateTransition reports whether the transition kind/sub-kind belongs to
// the closed set the AC accepts (§5.4 chain legality; the AC does not
// evaluate governance, only the class shape).
func ValidateTransition(t TransitionPayload) error {
	switch t.Kind {
	case "approve", "revoke":
		if t.SubKind != "" {
			return fmt.Errorf("authority: %s has no sub-kind", t.Kind)
		}
	case "epoch_advance":
		switch t.SubKind {
		case "disable", "re-enable", "remap":
		default:
			return fmt.Errorf("authority: epoch_advance sub-kind %q invalid", t.SubKind)
		}
	default:
		return fmt.Errorf("authority: transition kind %q invalid", t.Kind)
	}
	if t.ActorID == "" || t.GrantTable == "" && t.Kind == "revoke" {
		return fmt.Errorf("authority: transition payload incomplete")
	}
	return nil
}
