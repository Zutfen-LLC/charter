// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ControlSlot is the single persistent per-tenant control-operation slot
// shared by handoff and recovery (§5.4, D-10). Empty when kind == "".
type ControlSlot struct {
	Kind       string `json:"kind"` // handoff|recovery
	ID         string `json:"id"`
	Generation uint64 `json:"generation"`
	Stage      string `json:"stage"` // handoff: fenced|granted; recovery: admitted|fenced|replaying|attested
}

// HeadInfo is everything a gate needs to evaluate C1–C8 (§5.4).
type HeadInfo struct {
	GenesisDigest       Digest      `json:"genesis_digest"`
	SlotHead            uint64      `json:"slot_head"`
	AuthorityHead       uint64      `json:"authority_head"`
	AuthorityHeadDigest Digest      `json:"authority_head_digest"`
	AttestationHead     bool        `json:"attestation_head"` // head record is a recovery attestation
	PostRecoveryDigest  Digest      `json:"post_recovery_digest,omitempty"`
	UnresolvedIntents   []string    `json:"unresolved_intents"`
	ActiveLineage       Digest      `json:"active_lineage"` // zero while fenced/pending
	PendingLineage      Digest      `json:"pending_lineage,omitempty"`
	LineageStatus       string      `json:"lineage_status"` // active|fenced|superseded|never_granted|unauthenticated
	ControlSlot         ControlSlot `json:"control_slot"`
	RecoveryActive      bool        `json:"recovery_active"`
	CompletionRoot      Digest      `json:"completion_root"`
	CompletionCount     uint64      `json:"completion_count"`
}

// PeerAuth carries one authenticated peer class per request (§5.4).
type PeerAuth struct {
	Lineage  *LineageProof  `json:"lineage,omitempty"`
	Operator *OperatorProof `json:"operator,omitempty"`
}

// AdmissionBinding names the guarded operation a mutating request belongs
// to; validated against the control slot at the append linearization point.
type AdmissionBinding struct {
	Kind       string `json:"kind"` // handoff|recovery
	ID         string `json:"id"`
	Generation uint64 `json:"generation"`
}

// AppendRequest is the per-tenant conditional append (CAS at
// linearization, §5.4). The server assigns slot, prev digest and signature;
// the client supplies the typed payload and, for authority records, the
// governing digest bound from the live rows.
type AppendRequest struct {
	Peer                  PeerAuth          `json:"peer"`
	Kind                  Kind              `json:"kind"`
	TenantID              string            `json:"tenant_id"`
	Payload               json.RawMessage   `json:"payload"`
	Position              uint64            `json:"position,omitempty"`
	GoverningDigest       Digest            `json:"governing_digest,omitempty"`
	DBBinding             string            `json:"db_binding,omitempty"`
	ExpectedSlot          uint64            `json:"expected_slot"`
	ExpectedAuthorityHead uint64            `json:"expected_authority_head"`
	Admission             *AdmissionBinding `json:"admission,omitempty"`
}

// FencePendingPayload binds the complete next admission request to the chain.
type FencePendingPayload struct {
	ControlClass string        `json:"control_class"`
	OpID         string        `json:"op_id"`
	Generation   uint64        `json:"generation"`
	Request      AppendRequest `json:"request"`
}

type FencePendingClearPayload struct {
	ControlClass string `json:"control_class"`
	OpID         string `json:"op_id"`
	Generation   uint64 `json:"generation"`
	Reason       string `json:"reason"`
}

func ordinaryKind(k Kind) bool {
	switch k {
	case KindIntent, KindCancel, KindApprove, KindRevoke, KindEpochAdvance:
		return true
	}
	return false
}

func samePendingRequest(a, b *AppendRequest) bool {
	return a.Kind == b.Kind && a.TenantID == b.TenantID && bytes.Equal(a.Payload, b.Payload) &&
		a.Position == b.Position && a.GoverningDigest == b.GoverningDigest && a.DBBinding == b.DBBinding &&
		a.ExpectedSlot == b.ExpectedSlot && a.ExpectedAuthorityHead == b.ExpectedAuthorityHead &&
		a.Admission != nil && b.Admission != nil && *a.Admission == *b.Admission
}

// bindRequest digests the append request's authenticated content: every
// field a proof must be bound to, excluding the peer proofs themselves.
// Head and chain reads bind the same shape through a stub request so the
// client and server compute identical digests (the chain stub carries
// SinceSlot in Position).
func bindRequest(op string, req *AppendRequest) Digest {
	encoded, _ := json.Marshal(struct {
		Op       string            `json:"op"`
		Kind     Kind              `json:"kind"`
		TenantID string            `json:"tenant"`
		Payload  json.RawMessage   `json:"payload,omitempty"`
		Position uint64            `json:"position"`
		Gov      Digest            `json:"gov"`
		Slot     uint64            `json:"slot"`
		Head     uint64            `json:"head"`
		Adm      *AdmissionBinding `json:"adm,omitempty"`
		DBBind   string            `json:"db,omitempty"`
	}{op, req.Kind, req.TenantID, req.Payload, req.Position, req.GoverningDigest, req.ExpectedSlot, req.ExpectedAuthorityHead, req.Admission, req.DBBinding})
	return hash(encoded)
}

// keyDigest digests an operator public key for nonce-replay tracking.
func keyDigest(pub ed25519.PublicKey) Digest {
	return hash([]byte("pp10-operator-key-v1"), pub)
}

// AppendResponse returns the durable, signed, read-back record.
type AppendResponse struct {
	Record Record   `json:"record"`
	Head   HeadInfo `json:"head"`
}

// HeadRequest is the gated challenge–response read.
type HeadRequest struct {
	Peer     PeerAuth `json:"peer"`
	TenantID string   `json:"tenant_id"`
}

// RecordRequest reads one record (read-only; never authorizes mutation).
type RecordRequest struct {
	Peer     PeerAuth `json:"peer"`
	TenantID string   `json:"tenant_id"`
	Slot     uint64   `json:"slot"`
}

// ChainRequest reads records since a slot (bulk form of Record).
type ChainRequest struct {
	Peer      PeerAuth `json:"peer"`
	TenantID  string   `json:"tenant_id"`
	SinceSlot uint64   `json:"since_slot"`
}

type chainResponse struct {
	Records []Record `json:"records"`
}

// Error responses are typed so clients can classify gate states.
type errorResponse struct {
	Code   string    `json:"code"` // unauthorized|forbidden|cas_stale|illegal|unavailable
	Detail string    `json:"detail,omitempty"`
	Head   *HeadInfo `json:"head,omitempty"`
}

// APIError carries the wire error code.
type APIError struct {
	Code   string
	Detail string
	Head   *HeadInfo
}

func (e *APIError) Error() string { return "authority: " + e.Code + ": " + e.Detail }

func illegalf(format string, args ...any) error {
	return &APIError{Code: "illegal", Detail: fmt.Sprintf(format, args...)}
}

func casf(format string, args ...any) error {
	return &APIError{Code: "cas_stale", Detail: fmt.Sprintf(format, args...)}
}

func forbiddenf(format string, args ...any) error {
	return &APIError{Code: "forbidden", Detail: fmt.Sprintf(format, args...)}
}

type tenantState struct {
	records         []*Record
	authorityHead   uint64
	headDigest      Digest
	intents         map[string]*Record // intent_id -> unresolved intent record
	lineageIndex    map[Digest]uint64  // lineage digest -> slot of its grant
	activeLineage   Digest
	pendingGrant    Digest
	priorLineage    Digest
	slot            ControlSlot
	pending         *FencePendingPayload
	openPrepare     *Record
	completionRoot  Digest
	completionCount uint64
	lastNonce       map[Digest]uint64
	// A failed write/fsync/readback has an unknown disk outcome. The ingest
	// view cannot be exposed or retried until a fresh boot verifies storage.
	persistenceFailed bool
}

// Server is the authority checkpoint: append-only, fsynced, read back,
// never rewound, no restore or delete API (§5.4).
type Server struct {
	mu       sync.Mutex
	dir      string
	genesis  Genesis
	priv     ed25519.PrivateKey
	pub      ed25519.PublicKey
	operator ed25519.PublicKey
	tenants  map[string]*tenantState
	lock     *os.File
	closed   atomic.Bool
	// testBeforeLock is a test-only seam for the retirement race: it runs
	// before Append acquires s.mu. Production never installs it.
	testBeforeLock func()
}

// Provision creates a fresh AC store: genesis, signing key under the
// store's custody, and the pinned guarded-operator public key (D-8).
func Provision(dir, deploymentID string, operatorPub ed25519.PublicKey) (Genesis, error) {
	if err := os.MkdirAll(filepath.Join(dir, "tenants"), 0o700); err != nil {
		return Genesis{}, err
	}
	gp := filepath.Join(dir, "genesis.json")
	if _, err := os.Stat(gp); err == nil {
		return Genesis{}, errors.New("authority: store already provisioned")
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return Genesis{}, err
	}
	if err := os.WriteFile(filepath.Join(dir, "ac.key"), priv, 0o600); err != nil {
		return Genesis{}, err
	}
	g := Genesis{
		DeploymentID: deploymentID,
		VerifyingKey: hex.EncodeToString(priv.Public().(ed25519.PublicKey)),
		OperatorKey:  hex.EncodeToString(operatorPub),
		CreatedAt:    time.Now().UTC().Format(time.RFC3339Nano),
	}
	g.GenesisDigest = g.DigestOf()
	body, err := json.Marshal(g)
	if err != nil {
		return Genesis{}, err
	}
	if err := writeFileSync(gp, body, 0o600); err != nil {
		return Genesis{}, err
	}
	return g, nil
}

// NewServer loads an existing store, rebuilding and re-validating every
// tenant chain from the persisted bytes (tamper refusal at boot). It also
// takes the store's single-writer custody lock (E-h): a second live instance
// refuses to start instead of serving stale state or accepting a conflicting
// append at its own independently computed slot.
func NewServer(dir string) (_ *Server, err error) {
	lock, lerr := lockStore(dir)
	if lerr != nil {
		return nil, lerr
	}
	defer func() {
		if err != nil {
			_ = unlockStore(lock)
		}
	}()
	body, err := os.ReadFile(filepath.Join(dir, "genesis.json"))
	if err != nil {
		return nil, fmt.Errorf("authority: genesis unavailable: %w", err)
	}
	var g Genesis
	if err := json.Unmarshal(body, &g); err != nil || g.DigestOf() != g.GenesisDigest {
		return nil, errors.New("authority: genesis does not verify")
	}
	raw, err := os.ReadFile(filepath.Join(dir, "ac.key"))
	if err != nil || len(raw) != ed25519.PrivateKeySize {
		return nil, errors.New("authority: signing key unavailable")
	}
	priv := ed25519.PrivateKey(raw)
	pub, _ := ParseKey(g.VerifyingKey)
	operator, _ := ParseKey(g.OperatorKey)
	if pub == nil || operator == nil {
		return nil, errors.New("authority: genesis keys malformed")
	}
	s := &Server{dir: dir, genesis: g, priv: priv, pub: pub, operator: operator, tenants: map[string]*tenantState{}, lock: lock}
	entries, err := os.ReadDir(filepath.Join(dir, "tenants"))
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".jsonl") {
			continue
		}
		tenant := strings.TrimSuffix(e.Name(), ".jsonl")
		st := newTenantState()
		f, err := os.Open(filepath.Join(dir, "tenants", e.Name()))
		if err != nil {
			return nil, err
		}
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 1<<20), 1<<20)
		for sc.Scan() {
			var r Record
			if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
				f.Close()
				return nil, fmt.Errorf("authority: tenant %s chain unreadable: %w", tenant, err)
			}
			if err := s.ingest(st, &r); err != nil {
				f.Close()
				return nil, fmt.Errorf("authority: tenant %s chain illegal at slot %d: %w", tenant, r.Slot, err)
			}
		}
		f.Close()
		if err := sc.Err(); err != nil {
			return nil, err
		}
		s.tenants[tenant] = st
	}
	return s, nil
}

func newTenantState() *tenantState {
	return &tenantState{
		intents: map[string]*Record{}, lineageIndex: map[Digest]uint64{}, lastNonce: map[Digest]uint64{},
	}
}

func writeFileSync(path string, body []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := f.Write(body); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func (s *Server) appendLine(tenant string, line []byte) error {
	path := filepath.Join(s.dir, "tenants", tenant+".jsonl")
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(append(line, '\n')); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	// Read back the exact durable bytes before acknowledging (§5.4).
	got, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	lines := strings.Split(strings.TrimRight(string(got), "\n"), "\n")
	if len(lines) == 0 || strings.TrimSpace(lines[len(lines)-1]) != strings.TrimSpace(string(line)) {
		return errors.New("authority: read-back mismatch after append")
	}
	return nil
}

func (s *Server) tenant(id string) *tenantState {
	st, ok := s.tenants[id]
	if !ok {
		st = newTenantState()
		s.tenants[id] = st
	}
	return st
}

func (st *tenantState) headInfo(s *Server) HeadInfo {
	info := HeadInfo{
		GenesisDigest: s.genesis.GenesisDigest, SlotHead: uint64(len(st.records)),
		AuthorityHead: st.authorityHead, AuthorityHeadDigest: st.headDigest,
		ActiveLineage: st.activeLineage, PendingLineage: st.pendingGrant,
		ControlSlot: st.slot, RecoveryActive: st.slot.Kind == "recovery",
		CompletionRoot: st.completionRoot, CompletionCount: st.completionCount,
		LineageStatus: "unauthenticated",
	}
	if len(st.records) > 0 {
		last := st.records[len(st.records)-1]
		if last.Kind == KindRecoveryAttestation {
			var p RecoveryAttestationPayload
			if json.Unmarshal(last.Payload, &p) == nil {
				info.AttestationHead = true
				info.PostRecoveryDigest = p.PostRecoveryDigest
			}
		}
	}
	for id := range st.intents {
		info.UnresolvedIntents = append(info.UnresolvedIntents, id)
	}
	sort.Strings(info.UnresolvedIntents)
	return info
}

// classifyLineage reports the caller's lineage status for Head gating.
func (st *tenantState) classifyLineage(d Digest) string {
	if d == ZeroDigest {
		return "unauthenticated"
	}
	if st.activeLineage == d {
		return "active"
	}
	if _, granted := st.lineageIndex[d]; granted {
		if st.priorLineage == d {
			return "fenced"
		}
		return "superseded"
	}
	return "never_granted"
}

// ingest validates one record against the tenant state and applies its
// state effects. It is the shared legality core for the request path and
// boot-time re-validation. Chain shape (slot, prev, signature) is checked
// here; request-level peer auth and CAS fields are checked by Append.
func (s *Server) ingest(st *tenantState, r *Record) (resultErr error) {
	if st.slot.Stage == "pending" && ordinaryKind(r.Kind) {
		oldSlot, oldPending := st.slot, st.pending
		st.slot, st.pending = ControlSlot{}, nil
		defer func() {
			if resultErr != nil {
				st.slot, st.pending = oldSlot, oldPending
			}
		}()
	}
	nextSlot := uint64(len(st.records)) + 1
	if r.Slot != nextSlot {
		return illegalf("slot %d is not next slot %d", r.Slot, nextSlot)
	}
	if r.DeploymentID != s.genesis.DeploymentID {
		return illegalf("record from foreign deployment")
	}
	if r.DigestOf() != r.Digest || !r.VerifySignature(s.pub) {
		return illegalf("record digest or signature does not verify")
	}
	var prev Digest
	if len(st.records) > 0 {
		prev = st.records[len(st.records)-1].Digest
	} else {
		prev = s.genesis.GenesisDigest
	}
	if r.PrevDigest != prev {
		return illegalf("prev digest does not link")
	}
	if r.Kind.IsAuthority() != (r.Position != 0) {
		return illegalf("position presence does not match record class")
	}

	if st.slot.Stage == "pending" && !ordinaryKind(r.Kind) && r.Kind != KindLineageFence && r.Kind != KindRecoveryAdmission && r.Kind != KindFencePendingClear {
		return casf("pending control slot does not accept this record class")
	}
	if (r.Kind == KindLineageFence || r.Kind == KindRecoveryAdmission) && st.slot.Stage == "pending" {
		if st.pending == nil {
			return illegalf("pending content missing")
		}
		actual := AppendRequest{Kind: r.Kind, TenantID: r.TenantID, Payload: r.Payload, Position: r.Position, GoverningDigest: r.GoverningDigest, DBBinding: r.DBBinding, ExpectedSlot: r.Slot, ExpectedAuthorityHead: st.authorityHead, Admission: st.pending.Request.Admission}
		if !samePendingRequest(&actual, &st.pending.Request) {
			return illegalf("admission differs from pending content")
		}
	}
	switch r.Kind {
	case KindFencePending:
		var p FencePendingPayload
		if json.Unmarshal(r.Payload, &p) != nil || p.OpID == "" || p.Generation == 0 || (p.ControlClass != "recovery" && p.ControlClass != "handoff") {
			return illegalf("pending payload malformed")
		}
		a := p.Request.Admission
		if p.Request.TenantID != r.TenantID || p.Request.ExpectedSlot != r.Slot+1 || p.Request.ExpectedAuthorityHead != st.authorityHead || a == nil || a.Kind != p.ControlClass || a.ID != p.OpID || a.Generation != p.Generation || (p.ControlClass == "recovery" && p.Request.Kind != KindRecoveryAdmission) || (p.ControlClass == "handoff" && p.Request.Kind != KindLineageFence) {
			return illegalf("pending request binding malformed")
		}
		if st.slot.Kind != "" {
			return casf("control slot not empty")
		}
		st.slot = ControlSlot{Kind: p.ControlClass, ID: p.OpID, Generation: p.Generation, Stage: "pending"}
		st.pending = &p
	case KindFencePendingClear:
		var p FencePendingClearPayload
		if json.Unmarshal(r.Payload, &p) != nil || p.Reason == "" || st.slot.Stage != "pending" || st.slot.Kind != p.ControlClass || st.slot.ID != p.OpID || st.slot.Generation != p.Generation {
			return casf("pending clear binding mismatch")
		}
		st.slot, st.pending = ControlSlot{}, nil
	case KindIntent:
		if st.slot.Kind != "" {
			return casf("intent while control slot owned by %s", st.slot.Kind)
		}
		var p IntentPayload
		if err := json.Unmarshal(r.Payload, &p); err != nil || p.IntentID == "" {
			return illegalf("intent payload malformed")
		}
		if _, dup := st.intents[p.IntentID]; dup {
			return illegalf("intent %s already unresolved", p.IntentID)
		}
		if err := ValidateTransition(p.Transition); err != nil {
			return illegalf("intent transition: %v", err)
		}
		st.intents[p.IntentID] = r
	case KindCancel:
		if st.slot.Kind != "" && st.slot.Kind != "recovery" {
			return casf("cancel while control slot owned by %s", st.slot.Kind)
		}
		if st.slot.Kind == "recovery" {
			return casf("ordinary cancel while recovery owns the tenant")
		}
		var p CancelPayload
		if err := json.Unmarshal(r.Payload, &p); err != nil || p.IntentID == "" {
			return illegalf("cancel payload malformed")
		}
		switch p.Reason {
		case "governance_refused", "subject_absent", "already_effect", "not_carried_forward", "superseded":
		default:
			return illegalf("cancel reason %q invalid", p.Reason)
		}
		if _, ok := st.intents[p.IntentID]; !ok {
			return illegalf("cancel names no unresolved intent")
		}
		delete(st.intents, p.IntentID)
	case KindApprove, KindRevoke, KindEpochAdvance:
		if st.slot.Kind != "" {
			return casf("authority append while control slot owned by %s", st.slot.Kind)
		}
		var p TransitionPayload
		if err := json.Unmarshal(r.Payload, &p); err != nil {
			return illegalf("transition payload malformed")
		}
		if err := ValidateTransition(p); err != nil {
			return illegalf("transition: %v", err)
		}
		if r.Position != st.authorityHead+1 {
			return illegalf("position %d is not head+1", r.Position)
		}
		if r.GoverningDigest == ZeroDigest {
			return illegalf("authority record without governing digest")
		}
		if r.CompletionRoot != st.completionRoot {
			return illegalf("completion root not carried unchanged")
		}
		if _, ok := st.intents[p.IntentID]; !ok {
			return illegalf("transition resolves no unresolved intent")
		}
		delete(st.intents, p.IntentID)
		st.authorityHead, st.headDigest = r.Position, r.Digest
	case KindLineageFence:
		var p LineageFencePayload
		if err := json.Unmarshal(r.Payload, &p); err != nil || p.HandoffID == "" || p.Generation == 0 {
			return illegalf("lineage_fence payload malformed")
		}
		if st.slot.Kind != "" && !(st.slot.Kind == "handoff" && st.slot.Stage == "pending" && st.slot.ID == p.HandoffID && st.slot.Generation == p.Generation) {
			return casf("control slot not empty")
		}
		if p.PriorLineage != st.activeLineage {
			return illegalf("lineage_fence names wrong prior lineage")
		}
		st.priorLineage = st.activeLineage
		st.activeLineage = ZeroDigest
		st.slot = ControlSlot{Kind: "handoff", ID: p.HandoffID, Generation: p.Generation, Stage: "fenced"}
		st.pending = nil
	case KindLineageGrant:
		var p LineageGrantPayload
		if err := json.Unmarshal(r.Payload, &p); err != nil || p.HandoffID == "" || p.NewLineage == ZeroDigest {
			return illegalf("lineage_grant payload malformed")
		}
		if st.slot.Kind != "handoff" || st.slot.Stage != "fenced" || st.slot.ID != p.HandoffID || st.slot.Generation != p.Generation {
			return casf("lineage_grant without owned fenced handoff")
		}
		if r.Position != st.authorityHead+1 {
			return illegalf("position %d is not head+1", r.Position)
		}
		if r.GoverningDigest == ZeroDigest {
			return illegalf("lineage_grant without governing digest")
		}
		if r.CompletionRoot != st.completionRoot {
			return illegalf("completion root not carried unchanged")
		}
		if p.FencedLineage != st.priorLineage {
			return illegalf("lineage_grant fences wrong lineage")
		}
		st.pendingGrant = p.NewLineage
		st.lineageIndex[p.NewLineage] = r.Slot
		st.slot.Stage = "granted"
		st.authorityHead, st.headDigest = r.Position, r.Digest
	case KindLineageHandoffComplete:
		var p LineageHandoffCompletePayload
		if err := json.Unmarshal(r.Payload, &p); err != nil || p.HandoffID == "" {
			return illegalf("lineage_handoff_complete payload malformed")
		}
		if st.slot.Kind != "handoff" || st.slot.Stage != "granted" || st.slot.ID != p.HandoffID || st.slot.Generation != p.Generation {
			return casf("completion without owned granted handoff")
		}
		grant := st.recordAt(p.GrantPosition)
		if grant == nil || grant.Kind != KindLineageGrant {
			return illegalf("completion names no lineage_grant")
		}
		var gp LineageGrantPayload
		if json.Unmarshal(grant.Payload, &gp) != nil || gp.HandoffID != p.HandoffID || grant.Digest != p.GrantDigest {
			return illegalf("completion grant binding mismatch")
		}
		st.activeLineage = st.pendingGrant
		st.pendingGrant = ZeroDigest
		st.slot = ControlSlot{}
	case KindRecoveryAdmission:
		var p RecoveryAdmissionPayload
		if err := json.Unmarshal(r.Payload, &p); err != nil || p.RecoveryID == "" || p.Generation == 0 {
			return illegalf("recovery_admission payload malformed")
		}
		if st.slot.Kind != "" && !(st.slot.Kind == "recovery" && st.slot.Stage == "pending" && st.slot.ID == p.RecoveryID && st.slot.Generation == p.Generation) {
			return casf("control slot not empty")
		}
		if p.PriorLineage != st.activeLineage {
			return illegalf("recovery_admission names wrong prior lineage")
		}
		st.priorLineage = st.activeLineage
		st.activeLineage = ZeroDigest
		st.slot = ControlSlot{Kind: "recovery", ID: p.RecoveryID, Generation: p.Generation, Stage: "admitted"}
		st.pending = nil
	case KindRecoveryFence:
		var p RecoveryFencePayload
		if err := json.Unmarshal(r.Payload, &p); err != nil || p.RecoveryID == "" || p.FenceID == "" {
			return illegalf("recovery_fence payload malformed")
		}
		if st.slot.Kind != "recovery" || st.slot.Stage != "admitted" || st.slot.ID != p.RecoveryID || st.slot.Generation != p.Generation {
			return casf("recovery_fence without owned admission")
		}
		if p.ImagePosition > st.authorityHead {
			return illegalf("image claim above head")
		}
		st.slot.Stage = "fenced"
	case KindReplayPrepare:
		var p ReplayPreparePayload
		if err := json.Unmarshal(r.Payload, &p); err != nil || p.StepID == "" || p.RecoveryID == "" || p.FenceID == "" {
			return illegalf("replay_prepare payload malformed")
		}
		if st.slot.Kind != "recovery" || st.slot.ID != p.RecoveryID || st.slot.Generation != p.Generation ||
			(st.slot.Stage != "fenced" && st.slot.Stage != "replaying") {
			return casf("replay_prepare without owned fenced recovery")
		}
		if st.openPrepare != nil {
			return illegalf("a step is already open")
		}
		if p.Predecessor != "" && st.lastProgressStep(p.RecoveryID) != p.Predecessor {
			return illegalf("prepare predecessor is not the latest progress")
		}
		st.openPrepare = r
		st.slot.Stage = "replaying"
	case KindReplayProgress:
		var p ReplayProgressPayload
		if err := json.Unmarshal(r.Payload, &p); err != nil || p.StepID == "" {
			return illegalf("replay_progress payload malformed")
		}
		if st.slot.Kind != "recovery" || st.slot.ID != p.RecoveryID || st.slot.Generation != p.Generation {
			return casf("replay_progress without owned recovery")
		}
		if st.openPrepare == nil {
			return illegalf("progress without an open prepare")
		}
		var prep ReplayPreparePayload
		if json.Unmarshal(st.openPrepare.Payload, &prep) != nil || prep.StepID != p.StepID || st.openPrepare.Digest != p.PrepareDigest {
			return illegalf("progress does not match the open prepare")
		}
		if p.IntentID != "" {
			if _, ok := st.intents[p.IntentID]; !ok {
				return illegalf("progress resolves no unresolved intent")
			}
			switch p.Disposition {
			case "completed_in_recovery", "not_carried_forward", "subject_absent", "already_effect", "governance_refused":
			default:
				return illegalf("progress disposition %q invalid", p.Disposition)
			}
			delete(st.intents, p.IntentID)
		}
		st.openPrepare = nil
	case KindRecoveryAttestation:
		var p RecoveryAttestationPayload
		if err := json.Unmarshal(r.Payload, &p); err != nil || p.RecoveryID == "" || p.FenceID == "" {
			return illegalf("recovery_attestation payload malformed")
		}
		if st.slot.Kind != "recovery" || st.slot.ID != p.RecoveryID || st.slot.Generation != p.Generation ||
			(st.slot.Stage != "fenced" && st.slot.Stage != "replaying") {
			return casf("attestation without owned fenced recovery")
		}
		if st.openPrepare != nil {
			return illegalf("attestation with an open prepare")
		}
		if r.Position != st.authorityHead+1 {
			return illegalf("position %d is not head+1", r.Position)
		}
		if r.GoverningDigest == ZeroDigest {
			return illegalf("attestation without governing digest")
		}
		if r.CompletionRoot != st.completionRoot {
			return illegalf("completion root not carried unchanged")
		}
		if p.NewLineage != ZeroDigest {
			st.lineageIndex[p.NewLineage] = r.Slot
		}
		st.pendingGrant = p.NewLineage
		st.slot.Stage = "attested"
		st.authorityHead, st.headDigest = r.Position, r.Digest
	case KindRecoveryComplete:
		var p RecoveryCompletePayload
		if err := json.Unmarshal(r.Payload, &p); err != nil || p.RecoveryID == "" || p.CompletionID == "" {
			return illegalf("recovery_complete payload malformed")
		}
		if st.slot.Kind != "recovery" || st.slot.Stage != "attested" || st.slot.ID != p.RecoveryID || st.slot.Generation != p.Generation {
			return casf("completion without owned attested recovery")
		}
		att := st.recordAt(p.AttestationPosition)
		if att == nil || att.Kind != KindRecoveryAttestation || att.Digest != p.AttestationDigest {
			return illegalf("completion attestation binding mismatch")
		}
		if p.PriorRoot != st.completionRoot {
			return illegalf("completion prior root mismatch")
		}
		tuple := CompletionTuple{RecoveryID: p.RecoveryID, FenceID: p.FenceID,
			AttestationPosition: p.AttestationPosition, AttestationDigest: p.AttestationDigest,
			CompletionID: p.CompletionID, ReceiptDigest: p.ReceiptDigest, AuditID: p.AuditID,
			ImageGeneration: p.ImageGeneration}
		if FoldRoot(p.PriorRoot, tuple) != p.NewRoot {
			return illegalf("completion root extension mismatch")
		}
		st.completionRoot = p.NewRoot
		st.completionCount++
		switch {
		case st.pendingGrant != ZeroDigest:
			st.activeLineage = st.pendingGrant
			st.pendingGrant = ZeroDigest
		case st.priorLineage != ZeroDigest:
			// No new lineage was granted by the attestation: the old
			// lineage returns to active (D-9 "zero = keep old lineage").
			st.activeLineage = st.priorLineage
			st.priorLineage = ZeroDigest
		}
		st.slot = ControlSlot{}
	default:
		return illegalf("unknown kind %q", r.Kind)
	}
	st.records = append(st.records, r)
	return nil
}

func (st *tenantState) lastProgressStep(recoveryID string) string {
	for i := len(st.records) - 1; i >= 0; i-- {
		if st.records[i].Kind == KindReplayProgress {
			var p ReplayProgressPayload
			if json.Unmarshal(st.records[i].Payload, &p) == nil && p.RecoveryID == recoveryID {
				return p.StepID
			}
		}
	}
	return ""
}

func (st *tenantState) recordAt(position uint64) *Record {
	for i := len(st.records) - 1; i >= 0; i-- {
		if st.records[i].Position == position && st.records[i].Position != 0 {
			return st.records[i]
		}
	}
	return nil
}

// Append is the mutating operation: peer auth, CAS, ingest, fsync and
// read-back, all under the server lock (the linearization point).
func (s *Server) Append(req *AppendRequest) (*Record, HeadInfo, error) {
	if s.testBeforeLock != nil {
		s.testBeforeLock()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed.Load() {
		return nil, HeadInfo{}, s.retired()
	}
	st := s.tenant(req.TenantID)

	servingLineage, err := s.authenticate(req, "append")
	if err != nil {
		return nil, HeadInfo{}, err
	}
	if st.persistenceFailed {
		return nil, HeadInfo{}, &APIError{Code: "unavailable", Detail: "tenant persistence requires verified restart"}
	}

	// Serving-class records require the active granted lineage (C7 on the
	// AC side); guarded operator records are bound to the control slot.
	if servingLineage != ZeroDigest {
		if !ordinaryKind(req.Kind) {
			return nil, st.headInfo(s), forbiddenf("control record requires operator peer")
		}
		if st.activeLineage != servingLineage {
			return nil, st.headInfo(s), forbiddenf("lineage not the active binding")
		}
		if st.slot.Kind != "" && !(st.slot.Stage == "pending" && ordinaryKind(req.Kind)) {
			return nil, st.headInfo(s), casf("control slot owned by %s %s", st.slot.Kind, st.slot.ID)
		}
	}

	nextSlot := uint64(len(st.records)) + 1
	if req.Kind == KindFencePending && st.slot.Stage == "pending" && len(st.records) > 0 {
		last := st.records[len(st.records)-1]
		if last.Kind == KindFencePending && last.Slot == req.ExpectedSlot && req.ExpectedAuthorityHead == st.authorityHead && bytes.Equal(last.Payload, req.Payload) {
			return last, st.headInfo(s), nil
		}
	}
	if req.ExpectedSlot != nextSlot {
		return nil, st.headInfo(s), casf("expected slot %d, next is %d", req.ExpectedSlot, nextSlot)
	}
	if req.ExpectedAuthorityHead != st.authorityHead {
		return nil, st.headInfo(s), casf("expected head %d, is %d", req.ExpectedAuthorityHead, st.authorityHead)
	}
	if req.Kind == KindLineageFence || req.Kind == KindRecoveryAdmission {
		if req.Admission == nil {
			return nil, st.headInfo(s), &APIError{Code: "binding_required", Detail: "admission binding required"}
		}
		if st.slot.Stage != "pending" || st.pending == nil || !samePendingRequest(req, &st.pending.Request) {
			return nil, st.headInfo(s), casf("admission does not match pending content")
		}
	}
	if st.slot.Stage == "pending" && !ordinaryKind(req.Kind) && req.Kind != KindLineageFence && req.Kind != KindRecoveryAdmission && req.Kind != KindFencePendingClear {
		return nil, st.headInfo(s), casf("pending control slot does not accept this record class")
	}
	if st.slot.Kind != "" && !(st.slot.Stage == "pending" && ordinaryKind(req.Kind)) {
		if req.Admission == nil || req.Admission.Kind != st.slot.Kind || req.Admission.ID != st.slot.ID ||
			req.Admission.Generation != st.slot.Generation {
			return nil, st.headInfo(s), casf("control slot owned by %s %s gen %d stage %s", st.slot.Kind, st.slot.ID, st.slot.Generation, st.slot.Stage)
		}
	} else if st.slot.Kind == "" && req.Admission != nil {
		return nil, HeadInfo{}, casf("admission binding without an owned control slot")
	}

	r := &Record{
		Slot: nextSlot, Kind: req.Kind, DeploymentID: s.genesis.DeploymentID, TenantID: req.TenantID,
		Position: req.Position, PrevDigest: func() Digest {
			if len(st.records) > 0 {
				return st.records[len(st.records)-1].Digest
			}
			return s.genesis.GenesisDigest
		}(),
		Payload: req.Payload, GoverningDigest: req.GoverningDigest, DBBinding: req.DBBinding,
	}
	if req.Kind.IsAuthority() {
		r.CompletionRoot = st.completionRoot
	}
	r.Sign(s.priv)
	if err := s.ingest(st, r); err != nil {
		return nil, HeadInfo{}, err
	}
	line, err := json.Marshal(r)
	if err != nil {
		st.persistenceFailed = true
		return nil, HeadInfo{}, err
	}
	if err := s.appendLine(req.TenantID, line); err != nil {
		st.persistenceFailed = true
		return nil, HeadInfo{}, &APIError{Code: "unavailable", Detail: err.Error()}
	}
	return r, st.headInfo(s), nil
}

// authenticate verifies the peer proofs (one class per request) and returns
// the serving lineage digest when the peer is a serving instance.
func (s *Server) authenticate(req *AppendRequest, op string) (Digest, error) {
	if (req.Peer.Lineage != nil) == (req.Peer.Operator != nil) {
		return ZeroDigest, &APIError{Code: "unauthorized", Detail: "exactly one peer class required"}
	}
	// The proof is bound to the exact request content (kind, payload,
	// position, CAS view, admission): a captured proof cannot be
	// substituted into a different request for the same tenant.
	request := bindRequest(op, req)
	st := s.tenant(req.TenantID)
	if req.Peer.Lineage != nil {
		p := req.Peer.Lineage
		if !p.verify(s.genesis.DeploymentID, req.TenantID, op, request) {
			return ZeroDigest, &APIError{Code: "unauthorized", Detail: "lineage proof does not verify"}
		}
		d := p.Lineage()
		if last, seen := st.lastNonce[d]; seen && p.Nonce <= last {
			return ZeroDigest, &APIError{Code: "unauthorized", Detail: "lineage proof nonce not increasing"}
		}
		st.lastNonce[d] = p.Nonce
		return d, nil
	}
	p := req.Peer.Operator
	if !p.verify(s.operator, s.genesis.DeploymentID, req.TenantID, op, request) {
		return ZeroDigest, &APIError{Code: "unauthorized", Detail: "operator proof does not verify"}
	}
	// Operator proofs are replay-checked with the same per-tenant
	// high-water as lineage proofs (the digest of the pinned operator key
	// is the tracking identity).
	d := keyDigest(s.operator)
	if last, seen := st.lastNonce[d]; seen && p.Nonce <= last {
		return ZeroDigest, &APIError{Code: "unauthorized", Detail: "operator proof nonce not increasing"}
	}
	st.lastNonce[d] = p.Nonce
	return ZeroDigest, nil
}

// Head returns the gated head read. Serving callers must hold the active
// lineage binding; a non-active lineage is rejected with the head snapshot
// so the gate can classify CLOSED_LINEAGE (§5.4, §10).
func (s *Server) Head(req *HeadRequest) (HeadInfo, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed.Load() {
		return HeadInfo{}, s.retired()
	}
	st := s.tenant(req.TenantID)
	lineage, err := s.authenticate(&AppendRequest{Peer: req.Peer, TenantID: req.TenantID, Kind: KindIntent}, "head")
	if err != nil {
		return HeadInfo{}, err
	}
	if st.persistenceFailed {
		return HeadInfo{}, &APIError{Code: "unavailable", Detail: "tenant persistence requires verified restart"}
	}
	info := st.headInfo(s)
	if lineage != ZeroDigest {
		status := st.classifyLineage(lineage)
		info.LineageStatus = status
		if status != "active" {
			snapshot := info
			return snapshot, &APIError{Code: "forbidden", Detail: "lineage " + status, Head: &snapshot}
		}
	}
	return info, nil
}

// Records returns chain records since a slot (read-only).
func (s *Server) Records(req *ChainRequest) ([]Record, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed.Load() {
		return nil, s.retired()
	}
	st := s.tenant(req.TenantID)
	if _, err := s.authenticate(&AppendRequest{Peer: req.Peer, TenantID: req.TenantID, Kind: KindIntent, Position: req.SinceSlot}, "record"); err != nil {
		return nil, err
	}
	if st.persistenceFailed {
		return nil, &APIError{Code: "unavailable", Detail: "tenant persistence requires verified restart"}
	}
	var out []Record
	for _, r := range st.records {
		if r.Slot > req.SinceSlot {
			out = append(out, *r)
		}
	}
	return out, nil
}

// Handler exposes the JSON wire API. It is transport-agnostic: the
// qualification wraps it in mutual TLS on a private network (D-1), local
// development may use a unix socket.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	writeErr := func(w http.ResponseWriter, err error) {
		var api *APIError
		if errors.As(err, &api) {
			status := http.StatusBadRequest
			switch api.Code {
			case "unauthorized":
				status = http.StatusUnauthorized
			case "forbidden":
				status = http.StatusForbidden
			case "cas_stale":
				status = http.StatusConflict
			case "illegal":
				status = http.StatusBadRequest
			case "unavailable":
				status = http.StatusServiceUnavailable
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_ = json.NewEncoder(w).Encode(errorResponse{Code: api.Code, Detail: api.Detail, Head: api.Head})
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	}
	decode := func(w http.ResponseWriter, r *http.Request, into any) bool {
		defer r.Body.Close()
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
		if err := dec.Decode(into); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return false
		}
		return true
	}
	mux.HandleFunc("POST /append", func(w http.ResponseWriter, r *http.Request) {
		var req AppendRequest
		if !decode(w, r, &req) {
			return
		}
		rec, head, err := s.Append(&req)
		if err != nil {
			writeErr(w, err)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(AppendResponse{Record: *rec, Head: head})
	})
	mux.HandleFunc("POST /head", func(w http.ResponseWriter, r *http.Request) {
		var req HeadRequest
		if !decode(w, r, &req) {
			return
		}
		info, err := s.Head(&req)
		if err != nil {
			writeErr(w, err)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(info)
	})
	mux.HandleFunc("POST /record", func(w http.ResponseWriter, r *http.Request) {
		var req RecordRequest
		if !decode(w, r, &req) {
			return
		}
		chain, err := s.Records(&ChainRequest{Peer: req.Peer, TenantID: req.TenantID, SinceSlot: req.Slot - 1})
		if err != nil {
			writeErr(w, err)
			return
		}
		if len(chain) == 0 {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]Record{"record": chain[0]})
	})
	mux.HandleFunc("POST /chain", func(w http.ResponseWriter, r *http.Request) {
		var req ChainRequest
		if !decode(w, r, &req) {
			return
		}
		records, err := s.Records(&req)
		if err != nil {
			writeErr(w, err)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(chainResponse{Records: records})
	})
	return mux
}

// Serve runs the AC on a listener until closed. A retired server refuses to
// start serving; the caller owns and stops the listener.
func (s *Server) Serve(ln net.Listener) error {
	if s.closed.Load() {
		return net.ErrClosed
	}
	return http.Serve(ln, s.Handler())
}

func (s *Server) retired() error {
	return &APIError{Code: "unavailable", Detail: "authority instance is retired"}
}

// Close retires the instance and releases the store's single-writer custody
// lock. It sets the closed flag first, then waits for any in-flight append
// under the server mutex, so no append can land after the lock is released.
// Every subsequent append/head/chain call is refused. It is safe to call
// more than once and does not close a listener the caller owns.
func (s *Server) Close() error {
	if s == nil {
		return nil
	}
	s.closed.Store(true)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lock == nil {
		return nil
	}
	err := unlockStore(s.lock)
	s.lock = nil
	return err
}

// Genesis returns the pinned genesis identity.
func (s *Server) Genesis() Genesis { return s.genesis }
