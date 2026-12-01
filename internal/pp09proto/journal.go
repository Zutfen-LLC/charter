//go:build pp09proto

package pp09proto

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Journal is the independently administered continuity authority: an
// append-only, fsync-per-record, digest-chained log in its own directory
// outside the PostgreSQL and native restoration domains. It binds every
// effect-enabling commitment (deployment, epoch, prior frontier, operation
// identity, exact logical commitment digest, expected membership/reference
// change, recoverable transition data, governing-state digest) and its
// verified readback gates every effect.
//
// Round-2 administrative separation (charter §7): the authority holds an
// ISOLATED synthetic credential — a dedicated ed25519 keypair generated at
// authority setup and stored only in the authority's own separately
// controlled storage directory (never in the ledger database, the native
// namespace or the receiver directory, and never shared with the runtime,
// records or admin native credentials). Every record is signed with the
// authority key over its sequence and chain digest; verification fails on
// any write or modification by a holder of the other domains' credentials.
// The key lives on the same host and OS account as the other prototype
// domains, so a common-mode administrator compromise remains an explicitly
// ASSUMED limitation (documented, not silently redefined as independence).
//
// Round-2 write-ahead intents (charter §3): an "intent" record is the
// independently durable write-ahead intent appended and verified BEFORE any
// native staging write; "terminal" records bind independently observed
// terminal head transitions.
//
// Round-3 independent frontier (charter §3): every record is stamped with
// the DEPLOYMENT identity the authority serves, and an "init" genesis record
// (bound explicitly by the deployment's initialization) makes a bound
// deployment's authority state non-empty by construction — an absent or
// empty chain for a bound deployment is MISSING state, never a fresh zero
// frontier. "attempt" records are the independently durable count of
// physical native write attempts at an intent's exact coordinate (the
// bounded physical-attempt envelope, charter §4).
type Journal struct {
	dir        string
	path       string
	deployment string
	priv       ed25519.PrivateKey
	pub        ed25519.PublicKey
	mu         sync.Mutex
	f          *os.File
	broken     bool // set when an append fails mid-write (injected durability fault)

	metrics *Metrics
}

// JournalRecord is one durable continuity record.
type JournalRecord struct {
	Seq   int64  `json:"seq"`
	Kind  string `json:"kind"` // "init" | "commit" | "intent" | "attempt" | "epoch" | "incident" | "terminal"
	OpID  string `json:"op_id,omitempty"`
	Epoch int64  `json:"epoch"`

	// Deployment is the deployment identity this record is bound to
	// (round-3 §3: the authority identity and frontier are bound to the
	// deployment; records of any other deployment fail verification).
	Deployment string `json:"deployment,omitempty"`

	// Commitment binding.
	LogicalDigest   string `json:"logical_digest,omitempty"`
	PriorFrontier   int64  `json:"prior_frontier"`
	HeadAfter       int64  `json:"head_after,omitempty"`
	GoverningDigest string `json:"governing_digest,omitempty"`

	// Recoverable transition data (full logical commitment, not a digest).
	Transition *TransitionData `json:"transition,omitempty"`

	// Write-ahead intent (independently durable before native staging).
	Intent *IntentData `json:"intent,omitempty"`

	// Terminal head transitions (independently observed).
	Terminal *TerminalData `json:"terminal,omitempty"`

	// Genesis initialization (round-3 §3: binds the authority identity to
	// the deployment; appended only by the explicit initialization path).
	Init *InitData `json:"init,omitempty"`

	// Physical write attempt (round-3 §4: durable attempt accounting for
	// the bounded physical-attempt envelope).
	Attempt *AttemptData `json:"attempt,omitempty"`

	// Epoch transfers.
	NewEpoch int64  `json:"new_epoch,omitempty"`
	NewOwner string `json:"new_owner,omitempty"`

	// Incident receipts.
	Incident *IncidentReceipt `json:"incident,omitempty"`

	// Authority authentication: ed25519 over seq||chain with the
	// authority's isolated key (round-2 §7).
	AuthoritySig string `json:"authority_sig,omitempty"`

	Chain string    `json:"chain"`
	Time  time.Time `json:"time"`
}

// TransitionData is the full recoverable logical commitment: sufficient to
// reconstruct the committed ledger rows without any other source.
type TransitionData struct {
	Tenant        string       `json:"tenant"`
	Turn          string       `json:"turn"`
	Slot          string       `json:"slot"`
	OpID          string       `json:"op_id"`
	RequestID     string       `json:"request_id"`
	RequestDigest string       `json:"request_digest"`
	SubjectDigest string       `json:"subject_digest"`
	Key           string       `json:"key"`
	VersionID     string       `json:"version_id"`
	PayloadDigest string       `json:"payload_digest"`
	Sequence      int64        `json:"sequence"`
	Bytes         int64        `json:"bytes"`
	Refs          []PlannedRef `json:"refs"`
	Fixture       bool         `json:"fixture"`
}

// IntentData is the independently durable write-ahead intent recorded
// BEFORE native staging (ADR §1: "the exact intent and bounded possible
// write range must also be independently recoverable so a joint rollback
// cannot erase a physical obligation").
type IntentData struct {
	Tenant        string `json:"tenant"`
	Turn          string `json:"turn"`
	Slot          string `json:"slot"`
	OpID          string `json:"op_id"`
	RequestID     string `json:"request_id"`
	RequestDigest string `json:"request_digest"`
	SubjectDigest string `json:"subject_digest"`
	// Key is the exact intended native coordinate.
	Key string `json:"key"`
	// Both identity reservations: the admission coordinate above plus the
	// request identity (request ID + digest binding).
	ExpectedHead  int64        `json:"expected_head"`
	Epoch         int64        `json:"epoch"`
	PayloadDigest string       `json:"payload_digest"`
	Bytes         int64        `json:"bytes"`
	Refs          []PlannedRef `json:"refs"`
	// MaxPhysicalWrites bounds the possible physical writes at the exact
	// coordinate (one conditional create plus at most one lost-ACK
	// resolution retry).
	MaxPhysicalWrites int64 `json:"max_physical_writes"`
}

// TerminalData binds an independently observed terminal head transition.
type TerminalData struct {
	Tenant string `json:"tenant"`
	Turn   string `json:"turn"`
	Head   int64  `json:"head"`
}

// InitData is the genesis record binding the authority identity to the
// deployment (round-3 §3: explicitly authorized fresh initialization).
type InitData struct {
	Deployment   string `json:"deployment"`
	AuthorityPub string `json:"authority_pub"`
}

// AttemptData is the independently durable record of one physical native
// write attempt at an intent's exact coordinate (round-3 §4: the bounded
// physical-attempt envelope).
type AttemptData struct {
	Key     string `json:"key"`
	Attempt int64  `json:"attempt"`
}

// PlannedRef is one expected reference binding.
type PlannedRef struct {
	Key       string `json:"key"`
	VersionID string `json:"version_id"`
}

// IncidentReceipt is the independently durable incident record (survives
// ordinary PostgreSQL rollback).
type IncidentReceipt struct {
	ID            string    `json:"id"`
	Class         string    `json:"class"`
	Scope         string    `json:"scope"` // containment boundary
	Generation    int64     `json:"generation"`
	Coordinates   []string  `json:"coordinates"`
	LastVerified  time.Time `json:"last_verified"`
	FirstDetected time.Time `json:"first_detected"`
	Deadlines     string    `json:"deadlines"`
	Obligations   []string  `json:"obligations"`
	Quarantined   bool      `json:"quarantined"`
	ClearedBy     string    `json:"cleared_by,omitempty"`
	ClearedReason string    `json:"cleared_reason,omitempty"`
}

// NewJournal opens (creating if needed) the journal at dir, generating the
// authority's isolated synthetic credential if absent. The deployment
// identity stamps every appended record and verification requires every
// record to carry it (round-3 §3). Physically recreating files does NOT
// resurrect continuity for a bound deployment: an empty chain under a
// surviving deployment binding is classified as missing state by the
// deployment-side continuity assessment, and a regenerated authority key
// fails the bound authority-identity check.
func NewJournal(dir string, deployment string, m *Metrics) (*Journal, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, "journal.jsonl")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	j := &Journal{dir: dir, path: path, deployment: deployment, f: f, metrics: m}
	if err := j.loadAuthorityKey(); err != nil {
		_ = f.Close()
		return nil, err
	}
	return j, nil
}

// Deployment reports the deployment identity this authority serves.
func (j *Journal) Deployment() string {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.deployment
}

// loadAuthorityKey loads or generates the authority's isolated credential
// in its own separately controlled storage (the authority directory).
func (j *Journal) loadAuthorityKey() error {
	keyPath := filepath.Join(j.dir, "authority.key")
	if raw, err := os.ReadFile(keyPath); err == nil {
		seed, err := hex.DecodeString(string(bytes.TrimSpace(raw)))
		if err != nil || len(seed) != ed25519.SeedSize {
			return fmt.Errorf("journal: authority credential malformed")
		}
		j.priv = ed25519.NewKeyFromSeed(seed)
		j.pub = j.priv.Public().(ed25519.PublicKey)
		return nil
	} else if !os.IsNotExist(err) {
		return err
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	j.priv, j.pub = priv, pub
	if err := os.WriteFile(keyPath, []byte(hex.EncodeToString(priv.Seed())), 0o600); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(j.dir, "authority.pub"), []byte(hex.EncodeToString(pub)), 0o600)
}

// AuthorityPubHex exposes the authority's public verification key (for the
// round-2 trust-domain separation assertions).
func (j *Journal) AuthorityPubHex() string {
	j.mu.Lock()
	defer j.mu.Unlock()
	return hex.EncodeToString(j.pub)
}

// Close releases the journal file.
func (j *Journal) Close() error { return j.f.Close() }

// Path is the journal file location.
func (j *Journal) Path() string { return j.path }

// Unavailable simulates loss or unavailability of the independent authority:
// the journal directory is renamed away so no read or append can succeed.
// Restore reverses it. This is the separately resettable property.
func (j *Journal) Unavailable() error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.broken {
		return errors.New("journal: already unavailable")
	}
	if err := j.f.Close(); err != nil {
		return err
	}
	if err := os.Rename(j.dir, j.dir+".lost"); err != nil {
		return err
	}
	j.broken = true
	j.metrics.add("journal_unavailability_events", 1)
	return nil
}

// Restore reverses Unavailable.
func (j *Journal) Restore() error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if !j.broken {
		return errors.New("journal: not unavailable")
	}
	if err := os.Rename(j.dir+".lost", j.dir); err != nil {
		return err
	}
	f, err := os.OpenFile(j.path, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	j.f = f
	j.broken = false
	return nil
}

// Append writes one record durably (fsync) with its chain digest and
// authority signature. Appending onto an unverified chain is refused: no
// record may extend continuity state that does not itself verify.
// partialBytes > 0 injects an interrupted write: only the first partialBytes
// of the record are written before the append fails (the file is left with
// a truncated final line).
func (j *Journal) Append(r JournalRecord) (JournalRecord, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.broken {
		return r, errJournalUnavailable
	}
	start := time.Now()
	records, err := j.recordsLocked()
	if err != nil {
		return r, err
	}
	r.Seq = int64(len(records)) + 1
	r.PriorFrontier = r.Seq - 1
	r.Time = time.Now().UTC()
	if j.deployment != "" {
		r.Deployment = j.deployment
	}
	if r.Chain, err = chainDigest(records, r); err != nil {
		return r, err
	}
	r.AuthoritySig = hex.EncodeToString(ed25519.Sign(j.priv, signedPayload(r)))
	body, err := json.Marshal(r)
	if err != nil {
		return r, err
	}
	line := append(body, '\n')
	if inject := injectedPartial(r); inject > 0 && inject < len(line) {
		if _, err := j.f.Write(line[:inject]); err != nil {
			return r, err
		}
		if err := j.f.Sync(); err != nil {
			return r, err
		}
		j.metrics.add("journal_interrupted_appends", 1)
		return r, errJournalInterrupted
	}
	if _, err := j.f.Write(line); err != nil {
		return r, err
	}
	if err := j.f.Sync(); err != nil {
		return r, err
	}
	j.metrics.add("journal_appends", 1)
	j.metrics.observe("journal_append_ms", time.Since(start))
	return r, nil
}

// signedPayload is the authority-signature input: sequence || chain digest.
func signedPayload(r JournalRecord) []byte {
	var seq [8]byte
	binary.BigEndian.PutUint64(seq[:], uint64(r.Seq))
	return append(seq[:], []byte(r.Chain)...)
}

// injectedPartial returns the configured partial-write size for an append
// fault injection (0 = none).
var journalPartialInject struct {
	mu      sync.Mutex
	opID    string
	partial int
}

// InjectPartialAppend arms a one-shot partial (interrupted) append for opID.
func InjectPartialAppend(opID string, partial int) {
	journalPartialInject.mu.Lock()
	journalPartialInject.opID = opID
	journalPartialInject.partial = partial
	journalPartialInject.mu.Unlock()
}

func injectedPartial(r JournalRecord) int {
	journalPartialInject.mu.Lock()
	defer journalPartialInject.mu.Unlock()
	if r.OpID == journalPartialInject.opID && journalPartialInject.partial > 0 {
		p := journalPartialInject.partial
		journalPartialInject.partial = 0
		return p
	}
	return 0
}

var (
	errJournalUnavailable = errors.New("journal: independent authority unavailable")
	errJournalMissing     = errors.New("journal: authority state missing (no journal chain)")
	errJournalInterrupted = errors.New("journal: append interrupted before durability")
	errJournalChain       = errors.New("journal: continuity chain verification failed")
	errJournalAuthority   = errors.New("journal: authority signature verification failed")
)

// IsUnavailable reports whether err is the unavailability sentinel.
func IsUnavailable(err error) bool { return errors.Is(err, errJournalUnavailable) }

// IsMissingState reports whether err is the missing-authority-state
// sentinel (round-3 §3: distinct from unavailability and from a verified
// empty frontier).
func IsMissingState(err error) bool { return errors.Is(err, errJournalMissing) }

// IsInterrupted reports whether err is the interrupted-append sentinel.
func IsInterrupted(err error) bool { return errors.Is(err, errJournalInterrupted) }

// IsChainFailure reports whether err is a chain-verification failure.
func IsChainFailure(err error) bool { return errors.Is(err, errJournalChain) }

// IsAuthorityFailure reports whether err is an authority-signature failure.
func IsAuthorityFailure(err error) bool { return errors.Is(err, errJournalAuthority) }

// Verify reads the journal back, verifies the digest chain AND every
// authority signature, and returns the verified frontier record (or a
// chain/authority error naming the truncation/tamper). The empty journal is
// a valid zero frontier. A parseable record is not a verified commitment
// until it survives this check.
func (j *Journal) Verify() (JournalRecord, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.verifyLocked()
}

// VerifiedRecords returns all records after full chain and authority
// verification (the receiver's read-only authority view).
func (j *Journal) VerifiedRecords() ([]JournalRecord, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.recordsLocked()
}

// Records returns a copy of all records after verification.
func (j *Journal) Records() ([]JournalRecord, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.recordsLocked()
}

// Lookup returns the commit record for opID, if present (verified).
func (j *Journal) Lookup(opID string) (JournalRecord, bool, error) {
	records, err := j.Records()
	if err != nil {
		return JournalRecord{}, false, err
	}
	for _, r := range records {
		if r.Kind == "commit" && r.OpID == opID {
			return r, true, nil
		}
	}
	return JournalRecord{}, false, nil
}

// LookupIntent returns the write-ahead intent record for opID, if present
// (verified).
func (j *Journal) LookupIntent(opID string) (JournalRecord, bool, error) {
	records, err := j.Records()
	if err != nil {
		return JournalRecord{}, false, err
	}
	for _, r := range records {
		if r.Kind == "intent" && r.OpID == opID {
			return r, true, nil
		}
	}
	return JournalRecord{}, false, nil
}

// Commits returns all commit records in order.
func (j *Journal) Commits() ([]JournalRecord, error) {
	records, err := j.Records()
	if err != nil {
		return nil, err
	}
	var out []JournalRecord
	for _, r := range records {
		if r.Kind == "commit" {
			out = append(out, r)
		}
	}
	return out, nil
}

// Intents returns all write-ahead intent records in order.
func (j *Journal) Intents() ([]JournalRecord, error) {
	records, err := j.Records()
	if err != nil {
		return nil, err
	}
	var out []JournalRecord
	for _, r := range records {
		if r.Kind == "intent" {
			out = append(out, r)
		}
	}
	return out, nil
}

// Attempts returns the independently durable count of physical native
// write attempts recorded for opID (round-3 §4: the bounded
// physical-attempt envelope is enforced from this count, so it survives
// ledger loss, crashes and recovery).
func (j *Journal) Attempts(opID string) (int64, error) {
	records, err := j.Records()
	if err != nil {
		return 0, err
	}
	var n int64
	for _, r := range records {
		if r.Kind == "attempt" && r.OpID == opID {
			n++
		}
	}
	return n, nil
}

// GoverningEpoch derives the current governing epoch from the journal's
// governing-state records: the highest recorded epoch transfer, or the
// initial epoch (1) when no transfer has been journaled.
func (j *Journal) GoverningEpoch() (int64, error) {
	records, err := j.Records()
	if err != nil {
		return 0, err
	}
	epoch := int64(1)
	for _, r := range records {
		if r.Kind == "epoch" && r.NewEpoch > epoch {
			epoch = r.NewEpoch
		}
	}
	return epoch, nil
}

// ExpectedScopes returns the distinct "tenant/turn" scopes the independent
// authority proves (committed membership and recorded terminal
// transitions). Monitoring unions these with the ledger's turn listing so
// omitted expected scopes are accounted (round-2 §6).
func (j *Journal) ExpectedScopes() ([]string, error) {
	records, err := j.Records()
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	for _, r := range records {
		switch {
		case r.Kind == "commit" && r.Transition != nil:
			seen[r.Transition.Tenant+"/"+r.Transition.Turn] = true
		case r.Kind == "terminal" && r.Terminal != nil:
			seen[r.Terminal.Tenant+"/"+r.Terminal.Turn] = true
		case r.Kind == "intent" && r.Intent != nil:
			seen[r.Intent.Tenant+"/"+r.Intent.Turn] = true
		}
	}
	out := make([]string, 0, len(seen))
	for s := range seen {
		out = append(out, s)
	}
	return out, nil
}

func (j *Journal) verifyLocked() (JournalRecord, error) {
	records, err := j.recordsLocked()
	if err != nil {
		return JournalRecord{}, err
	}
	if len(records) == 0 {
		return JournalRecord{}, nil
	}
	return records[len(records)-1], nil
}

// recordsLocked parses AND verifies every record: sequence continuity,
// prior-frontier linkage, chain digests and authority signatures. Reading
// is a verified read; a broken or tampered chain fails every consumer.
func (j *Journal) recordsLocked() ([]JournalRecord, error) {
	if j.broken {
		return nil, errJournalUnavailable
	}
	data, err := os.ReadFile(j.path)
	if err != nil {
		if os.IsNotExist(err) {
			// The authority's durable state does not exist. Distinct from
			// unavailability (an explicitly lost/reset authority) and from a
			// verified empty chain: a bound deployment treats this as
			// MISSING state (round-3 §3), never as a fresh zero frontier.
			return nil, errJournalMissing
		}
		return nil, err
	}
	truncatedTail := len(data) > 0 && data[len(data)-1] != '\n'
	lines := bytes.Split(data, []byte("\n"))
	var records []JournalRecord
	for i, line := range lines {
		if len(line) == 0 {
			continue
		}
		var r JournalRecord
		if err := json.Unmarshal(line, &r); err != nil {
			if truncatedTail && i == len(lines)-1 {
				// A trailing partial line is an interrupted append: the
				// record is not durable and the chain cannot be trusted
				// past it.
				return nil, fmt.Errorf("%w: truncated tail record (%d bytes)", errJournalChain, len(line))
			}
			return nil, fmt.Errorf("%w: unparseable record at position %d", errJournalChain, i+1)
		}
		if err := verifyRecord(records, r, j.pub, j.deployment); err != nil {
			return nil, err
		}
		records = append(records, r)
	}
	return records, nil
}

// verifyRecord checks one record's chain linkage, digest, deployment
// binding and authority signature against the verified prefix.
func verifyRecord(prev []JournalRecord, r JournalRecord, pub ed25519.PublicKey, deployment string) error {
	if r.Seq != int64(len(prev)+1) {
		return fmt.Errorf("%w: seq %d at position %d", errJournalChain, r.Seq, len(prev)+1)
	}
	if len(prev) > 0 && r.PriorFrontier != prev[len(prev)-1].Seq {
		return fmt.Errorf("%w: frontier gap before seq %d", errJournalChain, r.Seq)
	}
	if deployment != "" && r.Deployment != deployment {
		return fmt.Errorf("%w: record %d is bound to deployment %q, not %q", errJournalChain, r.Seq, r.Deployment, deployment)
	}
	want, err := chainDigest(prev, r)
	if err != nil || want != r.Chain {
		return fmt.Errorf("%w: digest mismatch at seq %d", errJournalChain, r.Seq)
	}
	sig, err := hex.DecodeString(r.AuthoritySig)
	if err != nil || !ed25519.Verify(pub, signedPayload(r), sig) {
		return fmt.Errorf("%w: at seq %d", errJournalAuthority, r.Seq)
	}
	return nil
}

func chainDigest(prev []JournalRecord, r JournalRecord) (string, error) {
	h := sha256.New()
	for _, p := range prev {
		if _, err := h.Write([]byte(p.Chain)); err != nil {
			return "", err
		}
	}
	var seq [8]byte
	binary.BigEndian.PutUint64(seq[:], uint64(r.Seq))
	if _, err := h.Write(seq[:]); err != nil {
		return "", err
	}
	body, err := json.Marshal(struct {
		Kind       string           `json:"kind"`
		OpID       string           `json:"op_id,omitempty"`
		Epoch      int64            `json:"epoch"`
		Deployment string           `json:"deployment,omitempty"`
		Logical    string           `json:"logical_digest,omitempty"`
		HeadAfter  int64            `json:"head_after,omitempty"`
		Governing  string           `json:"governing_digest,omitempty"`
		Transition *TransitionData  `json:"transition,omitempty"`
		Intent     *IntentData      `json:"intent,omitempty"`
		Terminal   *TerminalData    `json:"terminal,omitempty"`
		Init       *InitData        `json:"init,omitempty"`
		Attempt    *AttemptData     `json:"attempt,omitempty"`
		NewEpoch   int64            `json:"new_epoch,omitempty"`
		NewOwner   string           `json:"new_owner,omitempty"`
		Incident   *IncidentReceipt `json:"incident,omitempty"`
	}{r.Kind, r.OpID, r.Epoch, r.Deployment, r.LogicalDigest, r.HeadAfter, r.GoverningDigest, r.Transition, r.Intent, r.Terminal, r.Init, r.Attempt, r.NewEpoch, r.NewOwner, r.Incident})
	if err != nil {
		return "", err
	}
	if _, err := h.Write(body); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// digestHex is the shared canonical digest helper.
func digestHex(b ...[]byte) string {
	h := sha256.New()
	for _, x := range b {
		_, _ = h.Write(x)
	}
	return hex.EncodeToString(h.Sum(nil))
}
