//go:build pp09proto

package pp09proto

import (
	"bytes"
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
// Administrative isolation is prototype-level (separate directory and reset
// control, same host account); it is not represented as production-grade
// independent custody.
type Journal struct {
	dir    string
	path   string
	mu     sync.Mutex
	f      *os.File
	broken bool // set when an append fails mid-write (injected durability fault)

	metrics *Metrics
}

// JournalRecord is one durable continuity record.
type JournalRecord struct {
	Seq   int64  `json:"seq"`
	Kind  string `json:"kind"` // "commit" | "epoch" | "incident"
	OpID  string `json:"op_id,omitempty"`
	Epoch int64  `json:"epoch"`

	// Commitment binding.
	LogicalDigest   string `json:"logical_digest,omitempty"`
	PriorFrontier   int64  `json:"prior_frontier"`
	HeadAfter       int64  `json:"head_after,omitempty"`
	GoverningDigest string `json:"governing_digest,omitempty"`

	// Recoverable transition data (full logical commitment, not a digest).
	Transition *TransitionData `json:"transition,omitempty"`

	// Epoch transfers.
	NewEpoch int64  `json:"new_epoch,omitempty"`
	NewOwner string `json:"new_owner,omitempty"`

	// Incident receipts.
	Incident *IncidentReceipt `json:"incident,omitempty"`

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

// NewJournal opens (creating if needed) the journal at dir.
func NewJournal(dir string, m *Metrics) (*Journal, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, "journal.jsonl")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	j := &Journal{dir: dir, path: path, f: f, metrics: m}
	return j, nil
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

// Append writes one record durably (fsync) with its chain digest.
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
	if r.Chain, err = chainDigest(records, r); err != nil {
		return r, err
	}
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
	errJournalInterrupted = errors.New("journal: append interrupted before durability")
	errJournalChain       = errors.New("journal: continuity chain verification failed")
)

// IsUnavailable reports whether err is the unavailability sentinel.
func IsUnavailable(err error) bool { return errors.Is(err, errJournalUnavailable) }

// IsInterrupted reports whether err is the interrupted-append sentinel.
func IsInterrupted(err error) bool { return errors.Is(err, errJournalInterrupted) }

// Verify reads the journal back, verifies the digest chain, and returns the
// verified frontier record (or a chain error naming the truncation/tamper).
// The empty journal is a valid zero frontier.
func (j *Journal) Verify() (JournalRecord, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	records, err := j.recordsLocked()
	if err != nil {
		return JournalRecord{}, err
	}
	var prev JournalRecord
	for i, r := range records {
		if r.Seq != int64(i+1) {
			return JournalRecord{}, fmt.Errorf("%w: seq %d at position %d", errJournalChain, r.Seq, i+1)
		}
		if i > 0 && r.PriorFrontier != prev.Seq {
			return JournalRecord{}, fmt.Errorf("%w: frontier gap before seq %d", errJournalChain, r.Seq)
		}
		want, err := chainDigest(records[:i], r)
		if err != nil || want != r.Chain {
			return JournalRecord{}, fmt.Errorf("%w: digest mismatch at seq %d", errJournalChain, r.Seq)
		}
		prev = r
	}
	return prev, nil
}

// Records returns a copy of all verified records.
func (j *Journal) Records() ([]JournalRecord, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.recordsLocked()
}

// Lookup returns the commit record for opID, if present.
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

func (j *Journal) recordsLocked() ([]JournalRecord, error) {
	if j.broken {
		return nil, errJournalUnavailable
	}
	data, err := os.ReadFile(j.path)
	if err != nil {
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
		records = append(records, r)
	}
	return records, nil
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
		Logical    string           `json:"logical_digest,omitempty"`
		HeadAfter  int64            `json:"head_after,omitempty"`
		Governing  string           `json:"governing_digest,omitempty"`
		Transition *TransitionData  `json:"transition,omitempty"`
		NewEpoch   int64            `json:"new_epoch,omitempty"`
		NewOwner   string           `json:"new_owner,omitempty"`
		Incident   *IncidentReceipt `json:"incident,omitempty"`
	}{r.Kind, r.OpID, r.Epoch, r.LogicalDigest, r.HeadAfter, r.GoverningDigest, r.Transition, r.NewEpoch, r.NewOwner, r.Incident})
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
