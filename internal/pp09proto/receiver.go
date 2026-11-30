//go:build pp09proto

package pp09proto

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Receiver is the synthetic recording effect receiver. It owns a durable
// append-only effect log in its own directory, enforces the current
// owner/publication epoch and single consumption of each operation-bound
// grant, and can drop acknowledgments after durably recording an effect to
// model uncertain acceptance. No external network is involved.
type Receiver struct {
	dir   string
	path  string
	mu    sync.Mutex
	f     *os.File
	epoch int64
	drop  map[string]int // opID -> remaining ACK drops

	metrics *Metrics
}

// EffectRecord is one durable recorded effect.
type EffectRecord struct {
	Grant Grant     `json:"grant"`
	Time  time.Time `json:"time"`
	Dup   bool      `json:"duplicate_attempt"`
}

// Grant is the operation-bound effect authorization.
type Grant struct {
	OpID         string `json:"op_id"`
	Epoch        int64  `json:"epoch"`
	JournalSeq   int64  `json:"journal_seq"`
	CommitDigest string `json:"commit_digest"`
}

// NewReceiver opens (creating if needed) the receiver at dir with the
// initial epoch.
func NewReceiver(dir string, initialEpoch int64, m *Metrics) (*Receiver, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, "effects.jsonl")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	return &Receiver{dir: dir, path: path, f: f, epoch: initialEpoch, drop: map[string]int{}, metrics: m}, nil
}

// Close releases the effect log.
func (r *Receiver) Close() error { return r.f.Close() }

// Path is the effect log location.
func (r *Receiver) Path() string { return r.path }

// Epoch reports the receiver's current publication epoch.
func (r *Receiver) Epoch() int64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.epoch
}

// AdvanceEpoch moves the receiver's fence to a new epoch. It is driven by
// the journal's governing-state continuity (epoch record), never by a
// caller's assertion alone.
func (r *Receiver) AdvanceEpoch(epoch int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if epoch > r.epoch {
		r.epoch = epoch
		r.metrics.add("receiver_epoch_advances", 1)
	}
}

// DropAck arms n dropped acknowledgments for opID (the effect is still
// durably recorded).
func (r *Receiver) DropAck(opID string, n int) {
	r.mu.Lock()
	r.drop[opID] = n
	r.mu.Unlock()
}

var (
	errStaleEpoch   = errors.New("receiver: grant under stale publication epoch")
	errDuplicate    = errors.New("receiver: grant already consumed (duplicate execution refused)")
	errUnknownGrant = errors.New("receiver: unknown grant")
)

// IsStaleEpoch, IsDuplicate and IsUnknownGrant classify receiver refusals.
func IsStaleEpoch(err error) bool   { return errors.Is(err, errStaleEpoch) }
func IsDuplicate(err error) bool    { return errors.Is(err, errDuplicate) }
func IsUnknownGrant(err error) bool { return errors.Is(err, errUnknownGrant) }

// Dispatch consumes the grant exactly once. On success the effect is
// durably recorded (fsync) and acknowledged. If the ACK is armed to drop,
// the effect is still durably recorded but the caller receives
// errUncertainAck: the outcome at the receiver is known-durable while the
// acknowledgment is missing.
func (r *Receiver) Dispatch(g Grant) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if g.Epoch != r.epoch {
		r.metrics.add("receiver_stale_epoch_refusals", 1)
		return errStaleEpoch
	}
	// Single consumption: an already-recorded grant refuses a second
	// execution, recording the duplicate attempt for attribution.
	if rec, ok := r.lookupLocked(g.OpID); ok {
		r.metrics.add("receiver_duplicate_refusals", 1)
		r.appendLocked(EffectRecord{Grant: g, Time: time.Now().UTC(), Dup: true})
		_ = rec
		return errDuplicate
	}
	r.appendLocked(EffectRecord{Grant: g, Time: time.Now().UTC()})
	r.metrics.add("receiver_effects", 1)
	if r.drop[g.OpID] > 0 {
		r.drop[g.OpID]--
		r.metrics.add("receiver_dropped_acks", 1)
		return errUncertainAck
	}
	return nil
}

var errUncertainAck = errors.New("receiver: effect durably recorded, acknowledgment dropped (uncertain acceptance)")

// IsUncertainAck reports whether err is the uncertain-acceptance sentinel.
func IsUncertainAck(err error) bool { return errors.Is(err, errUncertainAck) }

// Lookup returns the durable effect record for opID, if any. This is the
// only legitimate resolution path for uncertain acceptance: no blind
// redispatch may occur before consulting it.
func (r *Receiver) Lookup(opID string) (EffectRecord, bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	rec, ok := r.lookupLocked(opID)
	return rec, ok, nil
}

// Effects returns all durable effect records.
func (r *Receiver) Effects() ([]EffectRecord, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	data, err := os.ReadFile(r.path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var out []EffectRecord
	for _, line := range splitLines(data) {
		if len(line) == 0 {
			continue
		}
		var e EffectRecord
		if err := json.Unmarshal(line, &e); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, nil
}

// EffectCount returns the number of executed (non-duplicate) effects.
func (r *Receiver) EffectCount() (int, error) {
	effects, err := r.Effects()
	if err != nil {
		return 0, err
	}
	n := 0
	for _, e := range effects {
		if !e.Dup {
			n++
		}
	}
	return n, nil
}

func (r *Receiver) lookupLocked(opID string) (EffectRecord, bool) {
	data, err := os.ReadFile(r.path)
	if err != nil {
		return EffectRecord{}, false
	}
	for _, line := range splitLines(data) {
		if len(line) == 0 {
			continue
		}
		var e EffectRecord
		if json.Unmarshal(line, &e) == nil && e.Grant.OpID == opID && !e.Dup {
			return e, true
		}
	}
	return EffectRecord{}, false
}

func (r *Receiver) appendLocked(e EffectRecord) error {
	body, err := json.Marshal(e)
	if err != nil {
		return err
	}
	if _, err := r.f.Write(append(body, '\n')); err != nil {
		return err
	}
	return r.f.Sync()
}

func splitLines(data []byte) [][]byte {
	var out [][]byte
	start := 0
	for i, b := range data {
		if b == '\n' {
			out = append(out, data[start:i])
			start = i + 1
		}
	}
	if start < len(data) {
		out = append(out, data[start:])
	}
	return out
}
