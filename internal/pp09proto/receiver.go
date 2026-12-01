//go:build pp09proto

package pp09proto

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// AuthorityView is the receiver's read-only view of the independent
// continuity authority: the verified journal records (chain and authority
// signature verified — a parseable record is not a verified commitment).
type AuthorityView interface {
	VerifiedRecords() ([]JournalRecord, error)
}

// Receiver is the synthetic recording effect receiver. It owns a durable
// append-only effect log in its own directory, enforces the current
// owner/publication epoch (reconstructed conservatively from the authority's
// governing-state records), verifies the exact operation-bound authorized
// commitment before any effect, and consumes each grant exactly once with
// durable, attributable records. Effect-log append and fsync errors are
// never ignored: no effect is acknowledged without durable recording. No
// external network is involved.
// Round-3 §§3/§5: the boundary also enforces CURRENT authority freshness —
// a grant is refused when the current verified authority frontier has
// REGRESSED below a previously authorized effect (the durable effect log
// is the independent bound), so a historical verified commitment alone is
// never current authorization for an effect.
type Receiver struct {
	dir   string
	path  string
	mu    sync.Mutex
	f     *os.File
	epoch int64
	drop  map[string]int // opID -> remaining ACK drops

	authority AuthorityView

	// maxEffectSeq is the highest journal sequence of any durably recorded
	// effect (reconstructed from the durable log on open; the independent
	// freshness bound at this boundary).
	maxEffectSeq int64

	// failAppends arms n effect-log append failures (test hook).
	failAppends int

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
// initial epoch, reconstructing the independent freshness bound (the
// highest journal sequence of any durably recorded effect) from the
// durable effect log.
func NewReceiver(dir string, initialEpoch int64, m *Metrics) (*Receiver, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, "effects.jsonl")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	r := &Receiver{dir: dir, path: path, f: f, epoch: initialEpoch, drop: map[string]int{}, metrics: m}
	r.maxEffectSeq = r.maxRecordedSeq()
	return r, nil
}

// maxRecordedSeq scans the durable effect log for the highest journal
// sequence of any executed (non-duplicate) effect — the independent
// freshness bound at this boundary. An unreadable log leaves the bound at
// the in-memory value (dispatch still fails closed on the log read).
func (r *Receiver) maxRecordedSeq() int64 {
	data, err := os.ReadFile(r.path)
	if err != nil {
		return 0
	}
	var max int64
	for _, line := range splitLines(data) {
		if len(line) == 0 {
			continue
		}
		var e EffectRecord
		if json.Unmarshal(line, &e) != nil || e.Dup {
			continue
		}
		if e.Grant.JournalSeq > max {
			max = e.Grant.JournalSeq
		}
	}
	return max
}

// SetAuthority wires the independent continuity authority used to verify
// each grant's authorized commitment and to reconstruct the epoch fence
// conservatively across restarts.
func (r *Receiver) SetAuthority(a AuthorityView) {
	r.mu.Lock()
	r.authority = a
	r.mu.Unlock()
}

// Close releases the effect log.
func (r *Receiver) Close() error { return r.f.Close() }

// Path is the effect log location.
func (r *Receiver) Path() string { return r.path }

// Epoch reports the receiver's current publication epoch.
func (r *Receiver) Epoch() int64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.currentEpochLocked()
}

// currentEpochLocked derives the fence conservatively: the maximum of the
// in-memory fence and the authority's recorded governing-state transfers.
// A restart with no in-memory state therefore reconstructs the fence from
// the authority; a reader failure keeps the in-memory fence (dispatch will
// still fail closed on commitment verification).
func (r *Receiver) currentEpochLocked() int64 {
	if r.authority != nil {
		records, err := r.authority.VerifiedRecords()
		if err == nil {
			for _, rec := range records {
				if rec.Kind == "epoch" && rec.NewEpoch > r.epoch {
					r.epoch = rec.NewEpoch
				}
			}
		}
	}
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

// FailAppends arms n effect-log append failures (durable-recording fault
// injection; the round-2 hook for charter §4 persistence-failure handling).
func (r *Receiver) FailAppends(n int) {
	r.mu.Lock()
	r.failAppends = n
	r.mu.Unlock()
}

var (
	errStaleEpoch          = errors.New("receiver: grant under stale publication epoch")
	errDuplicate           = errors.New("receiver: grant already consumed (duplicate execution refused)")
	errUnknownGrant        = errors.New("receiver: unknown grant")
	errUnverifiedCommit    = errors.New("receiver: no verified authorized commitment for grant")
	errAuthorityRegressed  = errors.New("receiver: current authority frontier regressed below a previously authorized effect")
	errEffectLogUnverifier = errors.New("receiver: effect log unreadable (uncertain observation)")
	errEffectLogAppend     = errors.New("receiver: effect-log append failed; effect not durably recorded")
)

// IsStaleEpoch, IsDuplicate, IsUnknownGrant, IsUnverifiedCommitment,
// IsAuthorityRegressed, IsEffectLogUncertain and IsEffectLogAppendFailure
// classify receiver refusals.
func IsStaleEpoch(err error) bool { return errors.Is(err, errStaleEpoch) }
func IsDuplicate(err error) bool  { return errors.Is(err, errDuplicate) }
func IsUnknownGrant(err error) bool {
	return errors.Is(err, errUnknownGrant)
}
func IsUnverifiedCommitment(err error) bool {
	return errors.Is(err, errUnverifiedCommit)
}
func IsAuthorityRegressed(err error) bool {
	return errors.Is(err, errAuthorityRegressed)
}
func IsEffectLogUncertain(err error) bool { return errors.Is(err, errEffectLogUnverifier) }
func IsEffectLogAppendFailure(err error) bool {
	return errors.Is(err, errEffectLogAppend)
}

// verifyCommitmentLocked establishes the exact operation-bound authorized
// commitment from the independent authority: the verified journal records
// must contain the commit record binding this grant's operation ID, journal
// sequence and exact commit digest. A parseable record is not a verified
// commitment; present membership coordinates prove nothing here. It
// returns the current verified frontier sequence alongside the verdict.
func (r *Receiver) verifyCommitmentLocked(g Grant) (int64, error) {
	if r.authority == nil {
		return 0, fmt.Errorf("%w: continuity authority not wired", errUnverifiedCommit)
	}
	records, err := r.authority.VerifiedRecords()
	if err != nil {
		return 0, fmt.Errorf("%w: continuity authority unreadable: %v", errUnverifiedCommit, err)
	}
	var frontier int64
	for _, rec := range records {
		if rec.Seq > frontier {
			frontier = rec.Seq
		}
		if rec.Kind != "commit" || rec.OpID != g.OpID {
			continue
		}
		if rec.Seq != g.JournalSeq || rec.LogicalDigest != g.CommitDigest {
			return frontier, fmt.Errorf("%w: commitment binding mismatch for op %s (journal seq %d, digest %s)", errUnverifiedCommit, g.OpID, rec.Seq, rec.LogicalDigest)
		}
		return frontier, nil
	}
	return frontier, fmt.Errorf("%w: no commit record for op %s", errUnverifiedCommit, g.OpID)
}

// Dispatch consumes the grant exactly once. The protected boundary checks,
// in order: the current publication epoch (the fence, conservatively
// reconstructed from the authority), single consumption (duplicate attempts
// durably recorded and refused), and the exact operation-bound authorized
// commitment from the verified journal. On success the effect is durably
// recorded (fsync) and acknowledged — an append or fsync failure returns an
// error with NO acknowledgment. If the ACK is armed to drop, the effect is
// still durably recorded but the caller receives errUncertainAck.
func (r *Receiver) Dispatch(g Grant) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if g.Epoch != r.currentEpochLocked() {
		r.metrics.add("receiver_stale_epoch_refusals", 1)
		return errStaleEpoch
	}
	// Single consumption: an already-recorded grant refuses a second
	// execution, recording the duplicate attempt for attribution. An
	// unreadable log is an uncertain observation, never "no effect".
	rec, ok, err := r.lookupVerified(g.OpID)
	if err != nil {
		return fmt.Errorf("%w: %v", errEffectLogUnverifier, err)
	}
	if ok {
		_ = rec
		dupErr := r.appendLocked(EffectRecord{Grant: g, Time: time.Now().UTC(), Dup: true})
		if dupErr != nil {
			return fmt.Errorf("%w: duplicate attempt could not be durably recorded: %v", errEffectLogAppend, dupErr)
		}
		r.metrics.add("receiver_duplicate_refusals", 1)
		return errDuplicate
	}
	// Exact operation-bound authorized commitment, then CURRENT-frontier
	// freshness (round-3 §§3/§5): the verified authority frontier may not
	// have regressed below a previously authorized effect.
	frontier, cerr := r.verifyCommitmentLocked(g)
	if cerr != nil {
		r.metrics.add("receiver_unverified_commitment_refusals", 1)
		return cerr
	}
	if frontier < r.maxEffectSeq {
		r.metrics.add("receiver_authority_regressed_refusals", 1)
		return fmt.Errorf("%w: verified frontier %d is below the highest durably authorized effect sequence %d", errAuthorityRegressed, frontier, r.maxEffectSeq)
	}
	if err := r.appendLocked(EffectRecord{Grant: g, Time: time.Now().UTC()}); err != nil {
		r.metrics.add("receiver_effect_log_append_failures", 1)
		return fmt.Errorf("%w: %v", errEffectLogAppend, err)
	}
	if g.JournalSeq > r.maxEffectSeq {
		r.maxEffectSeq = g.JournalSeq
	}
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
// redispatch may occur before consulting it. An unreadable or unparseable
// log returns an error — it is never treated as "no effect".
func (r *Receiver) Lookup(opID string) (EffectRecord, bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.lookupVerified(opID)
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

func (r *Receiver) lookupVerified(opID string) (EffectRecord, bool, error) {
	data, err := os.ReadFile(r.path)
	if err != nil {
		if os.IsNotExist(err) {
			return EffectRecord{}, false, nil
		}
		return EffectRecord{}, false, err
	}
	tailOK := len(data) == 0 || data[len(data)-1] == '\n'
	for _, line := range splitLines(data) {
		if len(line) == 0 {
			continue
		}
		var e EffectRecord
		if err := json.Unmarshal(line, &e); err != nil {
			// A truncated or corrupt tail is an uncertain observation:
			// it must refuse dependent redispatch, not imply absence.
			if !tailOK {
				return EffectRecord{}, false, fmt.Errorf("%w: truncated effect-log tail", errEffectLogUnverifier)
			}
			return EffectRecord{}, false, fmt.Errorf("%w: unparseable effect record", errEffectLogUnverifier)
		}
		if e.Grant.OpID == opID && !e.Dup {
			return e, true, nil
		}
	}
	return EffectRecord{}, false, nil
}

func (r *Receiver) appendLocked(e EffectRecord) error {
	if r.failAppends > 0 {
		r.failAppends--
		return errors.New("receiver: injected effect-log append failure")
	}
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
