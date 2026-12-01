//go:build pp09proto

package pp09proto

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Zutfen-LLC/charter/internal/evidence/s3transport"
)

// Service executes the decision-scoped admission and effect protocol
// against the real ledger, native authority, journal and receiver. It holds
// no authoritative state in memory: every crash point leaves only durable
// state, and a fresh Service instance recovers from that state alone.
type Service struct {
	Ledger   *Ledger
	Native   *Native
	Journal  Continuity
	Receiver *Receiver
	Metrics  *Metrics

	// Integrity is the decision-scoped effect-boundary gate (round-2 §2/§5):
	// every dispatch verifies the operation's dependency closure before the
	// grant is issued. It defaults to an internal reconciler over the same
	// authorities with the journal wired as the independent continuity
	// authority; labs replace it with their monitor-wired reconciler.
	Integrity *Reconciler

	// ContainmentCheck optionally fences dispatch by incident scope (the
	// monitoring containment boundary, round-2 §6).
	ContainmentCheck func(tenant, turn string) bool

	// crashAt names protocol points armed for interruption; when reached,
	// the protocol returns errCrash immediately, leaving durable state.
	crashAt map[string]bool
}

// NewService assembles a protocol service over the given authorities.
func NewService(l *Ledger, n *Native, j Continuity, r *Receiver, m *Metrics) *Service {
	rec := NewReconciler(l, n, m)
	rec.SetContinuity(j)
	return &Service{Ledger: l, Native: n, Journal: j, Receiver: r, Metrics: m, Integrity: rec, crashAt: map[string]bool{}}
}

// ArmCrash arms interruption at a protocol point ("after_reserve",
// "after_intent", "after_stage", "after_readback", "after_commit",
// "after_journal", "after_grant", "before_journal").
func (s *Service) ArmCrash(point string) { s.crashAt[point] = true }

// DisarmCrash clears an armed point.
func (s *Service) DisarmCrash(point string) { delete(s.crashAt, point) }

var errCrash = errors.New("pp09proto: simulated interruption at armed protocol point")

// IsCrash reports whether err is the interruption sentinel.
func IsCrash(err error) bool { return errors.Is(err, errCrash) }

// AdmitRequest is a full request binding.
type AdmitRequest struct {
	RequestID string
	Tenant    string
	Turn      string
	Slot      string
	Subject   string
	Payload   []byte
	Refs      []PlannedRef
}

// AdmitResult reports the protocol outcome and durable identities.
type AdmitResult struct {
	Reservation *ReservationRow
	Admission   *AdmissionRow
	VersionID   string
	JournalSeq  int64
	Effect      string // "delivered", "uncertain", "none"
}

func (s *Service) crash(point string) error {
	if s.crashAt[point] {
		delete(s.crashAt, point)
		return errCrash
	}
	return nil
}

func newUUID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("pp09proto: entropy failure: " + err.Error())
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func requestDigest(req AdmitRequest) string {
	payload, _ := json.Marshal(struct {
		RequestID string       `json:"request_id"`
		Tenant    string       `json:"tenant"`
		Turn      string       `json:"turn"`
		Slot      string       `json:"slot"`
		Subject   string       `json:"subject"`
		Payload   string       `json:"payload_sha256"`
		Refs      []PlannedRef `json:"refs"`
	}{req.RequestID, req.Tenant, req.Turn, req.Slot, req.Subject, hex.EncodeToString(sha256Sum(req.Payload)), req.Refs})
	return digestHex(payload)
}

// ErrStaleAuthority is returned when the ledger is behind the independent
// journal frontier (jointly restored stale copy): no dependent operation
// may proceed until recovery reconciles the missing expected membership.
var ErrStaleAuthority = errors.New("pp09proto: stale authority: ledger behind the independent frontier; recovery required")

// InitializeContinuity performs the EXPLICITLY AUTHORIZED fresh
// initialization (round-3 §3): the journal must be a fresh empty authority,
// a genesis record binding the authority identity to the deployment is
// appended and verified by readback, and the deployment's continuity
// binding (authority identity + genesis frontier) is written durably in the
// ledger. Initialization is once-only; a bound deployment never
// auto-bootstraps from recreated or foreign authority state.
func (s *Service) InitializeContinuity(ctx context.Context) error {
	binding, err := s.Ledger.ContinuityBinding(ctx)
	if err != nil {
		return err
	}
	if binding.Bound {
		return errors.New("pp09proto: deployment already bound to a continuity authority (initialization is once-only)")
	}
	records, err := s.Journal.Records()
	if err != nil {
		return fmt.Errorf("pp09proto: authority state unestablishable at initialization: %w", err)
	}
	if len(records) != 0 {
		return errors.New("pp09proto: cannot initialize over a non-empty authority chain (fresh initialization requires an empty journal)")
	}
	if dep := s.Journal.Deployment(); dep != "" && dep != s.Ledger.Deployment() {
		return fmt.Errorf("pp09proto: authority serves deployment %q, not %q", dep, s.Ledger.Deployment())
	}
	rec, err := s.Journal.Append(JournalRecord{
		Kind: "init",
		Init: &InitData{Deployment: s.Ledger.Deployment(), AuthorityPub: s.Journal.AuthorityPubHex()},
	})
	if err != nil {
		return fmt.Errorf("pp09proto: genesis record append failed: %w", err)
	}
	frontier, err := s.Journal.Verify()
	if err != nil {
		return fmt.Errorf("pp09proto: genesis readback verification failed: %w", err)
	}
	if frontier.Seq != rec.Seq || frontier.Kind != "init" {
		return errors.New("pp09proto: genesis readback did not confirm the initialization record")
	}
	if err := s.Ledger.BindContinuity(ctx, s.Journal.AuthorityPubHex(), rec.Seq, rec.Chain); err != nil {
		return err
	}
	s.Metrics.add("continuity_initializations", 1)
	return nil
}

// continuityGate refuses new effect-enabling work unless the deployment's
// independent continuity is CURRENT and the ordinary domain's committed
// state agrees exactly with the independently committed state (round-3
// §§2–4). The ledger being AHEAD of the journal (committed but not yet
// journaled) remains the normal crash window and passes; the journal being
// behind the acknowledged frontier is a stale prefix and refuses;
// unaccounted pending intents (round-3 §4) refuse until recovery
// reconciles them.
func (s *Service) continuityGate(ctx context.Context) error {
	refusals, err := continuityRefusals(ctx, s.Ledger, s.Journal)
	if err != nil {
		return fmt.Errorf("pp09proto: continuity unestablishable: %w", err)
	}
	for _, r := range refusals {
		if s.Metrics != nil {
			s.Metrics.add("continuity_gate_refusals", 1)
		}
		// The missing-membership class keeps its historical sentinel.
		if strings.Contains(r, "missing expected membership") {
			return fmt.Errorf("%w: %s", ErrStaleAuthority, r)
		}
		return fmt.Errorf("%w: %s", ErrContinuityNotCurrent, r)
	}
	return nil
}

// Admit executes the full protocol: reserve, stage, exact-version readback
// verification, owner-fenced logical commit, independently durable journal
// commitment with verified readback, then fenced dispatch.
func (s *Service) Admit(ctx context.Context, req AdmitRequest) (*AdmitResult, error) {
	start := time.Now()
	s.Metrics.add("admit_attempts", 1)
	if err := s.continuityGate(ctx); err != nil {
		return nil, err
	}
	res, err := s.reserve(ctx, req)
	if err != nil {
		return nil, err
	}
	switch res.Status {
	case resDelivered, resCommitted:
		// Stable retry: resolve from durable records, never re-stage.
		return s.resolveExisting(ctx, res)
	case resRefused:
		return nil, errors.New("pp09proto: request previously refused (stable identity)")
	}
	var staged *stagedAdmission
	if res.Status == resStaged && res.StagedVersion != "" {
		// Resume an interrupted-after-stage reservation by stable
		// identity: verify the existing staged version, then commit.
		staged, err = s.resumeStaged(ctx, res)
	} else {
		if err := s.crash("after_reserve"); err != nil {
			return nil, err
		}
		staged, err = s.stage(ctx, res, req)
	}
	if err != nil {
		return nil, err
	}
	return s.completeAdmission(ctx, res, staged, start)
}

// completeAdmission: readback verification, owner-fenced logical commit,
// journal commitment with verified readback, fenced dispatch.
func (s *Service) completeAdmission(ctx context.Context, res *ReservationRow, staged *stagedAdmission, start time.Time) (*AdmitResult, error) {
	if err := s.crash("after_stage"); err != nil {
		return nil, err
	}
	if err := s.verifyStaged(ctx, res, staged); err != nil {
		// Independent native veto: no logical commit, no journal, no effect.
		s.Metrics.add("native_vetoes", 1)
		_ = s.Ledger.UpdateReservationStatus(ctx, res.OpID, resRefused)
		return nil, fmt.Errorf("pp09proto: native evidence veto: %w", err)
	}
	if err := s.crash("after_readback"); err != nil {
		return nil, err
	}
	if err := s.commit(ctx, res, staged); err != nil {
		return nil, err
	}
	if err := s.crash("after_commit"); err != nil {
		return nil, err
	}
	rec, err := s.journalCommit(ctx, res, staged)
	if err != nil {
		return nil, err
	}
	if err := s.crash("after_journal"); err != nil {
		return nil, err
	}
	effect, err := s.dispatch(ctx, res, rec)
	if err != nil {
		return nil, err
	}
	if err := s.crash("after_dispatch_ack"); err != nil {
		return nil, err
	}
	s.Metrics.observe("admit_full_ms", time.Since(start))
	return &AdmitResult{Reservation: res, Admission: staged.admission, VersionID: staged.versionID, JournalSeq: rec.Seq, Effect: effect}, nil
}

// resumeStaged reconstructs the staged admission from durable state: the
// native marker is re-read and re-verified against the reservation before
// the commit proceeds. No new identity is acquired.
func (s *Service) resumeStaged(ctx context.Context, res *ReservationRow) (*stagedAdmission, error) {
	key := Key(s.Ledger.Deployment(), res.Tenant, res.Turn, res.Slot)
	version, err := s.Native.rt.Read(ctx, key, res.StagedVersion)
	if err != nil {
		// The staged write is gone or unreadable: refuse the operation and
		// charge the unresolved physical write.
		_ = s.Ledger.UpdateReservationStatus(ctx, res.OpID, resRefused)
		return nil, fmt.Errorf("pp09proto: staged version unreadable on resume: %w", err)
	}
	if _, err := s.Native.signer.verifyMarker(version.Data, s.Ledger.Deployment(), res.Tenant, res.Turn, res.Slot, res.OpID, res.ExpectedHead+1, predecessorDigest(res), res.PayloadDigest); err != nil {
		_ = s.Ledger.UpdateReservationStatus(ctx, res.OpID, resRefused)
		return nil, fmt.Errorf("pp09proto: staged marker binding failed on resume: %w", err)
	}
	refs := make([]RefRow, 0, len(res.Refs))
	for _, r := range res.Refs {
		refs = append(refs, RefRow{Tenant: res.Tenant, Turn: res.Turn, Slot: res.Slot, Key: r.Key, VersionID: r.VersionID})
	}
	admission := &AdmissionRow{
		Tenant:        res.Tenant,
		Turn:          res.Turn,
		Slot:          res.Slot,
		OpID:          res.OpID,
		RequestID:     res.RequestID,
		RequestDigest: res.RequestDigest,
		SubjectDigest: res.SubjectDigest,
		Key:           key,
		VersionID:     res.StagedVersion,
		PayloadDigest: res.PayloadDigest,
		Sequence:      res.ExpectedHead + 1,
		ExpectedHead:  res.ExpectedHead,
		Epoch:         res.Epoch,
		Bytes:         res.Bytes,
	}
	staged := &stagedAdmission{versionID: res.StagedVersion, key: key, markerBody: version.Data, admission: admission, refs: refs}
	return staged, nil
}

type stagedAdmission struct {
	versionID  string
	key        string
	markerBody []byte
	admission  *AdmissionRow
	refs       []RefRow
}

func (s *Service) reserve(ctx context.Context, req AdmitRequest) (*ReservationRow, error) {
	opID := newUUID()
	digest := requestDigest(req)
	row := ReservationRow{
		OpID:          opID,
		RequestID:     req.RequestID,
		RequestDigest: digest,
		Tenant:        req.Tenant,
		Turn:          req.Turn,
		Slot:          req.Slot,
		SubjectDigest: digestHex([]byte(req.Subject)),
		PayloadDigest: hex.EncodeToString(sha256Sum(req.Payload)),
		Bytes:         int64(len(req.Payload)),
		Refs:          req.Refs,
	}
	return s.Ledger.Reserve(ctx, row)
}

// stage writes the signed marker through the production transport's
// conditional create (bucket-default retention for protocol admissions).
// Round-2 §3: an independently durable write-ahead INTENT (verified by
// readback) must exist BEFORE the native write; zero native staging occurs
// while the intent barrier is unavailable or unverified.
// Round-3 §4: the bounded physical-attempt envelope is enforced from the
// independently durable attempt count — each physical write attempt at the
// intent's exact coordinate is journaled BEFORE the write, and staging
// refuses once the count reaches the intent's MaxPhysicalWrites bound
// (the bound holds across crashes, retries and ledger loss because the
// count lives in the authority domain).
func (s *Service) stage(ctx context.Context, res *ReservationRow, req AdmitRequest) (*stagedAdmission, error) {
	key := Key(s.Ledger.Deployment(), res.Tenant, res.Turn, res.Slot)
	head, _, err := s.Ledger.TurnHead(ctx, res.Tenant, res.Turn)
	if err != nil {
		return nil, err
	}
	intent, err := s.writeIntent(ctx, res, key, head)
	if err != nil {
		return nil, err
	}
	if err := s.crash("after_intent"); err != nil {
		return nil, err
	}
	if err := s.recordWriteAttempt(ctx, res, key, intent); err != nil {
		return nil, err
	}
	pred := digestHex([]byte(fmt.Sprintf("%s:%s:%s:%d", res.Tenant, res.Turn, "head", head)))
	m := marker{
		Deployment:  s.Ledger.Deployment(),
		Tenant:      res.Tenant,
		Turn:        res.Turn,
		Slot:        res.Slot,
		OpID:        res.OpID,
		RequestID:   res.RequestID,
		Predecessor: pred,
		Sequence:    head + 1,
	}
	body := s.Native.signer.signMarker(m, req.Payload)
	start := time.Now()
	versionID, err := s.Native.rt.Create(ctx, key, body, time.Now().Add(24*time.Hour))
	s.Metrics.observe("native_stage_ms", time.Since(start))
	if err != nil {
		var ambiguous *s3transport.AmbiguousError
		if errors.As(err, &ambiguous) {
			// Conservative lost-ACK resolution: the complete
			// exact-coordinate observation decides; never assume.
			return s.resolveLostACK(ctx, res, req, key, body, m, intent)
		}
		return nil, fmt.Errorf("pp09proto: staging refused: %w", err)
	}
	return s.stagedFrom(ctx, res, req, key, body, m, versionID)
}

// recordWriteAttempt durably accounts one physical native write attempt at
// the intent's exact coordinate BEFORE the write, refusing once the
// independently recorded attempt count reaches the intent's bounded
// envelope (round-3 §4).
func (s *Service) recordWriteAttempt(ctx context.Context, res *ReservationRow, key string, intent *IntentData) error {
	attempts, err := s.Journal.Attempts(res.OpID)
	if err != nil {
		return fmt.Errorf("pp09proto: physical-attempt envelope unestablishable, staging refused: %w", err)
	}
	if attempts >= intent.MaxPhysicalWrites {
		s.Metrics.add("physical_attempt_envelope_refusals", 1)
		return fmt.Errorf("pp09proto: bounded physical-attempt envelope exhausted for op %s (independently recorded attempts %d, bound %d); refusing further physical writes at %s", res.OpID, attempts, intent.MaxPhysicalWrites, key)
	}
	if _, err := s.Journal.Append(JournalRecord{Kind: "attempt", OpID: res.OpID, Epoch: res.Epoch, Attempt: &AttemptData{Key: key, Attempt: attempts + 1}}); err != nil {
		if IsInterrupted(err) {
			return err
		}
		return fmt.Errorf("pp09proto: physical write attempt could not be durably recorded, staging refused: %w", err)
	}
	s.Metrics.add("physical_write_attempts_recorded", 1)
	return nil
}

// writeIntent establishes the independently durable write-ahead intent
// barrier: the exact intent (operation and request binding, both reserved
// identity axes, exact intended coordinates, expected head, epoch, payload
// digest, byte size, planned references and the bounded possible physical
// writes) is appended to the journal and verified by readback BEFORE any
// native staging write. The barrier is idempotent by stable operation
// identity; a binding mismatch for the same identity refuses (round-3 §4:
// EXACT agreement — both identity axes, expected head, epoch and the
// reference set — not a subset).
func (s *Service) writeIntent(ctx context.Context, res *ReservationRow, key string, head int64) (*IntentData, error) {
	if rec, ok, err := s.Journal.LookupIntent(res.OpID); err != nil {
		return nil, fmt.Errorf("pp09proto: intent barrier unverified, staging refused: %w", err)
	} else if ok {
		if intentAgrees(rec.Intent, res) && rec.Intent.Key == key {
			s.Metrics.add("intent_barrier_idempotent_hits", 1)
			return rec.Intent, nil
		}
		return nil, errors.New("pp09proto: intent binding mismatch for stable operation identity; refusing")
	}
	intent := &IntentData{
		Tenant: res.Tenant, Turn: res.Turn, Slot: res.Slot, OpID: res.OpID,
		RequestID: res.RequestID, RequestDigest: res.RequestDigest, SubjectDigest: res.SubjectDigest,
		Key: key, ExpectedHead: head, Epoch: res.Epoch,
		PayloadDigest: res.PayloadDigest, Bytes: res.Bytes, Refs: res.Refs,
		MaxPhysicalWrites: 2, // one conditional create + at most one lost-ACK retry
	}
	rec, err := s.Journal.Append(JournalRecord{Kind: "intent", OpID: res.OpID, Epoch: res.Epoch, Intent: intent})
	if err != nil {
		if IsInterrupted(err) {
			s.Metrics.add("journal_interrupted_at_protocol", 1)
			return nil, err
		}
		return nil, fmt.Errorf("pp09proto: intent barrier unavailable, staging refused: %w", err)
	}
	s.Metrics.add("intent_barriers_written", 1)
	// Verified independent acknowledgment BEFORE native staging, and the
	// deployment's acknowledged frontier advances with it (round-3 §3).
	frontier, err := s.Journal.Verify()
	if err != nil {
		return nil, fmt.Errorf("pp09proto: intent barrier unverified, staging refused: %w", err)
	}
	if frontier.Seq != rec.Seq || frontier.Kind != "intent" || frontier.OpID != rec.OpID {
		return nil, errors.New("pp09proto: intent barrier readback did not confirm the intent record")
	}
	if err := advanceFrontierBound(ctx, s.Ledger, s.Journal, rec); err != nil {
		return nil, fmt.Errorf("pp09proto: acknowledged frontier could not advance: %w", err)
	}
	return intent, nil
}

// resolveLostACK reconciles an ambiguous conditional create through the
// independently complete exact-coordinate observation: the scoped listing
// of the exact key plus exact-version readback. The bounded retry (round-3
// §4) records its physical write attempt before writing and refuses when
// the intent's envelope is exhausted.
func (s *Service) resolveLostACK(ctx context.Context, res *ReservationRow, req AdmitRequest, key string, body []byte, m marker, intent *IntentData) (*stagedAdmission, error) {
	s.Metrics.add("native_lost_ack_resolutions", 1)
	refs, err := s.Native.rt.Versions(ctx, key)
	if err != nil {
		// One bounded retry: the read-only observation is safe to repeat,
		// and a transient failure on the first attempt after a backend
		// restart does not establish the coordinate's state.
		time.Sleep(200 * time.Millisecond)
		refs, err = s.Native.rt.Versions(ctx, key)
	}
	if err != nil {
		_ = s.Ledger.UpdateReservationStatus(ctx, res.OpID, resAmbiguous)
		return nil, fmt.Errorf("pp09proto: lost-ACK reconciliation failed: %w", err)
	}
	if len(refs) == 0 {
		// Not written: a single retry of the same write is the bounded
		// resolution; a second ambiguity leaves the reservation ambiguous.
		if err := s.recordWriteAttempt(ctx, res, key, intent); err != nil {
			_ = s.Ledger.UpdateReservationStatus(ctx, res.OpID, resAmbiguous)
			return nil, err
		}
		versionID, err := s.Native.rt.Create(ctx, key, body, time.Now().Add(24*time.Hour))
		if err != nil {
			_ = s.Ledger.UpdateReservationStatus(ctx, res.OpID, resAmbiguous)
			return nil, fmt.Errorf("pp09proto: staging retry refused: %w", err)
		}
		return s.stagedFrom(ctx, res, req, key, body, m, versionID)
	}
	if len(refs) == 1 && !refs[0].DeleteMarker {
		version, err := s.Native.rt.Read(ctx, key, refs[0].VersionID)
		if err == nil && s.markerMatches(version.Data, body) {
			return s.stagedFrom(ctx, res, req, key, body, m, refs[0].VersionID)
		}
	}
	// An unexpected foreign version at our exact coordinate is an
	// unresolved conflict: refuse and quarantine the coordinate.
	_ = s.Ledger.UpdateReservationStatus(ctx, res.OpID, resRefused)
	s.Metrics.add("native_foreign_coordinate_conflicts", 1)
	return nil, errors.New("pp09proto: foreign version at exact admission coordinate; refusing and quarantining")
}

func (s *Service) markerMatches(a, b []byte) bool { return string(a) == string(b) }

func (s *Service) stagedFrom(ctx context.Context, res *ReservationRow, req AdmitRequest, key string, body []byte, m marker, versionID string) (*stagedAdmission, error) {
	if err := s.Ledger.SetStaged(ctx, res.OpID, versionID, resStaged); err != nil {
		return nil, err
	}
	refs := make([]RefRow, 0, len(req.Refs))
	for _, r := range req.Refs {
		refs = append(refs, RefRow{Tenant: res.Tenant, Turn: res.Turn, Slot: res.Slot, Key: r.Key, VersionID: r.VersionID})
	}
	admission := &AdmissionRow{
		Tenant:        res.Tenant,
		Turn:          res.Turn,
		Slot:          res.Slot,
		OpID:          res.OpID,
		RequestID:     res.RequestID,
		RequestDigest: res.RequestDigest,
		SubjectDigest: res.SubjectDigest,
		Key:           key,
		VersionID:     versionID,
		PayloadDigest: res.PayloadDigest,
		Sequence:      res.ExpectedHead + 1,
		ExpectedHead:  res.ExpectedHead,
		Epoch:         res.Epoch,
		Bytes:         res.Bytes,
	}
	return &stagedAdmission{versionID: versionID, key: key, markerBody: body, admission: admission, refs: refs}, nil
}

// verifyStaged performs the exact-version readback: actual native version
// identity, bytes, digest, signed coordinates, retention mode and floor,
// and predecessor binding.
func (s *Service) verifyStaged(ctx context.Context, res *ReservationRow, staged *stagedAdmission) error {
	start := time.Now()
	version, err := s.Native.rt.Read(ctx, staged.key, staged.versionID)
	s.Metrics.observe("native_readback_ms", time.Since(start))
	if err != nil {
		return fmt.Errorf("exact-version readback: %w", err)
	}
	if version.ID != staged.versionID {
		return errors.New("readback version identity mismatch")
	}
	if !s.markerMatches(version.Data, staged.markerBody) {
		return errors.New("readback bytes differ from staged marker")
	}
	if _, err := s.Native.signer.verifyMarker(version.Data, s.Ledger.Deployment(), res.Tenant, res.Turn, res.Slot, res.OpID, res.ExpectedHead+1, predecessorDigest(res), res.PayloadDigest); err != nil {
		return fmt.Errorf("marker verification: %w", err)
	}
	if version.Mode != "COMPLIANCE" {
		return errors.New("readback retention mode is not COMPLIANCE")
	}
	if !version.Until.After(time.Now()) {
		return errors.New("readback retention already expired")
	}
	return nil
}

func predecessorDigest(res *ReservationRow) string {
	return digestHex([]byte(fmt.Sprintf("%s:%s:%s:%d", res.Tenant, res.Turn, "head", res.ExpectedHead)))
}

func (s *Service) commit(ctx context.Context, res *ReservationRow, staged *stagedAdmission) error {
	start := time.Now()
	err := s.Ledger.CommitAdmission(ctx, *staged.admission, staged.refs)
	s.Metrics.observe("ledger_commit_ms", time.Since(start))
	return err
}

// journalCommit appends the effect-enabling commitment with recoverable
// transition data and verifies it by readback before any effect.
func (s *Service) journalCommit(ctx context.Context, res *ReservationRow, staged *stagedAdmission) (JournalRecord, error) {
	if err := s.crash("before_journal"); err != nil {
		return JournalRecord{}, err
	}
	gov, err := s.Ledger.GoverningDigest(ctx)
	if err != nil {
		return JournalRecord{}, err
	}
	td := &TransitionData{
		Tenant:        res.Tenant,
		Turn:          res.Turn,
		Slot:          res.Slot,
		OpID:          res.OpID,
		RequestID:     res.RequestID,
		RequestDigest: res.RequestDigest,
		SubjectDigest: res.SubjectDigest,
		Key:           staged.key,
		VersionID:     staged.versionID,
		PayloadDigest: res.PayloadDigest,
		Sequence:      staged.admission.Sequence,
		Bytes:         res.Bytes,
		Refs:          refsPlanned(staged.refs),
	}
	logical, _ := json.Marshal(td)
	rec := JournalRecord{
		Kind:            "commit",
		OpID:            res.OpID,
		Epoch:           res.Epoch,
		LogicalDigest:   digestHex(logical),
		HeadAfter:       staged.admission.Sequence,
		GoverningDigest: gov,
		Transition:      td,
	}
	rec, err = s.Journal.Append(rec)
	if err != nil {
		if IsInterrupted(err) {
			s.Metrics.add("journal_interrupted_at_protocol", 1)
			return JournalRecord{}, err
		}
		// Unavailability or chain failure: no effect may be authorized; the
		// logical commit stands but the effect barrier is unsatisfied.
		return JournalRecord{}, fmt.Errorf("pp09proto: independent durability unavailable, effect blocked: %w", err)
	}
	// Verified acknowledgment: read the journal back and confirm the record,
	// then advance the deployment's acknowledged frontier (round-3 §3) —
	// the append is not complete until the bound frontier acknowledges it.
	frontier, err := s.Journal.Verify()
	if err != nil {
		return JournalRecord{}, fmt.Errorf("pp09proto: journal readback verification failed: %w", err)
	}
	if frontier.Seq != rec.Seq || frontier.OpID != rec.OpID {
		return JournalRecord{}, errors.New("pp09proto: journal readback did not confirm the appended record")
	}
	if err := advanceFrontierBound(ctx, s.Ledger, s.Journal, rec); err != nil {
		return JournalRecord{}, fmt.Errorf("pp09proto: acknowledged frontier could not advance after the commitment: %w", err)
	}
	return rec, nil
}

// journalFromLedger reconstructs and durably appends the effect-enabling
// journal record from the authoritative committed ledger row (recovery of
// an interrupted append). The record is derived from the durable
// membership row and reference index, never from a caller's claim; the
// verified readback still gates any effect.
func (s *Service) journalFromLedger(ctx context.Context, res *ReservationRow) (JournalRecord, error) {
	adm, err := s.Ledger.Admission(ctx, res.Tenant, res.Turn, res.Slot)
	if err != nil {
		return JournalRecord{}, err
	}
	if adm == nil {
		return JournalRecord{}, errors.New("pp09proto: no committed membership to journal")
	}
	if adm.OpID != res.OpID {
		return JournalRecord{}, errors.New("pp09proto: membership operation identity mismatch")
	}
	refRows, err := s.Ledger.Refs(ctx, res.Tenant)
	if err != nil {
		return JournalRecord{}, err
	}
	refs := []PlannedRef{}
	for _, r := range refRows {
		if r.Turn == res.Turn && r.Slot == res.Slot {
			refs = append(refs, PlannedRef{Key: r.Key, VersionID: r.VersionID})
		}
	}
	gov, err := s.Ledger.GoverningDigest(ctx)
	if err != nil {
		return JournalRecord{}, err
	}
	td := &TransitionData{
		Tenant: res.Tenant, Turn: res.Turn, Slot: res.Slot, OpID: res.OpID,
		RequestID: res.RequestID, RequestDigest: res.RequestDigest, SubjectDigest: res.SubjectDigest,
		Key: adm.Key, VersionID: adm.VersionID, PayloadDigest: res.PayloadDigest,
		Sequence: adm.Sequence, Bytes: res.Bytes, Refs: refs, Fixture: false,
	}
	logical, _ := json.Marshal(td)
	rec, err := s.Journal.Append(JournalRecord{
		Kind: "commit", OpID: res.OpID, Epoch: res.Epoch,
		LogicalDigest: digestHex(logical), HeadAfter: adm.Sequence,
		GoverningDigest: gov, Transition: td,
	})
	if err != nil {
		return JournalRecord{}, err
	}
	frontier, err := s.Journal.Verify()
	if err != nil {
		return JournalRecord{}, err
	}
	if frontier.Seq != rec.Seq {
		return JournalRecord{}, errors.New("pp09proto: journal readback did not confirm the recovered record")
	}
	if err := advanceFrontierBound(ctx, s.Ledger, s.Journal, rec); err != nil {
		return JournalRecord{}, fmt.Errorf("pp09proto: acknowledged frontier could not advance after the recovered record: %w", err)
	}
	return rec, nil
}

// dispatch grants and consumes the fenced effect exactly once. The grant
// carries the CURRENT owner/publication epoch (verified by both the ledger
// and the receiver fence), while the journal record binds the epoch at
// commit time. Round-2 §2/§5/§6: the effect boundary verifies the
// operation's dependency closure (decision-scoped integrity) and observes
// applicable incident containment BEFORE the grant is issued — dependent
// effects refuse while required evidence cannot be established.
// Round-3 §§3/§5: independently established CURRENT frontier freshness is
// required before any effect is authorized — a historical verified
// commitment is not, by itself, current authorization for an effect.
func (s *Service) dispatch(ctx context.Context, res *ReservationRow, rec JournalRecord) (string, error) {
	epoch, _, err := s.Ledger.CurrentEpoch(ctx)
	if err != nil {
		return "", err
	}
	assessment, err := assessContinuity(ctx, s.Ledger, s.Journal)
	if err != nil {
		return "", fmt.Errorf("pp09proto: dispatch refused: continuity unestablishable: %w", err)
	}
	if assessment.State != ContinuityCurrent {
		s.Metrics.add("dispatch_frontier_refusals", 1)
		return "", fmt.Errorf("%w: dispatch refused: independent continuity %s: %s", ErrContinuityNotCurrent, assessment.State, assessment.Detail)
	}
	if s.ContainmentCheck != nil && s.ContainmentCheck(res.Tenant, res.Turn) {
		s.Metrics.add("dispatch_containment_refusals", 1)
		return "", fmt.Errorf("pp09proto: dispatch refused: scope %s/%s is under incident containment", res.Tenant, res.Turn)
	}
	if s.Integrity != nil {
		integrity, ierr := s.Integrity.DecisionScopedIntegrity(ctx, res.Tenant, res.Turn)
		if ierr != nil {
			return "", ierr
		}
		if !integrity.Allowed {
			s.Metrics.add("dispatch_integrity_refusals", 1)
			return "", fmt.Errorf("pp09proto: dispatch refused at the effect boundary: %s", strings.Join(integrity.Refusals, "; "))
		}
	}
	grant := Grant{OpID: res.OpID, Epoch: epoch, JournalSeq: rec.Seq, CommitDigest: rec.LogicalDigest}
	if err := s.Ledger.UpsertObligation(ctx, res.OpID, rec.Seq, rec.LogicalDigest, obPending); err != nil {
		return "", err
	}
	if err := s.crash("after_grant"); err != nil {
		return "", err
	}
	err = s.Receiver.Dispatch(grant)
	switch {
	case err == nil:
		if err := s.Ledger.SetObligationState(ctx, res.OpID, obDelivered); err != nil {
			return "", err
		}
		if err := s.Ledger.UpdateReservationStatus(ctx, res.OpID, resDelivered); err != nil {
			return "", err
		}
		return "delivered", nil
	case IsUncertainAck(err):
		// Uncertain acceptance: a durable recovery obligation, never
		// permission to resend. Resolution consults the durable receiver
		// log; the effect is already durably recorded there.
		if err := s.Ledger.SetObligationState(ctx, res.OpID, obUncertain); err != nil {
			return "", err
		}
		s.Metrics.add("receiver_uncertain_acceptances", 1)
		return "uncertain", nil
	case IsStaleEpoch(err):
		if err := s.Ledger.SetObligationState(ctx, res.OpID, obPending); err != nil {
			return "", err
		}
		s.Metrics.add("receiver_stale_epoch_at_dispatch", 1)
		return "", fmt.Errorf("pp09proto: dispatch refused by receiver fence: %w", err)
	default:
		return "", fmt.Errorf("pp09proto: dispatch failed: %w", err)
	}
}

// resolveExisting completes a retried request from durable state.
func (s *Service) resolveExisting(ctx context.Context, res *ReservationRow) (*AdmitResult, error) {
	adm, err := s.Ledger.Admission(ctx, res.Tenant, res.Turn, res.Slot)
	if err != nil {
		return nil, err
	}
	if adm == nil {
		// Committed per the reservation but the membership row is gone:
		// resolve from the journal (its transition data is authoritative).
		rec, ok, err := s.Journal.Lookup(res.OpID)
		if err != nil {
			return nil, fmt.Errorf("pp09proto: journal unavailable during retry resolution: %w", err)
		}
		if !ok {
			return nil, errors.New("pp09proto: committed reservation without membership or journal record; refusing")
		}
		return nil, fmt.Errorf("pp09proto: missing expected membership for committed op %s (journal seq %d); recovery required", res.OpID, rec.Seq)
	}
	out := &AdmitResult{Reservation: res, Admission: adm, VersionID: adm.VersionID, Effect: "none"}
	if rec, ok, err := s.Journal.Lookup(res.OpID); err == nil && ok {
		out.JournalSeq = rec.Seq
		if _, delivered, _ := s.Receiver.Lookup(res.OpID); delivered {
			out.Effect = "delivered"
		}
	}
	return out, nil
}

func refsPlanned(refs []RefRow) []PlannedRef {
	out := make([]PlannedRef, 0, len(refs))
	for _, r := range refs {
		out = append(out, PlannedRef{Key: r.Key, VersionID: r.VersionID})
	}
	return out
}

// TransferOwnership advances the authority epoch atomically in the ledger,
// records the governing-state continuity in the journal, and advances the
// receiver's fence through that journal record.
func (s *Service) TransferOwnership(ctx context.Context, newOwner string, newEpoch int64) error {
	if err := s.Ledger.TransferOwnership(ctx, newOwner, newEpoch); err != nil {
		return err
	}
	rec, err := s.Journal.Append(JournalRecord{Kind: "epoch", Epoch: newEpoch - 1, NewEpoch: newEpoch, NewOwner: newOwner})
	if err != nil {
		return err
	}
	if frontier, err := s.Journal.Verify(); err != nil || frontier.Seq != rec.Seq {
		return errors.New("pp09proto: epoch record not confirmed by journal readback")
	}
	if err := advanceFrontierBound(ctx, s.Ledger, s.Journal, rec); err != nil {
		return fmt.Errorf("pp09proto: acknowledged frontier could not advance after the epoch record: %w", err)
	}
	s.Receiver.AdvanceEpoch(newEpoch)
	return nil
}

// Recover brings durable state to a consistent current state after
// interruption: pending reservations continue by stable identity; effects
// are dispatched only for committed, journaled, undelivered obligations;
// uncertain acceptance resolves against the durable receiver log. Journal
// commits missing from the ledger are detected as missing expected
// membership, reported as incidents and repaired forward from the journal's
// transition data (never synthesized).
func (s *Service) Recover(ctx context.Context) (*RecoveryReport, error) {
	report := &RecoveryReport{}
	start := time.Now()
	frontier, err := s.Journal.Verify()
	if err != nil {
		// The independent authority is unavailable or its chain is broken:
		// dependent operations must refuse.
		report.JournalStatus = "unverified: " + err.Error()
		return report, nil
	}
	report.JournalStatus = "verified"
	report.Frontier = frontier.Seq
	// Missing expected membership: journal commits absent from the ledger.
	commits, err := s.Journal.Commits()
	if err != nil {
		return report, err
	}
	for _, rec := range commits {
		adm, err := s.Ledger.Admission(ctx, rec.Transition.Tenant, rec.Transition.Turn, rec.Transition.Slot)
		if err != nil {
			return report, err
		}
		if adm == nil {
			report.MissingMembership = append(report.MissingMembership, rec.OpID)
			s.Metrics.add("recovery_missing_expected_membership", 1)
		}
	}
	// Round-2 §3: reconcile write-ahead intents BEFORE enumerating open
	// reservations. An intent with no commit record whose ledger reservation
	// was lost (ordinary-domain rollback) re-establishes the pending
	// obligation conservatively — pending resource obligations survive the
	// rollback; complete intent coverage is never inferred from native
	// listings.
	intents, err := s.Journal.Intents()
	if err != nil {
		return report, err
	}
	for _, irec := range intents {
		in := irec.Intent
		if in == nil {
			continue
		}
		if _, committed, _ := s.Journal.Lookup(in.OpID); committed {
			continue // the operation completed; missing-membership handles it
		}
		if res, _ := s.Ledger.ReservationByOpID(ctx, in.OpID); res != nil {
			continue // the ledger still holds the pending obligation
		}
		row := ReservationRow{
			OpID: in.OpID, RequestID: in.RequestID, RequestDigest: in.RequestDigest,
			Tenant: in.Tenant, Turn: in.Turn, Slot: in.Slot, SubjectDigest: in.SubjectDigest,
			ExpectedHead: in.ExpectedHead, Epoch: in.Epoch, Status: resPending,
			PayloadDigest: in.PayloadDigest, Bytes: in.Bytes, Refs: in.Refs,
		}
		if err := s.Ledger.RestoreReservation(ctx, row); err != nil {
			report.Errors = append(report.Errors, err.Error())
			continue
		}
		report.ReestablishedFromIntent = append(report.ReestablishedFromIntent, in.OpID)
		s.Metrics.add("recovery_intents_reestablished", 1)
	}
	// Continue interrupted reservations by stable identity.
	open, err := s.Ledger.OpenReservations(ctx)
	if err != nil {
		return report, err
	}
	for _, res := range open {
		switch res.Status {
		case resPending, resAmbiguous:
			report.ResumedPending++
		case resStaged:
			report.ResumedStaged++
			// Interrupted logical publication: verify the staged write and
			// complete the commit, journal and dispatch by stable identity.
			staged, err := s.resumeStaged(ctx, &res)
			if err != nil {
				report.Errors = append(report.Errors, err.Error())
				continue
			}
			if _, err := s.completeAdmission(ctx, &res, staged, time.Now()); err != nil {
				report.Errors = append(report.Errors, err.Error())
			}
		case resCommitted:
			// Committed but not delivered: journal the commitment if its
			// append was interrupted (from the authoritative ledger row),
			// then dispatch under the current grant exactly once.
			// Uncertain acceptances are resolved by the dedicated loop
			// below (receiver-log consultation, never a blind resend).
			if ob, _ := s.Ledger.ObligationsByOpID(ctx, res.OpID); ob != nil && ob.State == obUncertain {
				continue
			}
			rec, ok, err := s.Journal.Lookup(res.OpID)
			if err != nil {
				report.Errors = append(report.Errors, err.Error())
				continue
			}
			if !ok {
				rec, err = s.journalFromLedger(ctx, &res)
				if err != nil {
					report.UnjournaledCommits = append(report.UnjournaledCommits, res.OpID+": "+err.Error())
					continue
				}
				report.JournaledFromLedger++
			}
			if err := s.dispatchRecovered(ctx, &res, rec); err != nil {
				report.Errors = append(report.Errors, err.Error())
			}
		}
	}
	// Resolve uncertain obligations against the durable receiver log.
	obs, err := s.Ledger.Obligations(ctx)
	if err != nil {
		return report, err
	}
	for _, ob := range obs {
		if ob.State != obUncertain {
			continue
		}
		if _, ok, err := s.Receiver.Lookup(ob.OpID); err == nil && ok {
			// The effect is durably recorded: resolve, do not resend.
			_ = s.Ledger.SetObligationState(ctx, ob.OpID, obResolved)
			_ = s.Ledger.UpdateReservationStatus(ctx, ob.OpID, resDelivered)
			report.UncertainResolved++
		} else if err == nil {
			// No durable effect exists: dispatch once under current grant.
			report.UncertainRedispatched++
			if rec, ok, _ := s.Journal.Lookup(ob.OpID); ok {
				res, _ := s.Ledger.ReservationByOpID(ctx, ob.OpID)
				if res != nil {
					if err := s.dispatchRecovered(ctx, res, rec); err != nil {
						report.Errors = append(report.Errors, err.Error())
					}
				}
			}
		}
	}
	s.Metrics.observe("recovery_duration_ms", time.Since(start))
	return report, nil
}

// dispatchRecovered consumes the receiver log first: no blind redispatch.
func (s *Service) dispatchRecovered(ctx context.Context, res *ReservationRow, rec JournalRecord) error {
	if rec, ok, err := s.Receiver.Lookup(res.OpID); err == nil && ok {
		// Already delivered exactly once.
		_ = s.Ledger.SetObligationState(ctx, res.OpID, obDelivered)
		_ = s.Ledger.UpdateReservationStatus(ctx, res.OpID, resDelivered)
		_ = rec
		s.Metrics.add("recovery_already_delivered", 1)
		return nil
	}
	_, err := s.dispatch(ctx, res, rec)
	return err
}

// RepairFromJournal repairs missing expected membership forward from the
// journal's recoverable transition data (coordinated-rollback recovery).
// It never synthesizes membership that the journal does not prove.
//
// Round-2 §2: logical reconstruction is NOT equivalent to complete recovery
// or readiness. The repair verifies the exact native identity and evidence
// of the journaled member before declaring readiness:
//
//   - RepairRepaired: membership reconstructed AND the exact native version
//     verified present (identity, marker binding, retention) — recovery
//     readiness is established for the member.
//   - RepairUnrestorable: membership reconstructed (the journal proves the
//     logical commit) but the exact native identity did not survive. The
//     member is an unplanned physical loss: a durable incident is recorded,
//     and dependent effects for the closure refuse until the evidence is
//     restored or legitimately plan-backed. Equal bytes under a new version
//     ID would not restore the exact identity (B5).
//   - error (retryable): the native evidence state cannot even be
//     classified (unknown read), so no reconstruction occurs yet.
func (s *Service) RepairFromJournal(ctx context.Context, opID string) (string, error) {
	rec, ok, err := s.Journal.Lookup(opID)
	if err != nil || !ok {
		return "", errors.New("pp09proto: no journal proof for repair")
	}
	td := rec.Transition
	adm, err := s.Ledger.Admission(ctx, td.Tenant, td.Turn, td.Slot)
	if err != nil {
		return "", err
	}
	if adm != nil {
		// Round-3 §2: "already present" requires EXACT agreement with the
		// journal-proven committed state — a row at the coordinate that
		// disagrees with the independently committed state is not present
		// membership (the ordinary domain's committed-state trust is
		// broken; the repair refuses rather than blessing it).
		if axis := committedStateAxis(td, adm); axis != "" {
			return "", fmt.Errorf("pp09proto: repair refused: committed-state disagreement for op %s (%s axis differs from the independently committed state)", td.OpID, axis)
		}
		return RepairAlreadyPresent, nil
	}
	head, _, err := s.Ledger.TurnHead(ctx, td.Tenant, td.Turn)
	if err != nil {
		return "", err
	}
	epoch, _, err := s.Ledger.CurrentEpoch(ctx)
	if err != nil {
		return "", err
	}
	// Exact native evidence verification before any readiness claim.
	evidence, evErr := s.verifyTransitionEvidence(ctx, td)
	if evErr != nil {
		return "", fmt.Errorf("pp09proto: repair refused, native evidence state unknown: %w", evErr)
	}
	row := AdmissionRow{
		Tenant: td.Tenant, Turn: td.Turn, Slot: td.Slot, OpID: td.OpID,
		RequestID: td.RequestID, RequestDigest: td.RequestDigest, SubjectDigest: td.SubjectDigest,
		Key: td.Key, VersionID: td.VersionID, PayloadDigest: td.PayloadDigest,
		Sequence: td.Sequence, Epoch: epoch, Bytes: td.Bytes, Fixture: td.Fixture,
	}
	row.ExpectedHead = head
	refs := make([]RefRow, 0, len(td.Refs))
	for _, r := range td.Refs {
		refs = append(refs, RefRow{Tenant: td.Tenant, Turn: td.Turn, Slot: td.Slot, Key: r.Key, VersionID: r.VersionID})
	}
	if err := s.Ledger.CommitAdmission(ctx, row, refs); err != nil {
		return "", fmt.Errorf("pp09proto: forward repair failed: %w", err)
	}
	switch evidence {
	case evidenceVerified:
		s.Metrics.add("recovery_forward_repairs", 1)
		return RepairRepaired, nil
	default:
		// Logical reconstruction with unrestorable evidence: preserve and
		// report the unresolved physical obligation as a durable incident.
		s.Metrics.add("recovery_unrestorable_repairs", 1)
		class := "evidence_unrestorable"
		if evidence == evidenceCorrupt {
			class = "evidence_verification_failed"
		}
		s.recordIncident(ctx, class, td.Tenant+"/"+td.Turn,
			[]string{fmt.Sprintf("%s/%s:%s@%s", td.Tenant, td.Turn, td.Slot, td.VersionID)},
			fmt.Sprintf("forward repair reconstructed membership for op %s but the exact native identity did not survive the restore; dependent effects refuse until the evidence is restored or plan-backed", td.OpID))
		return RepairUnrestorable, nil
	}
}

// Repair outcomes (round-2 §2).
const (
	// RepairAlreadyPresent: membership already reconstructs; no-op.
	RepairAlreadyPresent = "already-present"
	// RepairRepaired: membership reconstructed with verified exact native
	// identity — readiness established.
	RepairRepaired = "repaired"
	// RepairUnrestorable: membership reconstructed but the exact native
	// identity is absent or fails verification; dependent effects refuse.
	RepairUnrestorable = "reconstructed-evidence-unrestorable"
)

type transitionEvidence string

const (
	evidenceVerified  transitionEvidence = "verified"
	evidenceAbsent    transitionEvidence = "absent"
	evidenceCorrupt   transitionEvidence = "corrupt"
	evidenceUnknownLR transitionEvidence = "unknown"
)

// verifyTransitionEvidence classifies the exact native identity of a
// journaled member: verified present, verified absent, present-but-failing
// verification, or unknown (unclassifiable read).
func (s *Service) verifyTransitionEvidence(ctx context.Context, td *TransitionData) (transitionEvidence, error) {
	version, err := s.Native.rt.Read(ctx, td.Key, td.VersionID)
	if err != nil {
		if errors.Is(err, s3transport.ErrObjectAbsent) {
			return evidenceAbsent, nil
		}
		return evidenceUnknownLR, err
	}
	pred := digestHex([]byte(fmt.Sprintf("%s:%s:%s:%d", td.Tenant, td.Turn, "head", td.Sequence-1)))
	if _, verr := s.Native.signer.verifyMarker(version.Data, s.Ledger.Deployment(), td.Tenant, td.Turn, td.Slot, td.OpID, td.Sequence, pred, td.PayloadDigest); verr != nil {
		return evidenceCorrupt, nil
	}
	if version.ID != td.VersionID || version.Mode != "COMPLIANCE" || !version.Until.After(time.Now()) {
		return evidenceCorrupt, nil
	}
	return evidenceVerified, nil
}

// recordIncident appends a durable incident receipt in the journal domain
// (independently durable; reconstructed by a monitor restart). The
// acknowledged frontier advances best-effort: the incident receipt is
// already independently durable, and a failed advance only weakens future
// staleness detection (counted, never ignored silently).
func (s *Service) recordIncident(ctx context.Context, class, scope string, coords []string, detail string) {
	now := time.Now().UTC()
	epoch, _, _ := s.Ledger.CurrentEpoch(ctx)
	receipt := &IncidentReceipt{
		ID:            fmt.Sprintf("inc-%d-%s", now.UnixNano(), class),
		Class:         class,
		Scope:         scope,
		Coordinates:   coords,
		FirstDetected: now,
		Deadlines:     "incident+quarantine<=5s;notify<=10s;stall<=60s (synthetic budgets)",
		Obligations:   []string{"freeze affected deletion/release", "preserve suspect material", "operator clearance required", detail},
		Quarantined:   true,
	}
	rec, err := s.Journal.Append(JournalRecord{Kind: "incident", Epoch: epoch, Incident: receipt})
	if err != nil {
		s.Metrics.add("incident_receipt_failures", 1)
		return
	}
	if aerr := advanceFrontierBound(ctx, s.Ledger, s.Journal, rec); aerr != nil {
		s.Metrics.add("continuity_frontier_advance_failures", 1)
	}
}

// MarkTerminal commits the terminal head state in the ledger AND records
// the independently observed terminal transition in the journal (round-2
// §5: relevant terminal/head completeness is provable against the
// independent authority, not only against current ledger rows).
// Round-3 §2: terminal agreement holds in BOTH directions — a ledger
// terminal head whose journal record was lost (interrupted terminal
// append) is REPAIRED forward here, so re-marking a terminal turn
// re-records the independent proof instead of silently treating the
// unjournaled ledger state as independently proved.
func (s *Service) MarkTerminal(ctx context.Context, tenant, turn string) error {
	head, terminal, err := s.Ledger.TurnHead(ctx, tenant, turn)
	if err != nil {
		return err
	}
	if terminal {
		// Repair forward: the ledger is terminal; ensure the independent
		// proof exists (an interrupted terminal append is completed).
		records, err := s.Journal.Records()
		if err != nil {
			return err
		}
		for _, rec := range records {
			if rec.Kind == "terminal" && rec.Terminal != nil && rec.Terminal.Tenant == tenant && rec.Terminal.Turn == turn {
				return nil // already independently proved
			}
		}
		return s.journalTerminal(ctx, tenant, turn, head)
	}
	if err := s.Ledger.MarkTerminal(ctx, tenant, turn); err != nil {
		return err
	}
	return s.journalTerminal(ctx, tenant, turn, head)
}

// journalTerminal appends and verifies the independently observed terminal
// transition, advancing the acknowledged frontier (round-3 §3).
func (s *Service) journalTerminal(ctx context.Context, tenant, turn string, head int64) error {
	epoch, _, err := s.Ledger.CurrentEpoch(ctx)
	if err != nil {
		return err
	}
	rec, err := s.Journal.Append(JournalRecord{Kind: "terminal", Epoch: epoch, Terminal: &TerminalData{Tenant: tenant, Turn: turn, Head: head}})
	if err != nil {
		return err
	}
	frontier, err := s.Journal.Verify()
	if err != nil || frontier.Seq != rec.Seq {
		return errors.New("pp09proto: terminal record not confirmed by journal readback")
	}
	if err := advanceFrontierBound(ctx, s.Ledger, s.Journal, rec); err != nil {
		return fmt.Errorf("pp09proto: acknowledged frontier could not advance after the terminal record: %w", err)
	}
	return nil
}

// RecoveryReport summarizes one recovery pass.
type RecoveryReport struct {
	JournalStatus           string
	Frontier                int64
	MissingMembership       []string
	UnjournaledCommits      []string
	ReestablishedFromIntent []string
	ResumedPending          int
	ResumedStaged           int
	JournaledFromLedger     int
	UncertainResolved       int
	UncertainRedispatched   int
	Errors                  []string
}
