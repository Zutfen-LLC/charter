//go:build pp09proto

package pp09proto

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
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
	Journal  *Journal
	Receiver *Receiver
	Metrics  *Metrics

	// crashAt names protocol points armed for interruption; when reached,
	// the protocol returns errCrash immediately, leaving durable state.
	crashAt map[string]bool
}

// NewService assembles a protocol service over the given authorities.
func NewService(l *Ledger, n *Native, j *Journal, r *Receiver, m *Metrics) *Service {
	return &Service{Ledger: l, Native: n, Journal: j, Receiver: r, Metrics: m, crashAt: map[string]bool{}}
}

// ArmCrash arms interruption at a protocol point ("after_reserve",
// "after_stage", "after_readback", "after_commit", "after_journal",
// "after_grant", "before_journal").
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

// continuityGate refuses new effect-enabling work while the independent
// journal is unverified or proves commits the ledger has lost. The ledger
// being AHEAD of the journal (committed but not yet journaled) is the
// normal crash window and passes; the journal being ahead is a stale copy.
func (s *Service) continuityGate(ctx context.Context) error {
	commits, err := s.Journal.Commits()
	if err != nil {
		return fmt.Errorf("pp09proto: continuity unverified: %w", err)
	}
	for _, rec := range commits {
		if rec.Transition == nil {
			continue
		}
		adm, err := s.Ledger.Admission(ctx, rec.Transition.Tenant, rec.Transition.Turn, rec.Transition.Slot)
		if err != nil {
			return err
		}
		if adm == nil {
			return fmt.Errorf("%w: missing expected membership for committed op %s (journal seq %d)", ErrStaleAuthority, rec.OpID, rec.Seq)
		}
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
func (s *Service) stage(ctx context.Context, res *ReservationRow, req AdmitRequest) (*stagedAdmission, error) {
	key := Key(s.Ledger.Deployment(), res.Tenant, res.Turn, res.Slot)
	head, _, err := s.Ledger.TurnHead(ctx, res.Tenant, res.Turn)
	if err != nil {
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
			return s.resolveLostACK(ctx, res, req, key, body, m)
		}
		return nil, fmt.Errorf("pp09proto: staging refused: %w", err)
	}
	return s.stagedFrom(ctx, res, req, key, body, m, versionID)
}

// resolveLostACK reconciles an ambiguous conditional create through the
// independently complete exact-coordinate observation: the scoped listing
// of the exact key plus exact-version readback.
func (s *Service) resolveLostACK(ctx context.Context, res *ReservationRow, req AdmitRequest, key string, body []byte, m marker) (*stagedAdmission, error) {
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
	// Verified acknowledgment: read the journal back and confirm the record.
	frontier, err := s.Journal.Verify()
	if err != nil {
		return JournalRecord{}, fmt.Errorf("pp09proto: journal readback verification failed: %w", err)
	}
	if frontier.Seq != rec.Seq || frontier.OpID != rec.OpID {
		return JournalRecord{}, errors.New("pp09proto: journal readback did not confirm the appended record")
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
	return rec, nil
}

// dispatch grants and consumes the fenced effect exactly once. The grant
// carries the CURRENT owner/publication epoch (verified by both the ledger
// and the receiver fence), while the journal record binds the epoch at
// commit time.
func (s *Service) dispatch(ctx context.Context, res *ReservationRow, rec JournalRecord) (string, error) {
	epoch, _, err := s.Ledger.CurrentEpoch(ctx)
	if err != nil {
		return "", err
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
func (s *Service) RepairFromJournal(ctx context.Context, opID string) error {
	rec, ok, err := s.Journal.Lookup(opID)
	if err != nil || !ok {
		return errors.New("pp09proto: no journal proof for repair")
	}
	td := rec.Transition
	adm, err := s.Ledger.Admission(ctx, td.Tenant, td.Turn, td.Slot)
	if err != nil {
		return err
	}
	if adm != nil {
		return nil
	}
	head, _, err := s.Ledger.TurnHead(ctx, td.Tenant, td.Turn)
	if err != nil {
		return err
	}
	epoch, _, err := s.Ledger.CurrentEpoch(ctx)
	if err != nil {
		return err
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
		return fmt.Errorf("pp09proto: forward repair failed: %w", err)
	}
	s.Metrics.add("recovery_forward_repairs", 1)
	return nil
}

// RecoveryReport summarizes one recovery pass.
type RecoveryReport struct {
	JournalStatus         string
	Frontier              int64
	MissingMembership     []string
	UnjournaledCommits    []string
	ResumedPending        int
	ResumedStaged         int
	JournaledFromLedger   int
	UncertainResolved     int
	UncertainRedispatched int
	Errors                []string
}
