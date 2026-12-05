// SPDX-License-Identifier: Apache-2.0
package authority

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
)

// HistoricalReplayDigest verifies the prepared/progress history preceding one
// authenticated attestation. Callers must authenticate the containing chain.
// Both record kinds are non-positioned: ordering and identity use Slot, never
// their zero Position. Recovery production and C8 consume this same verifier.
func HistoricalReplayDigest(chain []Record, recoveryID string, attestationPosition uint64) (Digest, error) {
	end := -1
	var att RecoveryAttestationPayload
	for i, rec := range chain {
		if rec.Kind == KindRecoveryAttestation && rec.Position == attestationPosition {
			if end >= 0 || json.Unmarshal(rec.Payload, &att) != nil || att.RecoveryID != recoveryID || att.Generation == 0 || att.FenceID == "" {
				return Digest{}, errors.New("historical attestation identity is invalid")
			}
			end = i
		}
	}
	if end < 0 {
		return Digest{}, errors.New("historical attestation is absent")
	}
	type prepared struct {
		record  Record
		payload ReplayPreparePayload
		order   int
	}
	prepares := map[string]prepared{}
	progresses := map[string]bool{}
	var material []byte
	var previousSlot uint64
	var nextIndex uint64
	var predecessor string
	for order, rec := range chain[:end] {
		if rec.Slot == 0 || rec.Slot <= previousSlot {
			return Digest{}, errors.New("historical chain slot ordering is invalid")
		}
		previousSlot = rec.Slot
		switch rec.Kind {
		case KindReplayPrepare:
			var p ReplayPreparePayload
			if json.Unmarshal(rec.Payload, &p) != nil {
				return Digest{}, errors.New("historical prepare is malformed")
			}
			if p.RecoveryID != recoveryID {
				continue
			}
			if rec.Position != 0 || rec.Digest == ZeroDigest || p.StepID == "" || p.FenceID != att.FenceID || p.Generation != att.Generation || p.BeforeDigest == ZeroDigest || p.AfterDigest == ZeroDigest || p.StepIndex != nextIndex || p.Predecessor != predecessor {
				return Digest{}, errors.New("historical prepare identity or predecessor is invalid")
			}
			if _, exists := prepares[p.StepID]; exists {
				return Digest{}, errors.New("historical prepare is duplicated")
			}
			if predecessor != "" && !progresses[predecessor] {
				return Digest{}, errors.New("historical predecessor has no terminal progress")
			}
			prepares[p.StepID] = prepared{rec, p, order}
			nextIndex++
			predecessor = p.StepID
			material = append(material, rec.Digest[:]...)
		case KindReplayProgress:
			var p ReplayProgressPayload
			if json.Unmarshal(rec.Payload, &p) != nil {
				return Digest{}, errors.New("historical progress is malformed")
			}
			if p.RecoveryID != recoveryID {
				continue
			}
			prep, exists := prepares[p.StepID]
			if !exists || progresses[p.StepID] || order <= prep.order || rec.Position != 0 || rec.Digest == ZeroDigest || p.Generation != att.Generation || p.FenceID != att.FenceID || p.PrepareDigest != prep.record.Digest || p.AfterDigest != prep.payload.AfterDigest || p.IntentID != prep.payload.SourceIntentID {
				return Digest{}, errors.New("historical progress does not bind its exact prepare")
			}
			bytes := append(append([]byte(nil), p.PrepareDigest[:]...), p.AfterDigest[:]...)
			if p.ReceiptDigest != Digest(sha256.Sum256(bytes)) {
				return Digest{}, errors.New("historical progress receipt digest is invalid")
			}
			progresses[p.StepID] = true
			material = append(material, rec.Digest[:]...)
		}
	}
	if len(prepares) != len(progresses) {
		return Digest{}, errors.New("historical replay history is incomplete")
	}
	return Digest(sha256.Sum256(material)), nil
}

// HistoricalReplayDigestsFor verifies the prepared/progress history
// preceding the attestation of every recovery in `only` in one bounded pass
// and returns each targeted recovery's replay-history digest keyed by its
// attestation position. The semantics match calling HistoricalReplayDigest
// once per targeted recovery (including an empty history digesting the empty
// material); recoveries outside `only` are not verified, exactly as the
// per-recovery callers never verified them. The single traversal keeps
// bridge validation linear in chain length instead of rescanning the prefix
// once per completion. Callers must authenticate the chain.
func HistoricalReplayDigestsFor(chain []Record, only map[string]bool) (map[uint64]Digest, error) {
	type history struct {
		prepareDigest  map[string]Digest
		preparePayload map[string]ReplayPreparePayload
		prepareOrder   map[string]int
		progressState  map[string]ReplayProgressPayload
		material       []byte
		nextIndex      uint64
		predecessor    string
	}
	historyProgress := func(h *history, stepID string) bool { _, ok := h.progressState[stepID]; return ok }
	state := map[string]*history{}
	attested := map[string]bool{}
	out := map[uint64]Digest{}
	var previousSlot uint64
	for order, rec := range chain {
		if rec.Slot == 0 || rec.Slot <= previousSlot {
			return nil, errors.New("historical chain slot ordering is invalid")
		}
		previousSlot = rec.Slot
		switch rec.Kind {
		case KindReplayPrepare:
			var p ReplayPreparePayload
			if json.Unmarshal(rec.Payload, &p) != nil {
				return nil, errors.New("historical prepare is malformed")
			}
			if !only[p.RecoveryID] {
				continue
			}
			h := state[p.RecoveryID]
			if h == nil {
				h = &history{prepareDigest: map[string]Digest{}, preparePayload: map[string]ReplayPreparePayload{}, prepareOrder: map[string]int{}, progressState: map[string]ReplayProgressPayload{}}
				state[p.RecoveryID] = h
			}
			if rec.Position != 0 || rec.Digest == ZeroDigest || p.StepID == "" || p.BeforeDigest == ZeroDigest || p.AfterDigest == ZeroDigest || p.StepIndex != h.nextIndex || p.Predecessor != h.predecessor {
				return nil, errors.New("historical prepare identity or predecessor is invalid")
			}
			if _, exists := h.preparePayload[p.StepID]; exists {
				return nil, errors.New("historical prepare is duplicated")
			}
			if h.predecessor != "" && !historyProgress(h, h.predecessor) {
				return nil, errors.New("historical predecessor has no terminal progress")
			}
			h.prepareDigest[p.StepID] = rec.Digest
			h.preparePayload[p.StepID] = p
			h.prepareOrder[p.StepID] = order
			h.nextIndex++
			h.predecessor = p.StepID
			h.material = append(h.material, rec.Digest[:]...)
		case KindReplayProgress:
			var p ReplayProgressPayload
			if json.Unmarshal(rec.Payload, &p) != nil {
				return nil, errors.New("historical progress is malformed")
			}
			if !only[p.RecoveryID] {
				continue
			}
			h := state[p.RecoveryID]
			if h == nil {
				return nil, errors.New("historical progress does not bind its exact prepare")
			}
			digest, prepared := h.prepareDigest[p.StepID]
			payload, same := h.preparePayload[p.StepID]
			if !prepared || !same || historyProgress(h, p.StepID) || order <= h.prepareOrder[p.StepID] || rec.Position != 0 || rec.Digest == ZeroDigest || p.PrepareDigest != digest || p.AfterDigest != payload.AfterDigest || p.IntentID != payload.SourceIntentID {
				return nil, errors.New("historical progress does not bind its exact prepare")
			}
			bytes := append(append([]byte(nil), p.PrepareDigest[:]...), p.AfterDigest[:]...)
			if p.ReceiptDigest != Digest(sha256.Sum256(bytes)) {
				return nil, errors.New("historical progress receipt digest is invalid")
			}
			h.progressState[p.StepID] = p
			h.material = append(h.material, rec.Digest[:]...)
		case KindRecoveryAttestation:
			var att RecoveryAttestationPayload
			if json.Unmarshal(rec.Payload, &att) != nil || att.RecoveryID == "" || att.Generation == 0 || att.FenceID == "" {
				return nil, errors.New("historical attestation identity is invalid")
			}
			if !only[att.RecoveryID] {
				continue
			}
			if attested[att.RecoveryID] {
				return nil, errors.New("historical attestation identity is invalid")
			}
			attested[att.RecoveryID] = true
			h := state[att.RecoveryID]
			if h == nil {
				// An attestation with no replay steps digests the empty
				// material, exactly as the per-recovery verifier does.
				out[rec.Position] = Digest(sha256.Sum256(nil))
				continue
			}
			for stepID, payload := range h.preparePayload {
				if payload.FenceID != att.FenceID || payload.Generation != att.Generation {
					return nil, errors.New("historical prepare identity or predecessor is invalid")
				}
				_ = stepID
			}
			for _, progress := range h.progressState {
				if progress.Generation != att.Generation || progress.FenceID != att.FenceID {
					return nil, errors.New("historical progress does not bind its exact prepare")
				}
			}
			if len(h.preparePayload) != len(h.progressState) {
				return nil, errors.New("historical replay history is incomplete")
			}
			out[rec.Position] = Digest(sha256.Sum256(h.material))
			delete(state, att.RecoveryID)
		}
	}
	return out, nil
}
