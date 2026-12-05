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
		record Record
		payload ReplayPreparePayload
		order int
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
