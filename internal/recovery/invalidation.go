// SPDX-License-Identifier: Apache-2.0
package recovery

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/Zutfen-LLC/charter/internal/authority"
	"github.com/Zutfen-LLC/charter/internal/records"
	"github.com/jackc/pgx/v5"
)

// preparedInvalidation records every deterministic INSERT value on the AC,
// including metadata that participates in the canonical governing digest.
type preparedInvalidation struct {
	Invalidation
	CreatedAt time.Time `json:"created_at"`
}

type invalidationPrepare struct {
	record  authority.Record
	payload authority.ReplayPreparePayload
}

type invalidationCursor struct {
	prepares    map[string]invalidationPrepare
	completed   map[string]bool
	live        authority.Digest
	nextIndex   uint64
	predecessor string
}

// Read back a contiguous, authenticated prepare/receipt/progress prefix under
// the tenant fence. A rolled-back receipt suffix can be replayed, but unknown
// rows, sparse receipts or incompatible ownership cannot authorize a skip.
func (s *Service) invalidationCursor(ctx context.Context, tenant, recoveryID, fenceID string) (*invalidationCursor, error) {
	h, err := s.AC.Head(ctx, tenant)
	if err != nil {
		return nil, err
	}
	if !h.RecoveryActive || h.ControlSlot.Kind != "recovery" || h.ControlSlot.ID != recoveryID {
		return nil, errors.New("invalidation: exact recovery ownership required")
	}
	chain, err := s.AC.Chain(ctx, tenant, 0)
	if err != nil {
		return nil, err
	}
	if err := s.AC.VerifyChain(chain, h); err != nil {
		return nil, err
	}
	var fence *authority.RecoveryFencePayload
	for _, record := range chain {
		if record.Kind != authority.KindRecoveryFence {
			continue
		}
		var p authority.RecoveryFencePayload
		if json.Unmarshal(record.Payload, &p) != nil {
			return nil, errors.New("invalidation: malformed recovery fence")
		}
		if p.RecoveryID == recoveryID && p.FenceID == fenceID && p.Generation == h.ControlSlot.Generation {
			if fence != nil {
				return nil, errors.New("invalidation: duplicate recovery fence")
			}
			copy := p
			fence = &copy
		}
	}
	if fence == nil {
		return nil, errors.New("invalidation: authenticated fence absent")
	}
	cursor := &invalidationCursor{prepares: make(map[string]invalidationPrepare), completed: make(map[string]bool)}
	var ordered []invalidationPrepare
	progress := make(map[string]authority.ReplayProgressPayload)
	for _, record := range chain {
		switch record.Kind {
		case authority.KindReplayPrepare:
			var p authority.ReplayPreparePayload
			if json.Unmarshal(record.Payload, &p) != nil {
				return nil, errors.New("invalidation: malformed prepare")
			}
			if p.RecoveryID != recoveryID {
				continue
			}
			if p.Generation != h.ControlSlot.Generation || p.FenceID != fenceID || p.StepID == "" {
				return nil, errors.New("invalidation: prepare owner/fence differs")
			}
			if _, exists := cursor.prepares[p.StepID]; exists {
				return nil, errors.New("invalidation: duplicate prepare identity")
			}
			if len(ordered) != 0 {
				if _, ok := progress[cursor.predecessor]; !ok {
					return nil, errors.New("invalidation: prepare precedes predecessor progress")
				}
			}
			if p.Predecessor != cursor.predecessor || (len(ordered) != 0 && p.StepIndex != cursor.nextIndex) {
				return nil, errors.New("invalidation: noncontiguous prepare history")
			}
			if len(ordered) != 0 && p.BeforeDigest != ordered[len(ordered)-1].payload.AfterDigest {
				return nil, errors.New("invalidation: discontinuous prepared projection")
			}
			if len(ordered) == 0 && p.BeforeDigest != fence.BaselineDigest {
				return nil, errors.New("invalidation: first prepare differs from fenced image")
			}
			ref := invalidationPrepare{record: record, payload: p}
			cursor.prepares[p.StepID] = ref
			ordered = append(ordered, ref)
			cursor.predecessor, cursor.nextIndex = p.StepID, p.StepIndex+1
		case authority.KindReplayProgress:
			var p authority.ReplayProgressPayload
			if json.Unmarshal(record.Payload, &p) != nil {
				return nil, errors.New("invalidation: malformed progress")
			}
			if p.RecoveryID != recoveryID {
				continue
			}
			ref, ok := cursor.prepares[p.StepID]
			if !ok || p.Generation != h.ControlSlot.Generation || p.FenceID != fenceID || p.PrepareDigest != ref.record.Digest || p.AfterDigest != ref.payload.AfterDigest || p.IntentID != ref.payload.SourceIntentID {
				return nil, errors.New("invalidation: progress binding differs")
			}
			expected := digest(append(append([]byte(nil), ref.record.Digest[:]...), ref.payload.AfterDigest[:]...))
			if p.ReceiptDigest != expected {
				return nil, errors.New("invalidation: progress receipt digest differs")
			}
			if _, exists := progress[p.StepID]; exists {
				return nil, errors.New("invalidation: duplicate progress identity")
			}
			progress[p.StepID] = p
		}
	}
	tx, err := s.PG.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(context.Background())
	var locked bool
	if err := tx.QueryRow(ctx, `SELECT true FROM tenants WHERE id=$1 FOR NO KEY UPDATE`, tenant).Scan(&locked); err != nil {
		return nil, err
	}
	expected := fence.BaselineDigest
	missing := false
	present := 0
	for i, ref := range ordered {
		var index uint64
		var prepare, after []byte
		err := tx.QueryRow(ctx, `SELECT step_index,prepare_digest,after_digest FROM synthetic_recovery_steps WHERE tenant_id=$1 AND recovery_id=$2 AND step_id=$3`, tenant, recoveryID, ref.payload.StepID).Scan(&index, &prepare, &after)
		if errors.Is(err, pgx.ErrNoRows) {
			missing = true
			continue
		}
		if err != nil {
			return nil, err
		}
		if missing || index != ref.payload.StepIndex || !equalBytes(prepare, ref.record.Digest[:]) || !equalBytes(after, ref.payload.AfterDigest[:]) {
			return nil, errors.New("invalidation: sparse or misbound local receipt cursor")
		}
		present++
		expected = ref.payload.AfterDigest
		if _, ok := progress[ref.payload.StepID]; ok {
			cursor.completed[ref.payload.StepID] = true
		} else if i != len(ordered)-1 {
			return nil, errors.New("invalidation: next prepare precedes prior progress")
		}
	}
	// Receipts not accounted for by this exact authenticated fence are unknown,
	// even when their row digest happens to equal a recognized projection.
	var localCount int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM synthetic_recovery_steps WHERE tenant_id=$1 AND recovery_id=$2`, tenant, recoveryID).Scan(&localCount); err != nil {
		return nil, err
	}

	if localCount != present {
		return nil, errors.New("invalidation: unrecognized local receipt")
	}
	live, err := records.GoverningDigest(ctx, tx, tenant)
	if err != nil {
		return nil, err
	}
	if live != expected {
		return nil, errors.New("invalidation: live rows differ from authenticated receipt cursor")
	}
	cursor.live = live
	return cursor, nil
}
