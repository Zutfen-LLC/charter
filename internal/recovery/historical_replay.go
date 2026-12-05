// SPDX-License-Identifier: Apache-2.0
package recovery

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/Zutfen-LLC/charter/internal/authority"
	"github.com/Zutfen-LLC/charter/internal/records"
)

type historicalBridgeSource struct {
	AttestationPosition uint64                                    `json:"attestation_position"`
	AttestationDigest   authority.Digest                          `json:"attestation_digest"`
	CursorBefore        uint64                                    `json:"cursor_before"`
	CursorAfter         uint64                                    `json:"cursor_after"`
	Bridge              authority.HistoricalCompletionBridgeEntry `json:"bridge"`
}

// ReplayHistorical authenticates and records one prior completion as a
// distinct prepared replay step. It is not a no-op escape hatch: the prior
// completion tuple, root ancestry, authenticated replay history, and exact
// current projected post-state must all match before a durable step receipt is
// written.
func (s *Service) ReplayHistorical(ctx context.Context, tenant, recoveryID, fenceID string, historicalAttestationPosition uint64) error {
	head, err := s.AC.Head(ctx, tenant)
	if err != nil {
		return err
	}
	if head.ControlSlot.Kind != "recovery" || head.ControlSlot.ID != recoveryID || (head.ControlSlot.Stage != "fenced" && head.ControlSlot.Stage != "replaying") || !head.RecoveryActive {
		return errors.New("historical replay refused: recovery does not own the exact active fence")
	}
	generation := head.ControlSlot.Generation
	if _, err := s.recoveryAdmission(ctx, tenant, recoveryID, generation); err != nil {
		return err
	}
	chain, err := s.AC.Chain(ctx, tenant, 0)
	if err != nil {
		return err
	}
	if err := s.AC.VerifyChain(chain, head); err != nil {
		return err
	}
	var txDigest authority.Digest
	tx, err := s.PG.Begin(ctx)
	if err != nil {
		return err
	}
	var locked bool
	if err = tx.QueryRow(ctx, `SELECT true FROM tenants WHERE id=$1 FOR NO KEY UPDATE`, tenant).Scan(&locked); err != nil {
		_ = tx.Rollback(ctx)
		return err
	}
	var cursorBefore uint64
	if err = tx.QueryRow(ctx, `SELECT position FROM synthetic_authority_position WHERE tenant_id=$1 FOR UPDATE`, tenant).Scan(&cursorBefore); err != nil {
		_ = tx.Rollback(ctx)
		return err
	}
	txDigest, err = records.GoverningDigest(ctx, tx, tenant)
	if err != nil {
		_ = tx.Rollback(ctx)
		return err
	}
	localReceipts, err := localReceiptPositions(ctx, tx, tenant)
	if err != nil {
		_ = tx.Rollback(ctx)
		return err
	}
	if localReceipts[historicalAttestationPosition] {
		_ = tx.Rollback(ctx)
		return errors.New("historical replay refused: prior attestation already has a local S6 receipt")
	}
	if err = tx.Commit(ctx); err != nil {
		return err
	}
	encoded, err := buildHistoricalCompletionBridge(chain, txDigest, localReceipts)
	if err != nil {
		return err
	}
	var bridge authority.HistoricalCompletionBridge
	if len(encoded) == 0 || json.Unmarshal(encoded, &bridge) != nil {
		return errors.New("historical replay refused: no authenticated completion bridge")
	}
	var source *authority.Record
	var target *authority.HistoricalCompletionBridgeEntry
	for i := range chain {
		if chain[i].Position == historicalAttestationPosition && chain[i].Kind == authority.KindRecoveryAttestation {
			x := chain[i]
			source = &x
		}
	}
	if source == nil {
		return errors.New("historical replay refused: prior attestation is absent")
	}
	var sourcePayload authority.RecoveryAttestationPayload
	if json.Unmarshal(source.Payload, &sourcePayload) != nil {
		return errors.New("historical replay refused: prior attestation malformed")
	}
	for i := range bridge.Completions {
		if bridge.Completions[i].AttestationPosition == historicalAttestationPosition && bridge.Completions[i].AttestationDigest == source.Digest {
			x := bridge.Completions[i]
			target = &x
		}
	}
	if target == nil {
		return errors.New("historical replay refused: prior attestation has no exact completion tuple")
	}
	if target.PostRecoveryDigest != txDigest || sourcePayload.PostRecoveryDigest != txDigest {
		return fmt.Errorf("historical replay refused: projected state differs from authenticated post-state (current=%s historical=%s)", txDigest, sourcePayload.PostRecoveryDigest)
	}
	if cursorBefore > head.AuthorityHead {
		return errors.New("historical replay refused: PostgreSQL cursor is beyond authenticated authority head")
	}
	var currentFence *authority.RecoveryFencePayload
	for _, rec := range chain {
		if rec.Kind == authority.KindRecoveryFence {
			var p authority.RecoveryFencePayload
			if json.Unmarshal(rec.Payload, &p) == nil && p.RecoveryID == recoveryID && p.FenceID == fenceID {
				x := p
				currentFence = &x
			}
		}
	}
	if currentFence == nil || source.Position < currentFence.GapFrom || source.Position > currentFence.GapTo {
		return errors.New("historical replay refused: attestation is outside the current captured gap")
	}
	stepID := fmt.Sprintf("historical-bridge-%020d", historicalAttestationPosition)
	var step StepPlan
	reused := false
	for _, rec := range chain {
		if rec.Kind != authority.KindReplayPrepare {
			continue
		}
		var p authority.ReplayPreparePayload
		if json.Unmarshal(rec.Payload, &p) != nil || p.RecoveryID != recoveryID || p.StepID != stepID {
			continue
		}
		if p.Operation != "historical_bridge" {
			return errors.New("historical replay refused: prepared plan is not a historical bridge")
		}
		var priorSource historicalBridgeSource
		if json.Unmarshal(p.Affected, &priorSource) != nil || priorSource.AttestationPosition != source.Position || priorSource.AttestationDigest != source.Digest {
			return errors.New("historical replay refused: prepared bridge plan binds a different historical source")
		}
		// Same-owner retry after a crash between prepare and progress must
		// reuse the exact already-prepared plan: index, predecessor and
		// cursor are AC facts, and deriving a fresh index could never match
		// the prepared payload.
		step = StepPlan{ID: p.StepID, Index: p.StepIndex, Predecessor: p.Predecessor, Operation: p.Operation, BeforeDigest: p.BeforeDigest, AfterDigest: p.AfterDigest, Affected: p.Affected, Rationale: p.Rationale}
		reused = true
	}
	if !reused {
		step = StepPlan{ID: stepID, Operation: "historical_bridge", BeforeDigest: txDigest, AfterDigest: txDigest, Affected: rawJSON(historicalBridgeSource{AttestationPosition: source.Position, AttestationDigest: source.Digest, CursorBefore: cursorBefore, CursorAfter: source.Position, Bridge: *target}), Rationale: "authenticated_historical_completion_bridge"}
		var maxIndex uint64
		var predecessor string
		found := false
		for _, rec := range chain {
			if rec.Kind == authority.KindReplayPrepare {
				var p authority.ReplayPreparePayload
				if json.Unmarshal(rec.Payload, &p) == nil && p.RecoveryID == recoveryID {
					if !found || p.StepIndex >= maxIndex {
						maxIndex = p.StepIndex
						predecessor = p.StepID
						found = true
					}
				}
			}
		}
		if found {
			step.Index = maxIndex + 1
			step.Predecessor = predecessor
		}
	}
	// The positioned source is the historical attestation. Prepare/progress
	// and recovery_complete are non-positioned control slots; never use their
	// zero Position as a PostgreSQL frontier. Step commits this cursor move
	// atomically with its exact prepared receipt.
	return s.Step(ctx, tenant, recoveryID, fenceID, step)
}

func rawJSON(v any) json.RawMessage { b, _ := json.Marshal(v); return b }
