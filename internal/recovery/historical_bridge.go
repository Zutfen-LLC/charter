// SPDX-License-Identifier: Apache-2.0
package recovery

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/Zutfen-LLC/charter/internal/authority"
	"github.com/jackc/pgx/v5"
)

// localReceiptPositions returns the attestation positions that currently hold
// a synthetic_control_acknowledgments row: present local S6 receipts. The C8
// ledger binds those completions locally; only absent ones need a bridge.
func localReceiptPositions(ctx context.Context, tx pgx.Tx, tenant string) (map[uint64]bool, error) {
	rows, err := tx.Query(ctx, `SELECT position FROM synthetic_control_acknowledgments WHERE tenant_id=$1 AND kind='recovery_attestation'`, tenant)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[uint64]bool{}
	for rows.Next() {
		var pos uint64
		if err := rows.Scan(&pos); err != nil {
			return nil, err
		}
		out[pos] = true
	}
	return out, rows.Err()
}

// historicalReplayDigest verifies the append-only prepared/progress history for
// one completed recovery and returns a digest of the exact authenticated rows.
func historicalReplayDigest(chain []authority.Record, recoveryID string, attestationPosition uint64) (authority.Digest, error) {
	return authority.HistoricalReplayDigest(chain, recoveryID, attestationPosition)
}

// buildHistoricalCompletionBridge authenticates completions whose local S6
// receipts are absent from the current image and returns the bridge bound by
// a later attestation. Completions whose attestation position carries a
// local receipt row (localReceipts) are NOT bridged: the ordinary C8 ledger
// already binds them locally, and unrelated later governing changes may have
// legitimately moved the current projected digest away from their historical
// post-state. Their tuple/root-chain integrity is still authenticated.
func buildHistoricalCompletionBridge(chain []authority.Record, current authority.Digest, localReceipts map[uint64]bool) (json.RawMessage, error) {
	var bridge authority.HistoricalCompletionBridge
	bridge.Version = "pp10-historical-completion-bridge-v1"
	bridge.CurrentProjectedDigest = current
	priorRoot := authority.Digest{}
	for _, rec := range chain {
		if rec.Kind != authority.KindRecoveryComplete {
			continue
		}
		var completion authority.RecoveryCompletePayload
		if err := json.Unmarshal(rec.Payload, &completion); err != nil {
			return nil, errors.New("historical completion payload is malformed")
		}
		tuple := authority.CompletionTuple{RecoveryID: completion.RecoveryID, FenceID: completion.FenceID, AttestationPosition: completion.AttestationPosition, AttestationDigest: completion.AttestationDigest, CompletionID: completion.CompletionID, ReceiptDigest: completion.ReceiptDigest, AuditID: completion.AuditID, ImageGeneration: completion.ImageGeneration}
		if completion.FenceID == "" || completion.Generation == 0 || completion.ImageGeneration == "" || completion.PriorRoot != priorRoot || authority.CompletionReceiptDigest(tuple) != completion.ReceiptDigest || authority.FoldRoot(priorRoot, tuple) != completion.NewRoot {
			return nil, errors.New("historical completion tuple or root chain is invalid")
		}
		priorRoot = completion.NewRoot
		var attRec *authority.Record
		for i := range chain {
			if chain[i].Position == completion.AttestationPosition && chain[i].Digest == completion.AttestationDigest && chain[i].Kind == authority.KindRecoveryAttestation {
				x := chain[i]
				attRec = &x
			}
		}
		if attRec == nil {
			return nil, errors.New("historical completion attestation link is absent")
		}
		var att authority.RecoveryAttestationPayload
		if json.Unmarshal(attRec.Payload, &att) != nil || att.RecoveryID != completion.RecoveryID || att.Generation != completion.Generation || att.FenceID != completion.FenceID {
			return nil, errors.New("historical completion does not bind its exact attestation")
		}
		if localReceipts[attRec.Position] {
			// The exact post-state equality requirement below belongs to the
			// bridge semantics (proving the rolled-back image reproduces the
			// historical post-state). A completion whose local receipt is
			// present is covered by the ordinary C8 ledger instead, so it is
			// not bridged even when later governing changes moved the digest.
			continue
		}
		if att.PostRecoveryDigest != current {
			return nil, errors.New("historical post-state differs from the current projected image")
		}
		replayDigest, err := historicalReplayDigest(chain, completion.RecoveryID, attRec.Position)
		if err != nil {
			return nil, fmt.Errorf("historical completion replay history: %w", err)
		}
		bridge.Completions = append(bridge.Completions, authority.HistoricalCompletionBridgeEntry{
			RecoveryID: completion.RecoveryID, FenceID: completion.FenceID,
			AttestationPosition: attRec.Position, AttestationDigest: attRec.Digest,
			CompletionSlot: rec.Slot, CompletionDigest: rec.Digest,
			CompletionReceipt: completion.ReceiptDigest, CompletionRoot: completion.NewRoot,
			ReplayHistoryDigest: replayDigest, PostRecoveryDigest: att.PostRecoveryDigest,
		})
	}
	if len(bridge.Completions) == 0 {
		return nil, nil
	}
	return json.Marshal(bridge)
}
