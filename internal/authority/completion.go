// SPDX-License-Identifier: Apache-2.0
package authority

import "encoding/json"

// HistoricalCompletionBridge is an authenticated summary of completions whose
// local PostgreSQL receipts are absent from a restored image. It is carried by
// a later attestation and thereby bound by that attestation's new S6 receipt
// and audit; it never manufactures the missing historical rows.
type HistoricalCompletionBridge struct {
	Version                 string                              `json:"version"`
	CurrentProjectedDigest  Digest                              `json:"current_projected_digest"`
	Completions             []HistoricalCompletionBridgeEntry `json:"completions"`
}

type HistoricalCompletionBridgeEntry struct {
	RecoveryID             string `json:"recovery_id"`
	FenceID                string `json:"fence_id"`
	AttestationPosition    uint64 `json:"attestation_position"`
	AttestationDigest      Digest `json:"attestation_digest"`
	CompletionSlot     uint64 `json:"completion_slot"`
	CompletionDigest       Digest `json:"completion_digest"`
	CompletionReceipt      Digest `json:"completion_receipt"`
	CompletionRoot         Digest `json:"completion_root"`
	ReplayHistoryDigest    Digest `json:"replay_history_digest"`
	PostRecoveryDigest     Digest `json:"post_recovery_digest"`
}

// CompletionReceiptDigest binds the immutable pre-root completion identity.
// ReceiptDigest and AuditID are derived later and excluded to avoid a cycle.
func CompletionReceiptDigest(tuple CompletionTuple) Digest {
	tuple.ReceiptDigest = ZeroDigest
	tuple.AuditID = ""
	encoded, err := json.Marshal(tuple)
	if err != nil {
		return ZeroDigest
	}
	return hash([]byte("pp10-recovery-receipt-v1"), encoded)
}
