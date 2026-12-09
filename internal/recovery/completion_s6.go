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

// readS6Completion is a fresh fenced committed-state inspection after an
// uncertain S6 outcome. A payload blob alone is not a receipt/audit/root proof.
func (s *Service) readS6Completion(ctx context.Context, tenant, id string, generation uint64, att *authority.Record) (authority.RecoveryCompletePayload, error) {
	var zero authority.RecoveryCompletePayload
	tx, err := s.PG.Begin(ctx)
	if err != nil {
		return zero, err
	}
	defer tx.Rollback(ctx)
	var locked bool
	if err := tx.QueryRow(ctx, `SELECT true FROM tenants WHERE id=$1 FOR NO KEY UPDATE`, tenant).Scan(&locked); err != nil {
		return zero, err
	}
	head, err := s.AC.Head(ctx, tenant)
	if err != nil {
		return zero, err
	}
	if head.ControlSlot.Kind != "recovery" || head.ControlSlot.ID != id || head.ControlSlot.Generation != generation || head.ControlSlot.Stage != "attested" {
		return zero, errors.New("S6 retry does not own the exact attested generation")
	}
	var cp authority.RecoveryCompletePayload
	var ap authority.RecoveryAttestationPayload
	var encoded, recordDigest, receiptDigest, root []byte
	var audit int64
	if err := tx.QueryRow(ctx, `SELECT completion_payload,record_digest,receipt_digest,completion_root,audit_id FROM synthetic_control_acknowledgments WHERE tenant_id=$1 AND kind='recovery_attestation' AND position=$2`, tenant, att.Position).Scan(&encoded, &recordDigest, &receiptDigest, &root, &audit); err != nil {
		return zero, err
	}
	if json.Unmarshal(encoded, &cp) != nil || json.Unmarshal(att.Payload, &ap) != nil {
		return zero, errors.New("S6 receipt payload malformed")
	}
	if cp.RecoveryID != id || cp.Generation != generation || cp.FenceID == "" || cp.FenceID != ap.FenceID || cp.ImageGeneration == "" || cp.AttestationPosition != att.Position || cp.AttestationDigest != att.Digest || cp.CompletionID == "" || !equalBytes(recordDigest, cp.AttestationDigest[:]) || !equalBytes(receiptDigest, cp.ReceiptDigest[:]) || !equalBytes(root, cp.NewRoot[:]) || fmt.Sprint(audit) != cp.AuditID {
		return zero, errors.New("S6 committed tuple does not bind exact attestation/receipt/audit")
	}
	tuple := authority.CompletionTuple{RecoveryID: cp.RecoveryID, FenceID: cp.FenceID, AttestationPosition: cp.AttestationPosition, AttestationDigest: cp.AttestationDigest, CompletionID: cp.CompletionID, ReceiptDigest: cp.ReceiptDigest, AuditID: cp.AuditID, ImageGeneration: cp.ImageGeneration}
	if cp.PriorRoot != head.CompletionRoot || authority.FoldRoot(cp.PriorRoot, tuple) != cp.NewRoot || authority.CompletionReceiptDigest(tuple) != cp.ReceiptDigest {
		return zero, errors.New("S6 deterministic receipt/root mismatch")
	}
	var auditMatches bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM synthetic_recovery_audit WHERE tenant_id=$1 AND id=$2 AND action='completion' AND outcome='allow' AND detail_digest=$3)`, tenant, audit, cp.ReceiptDigest[:]).Scan(&auditMatches); err != nil || !auditMatches {
		return zero, errors.New("S6 committed completion audit missing or mismatched")
	}
	var position, acked uint64
	var ackDigest, completionRoot []byte
	if err := tx.QueryRow(ctx, `SELECT position,acked_position,acked_digest,completion_root FROM synthetic_authority_position WHERE tenant_id=$1`, tenant).Scan(&position, &acked, &ackDigest, &completionRoot); err != nil {
		return zero, err
	}
	if position != att.Position || acked != att.Position || !equalBytes(ackDigest, att.Digest[:]) || !equalBytes(completionRoot, cp.NewRoot[:]) {
		return zero, errors.New("S6 acknowledgment/root not exact")
	}
	gov, err := records.GoverningDigest(ctx, tx, tenant)
	if err != nil || gov != att.GoverningDigest {
		return zero, errors.New("S6 governing image drift")
	}
	if err := tx.Commit(ctx); err != nil {
		return zero, err
	}
	return cp, nil
}
