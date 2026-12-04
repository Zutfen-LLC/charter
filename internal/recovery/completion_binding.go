// SPDX-License-Identifier: Apache-2.0
package recovery

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/Zutfen-LLC/charter/internal/authority"
	"github.com/Zutfen-LLC/charter/internal/records"
	"github.com/jackc/pgx/v5"
)

// completionImageBinding binds a completion to its exact authenticated fence,
// admitted generation/lineage and actual database identity. The value is fixed
// before S6; a retry uses the committed original, never a new image binding.
func (s *Service) completionImageBinding(ctx context.Context, tx pgx.Tx, tenant, id string, generation uint64, att *authority.Record) (string, string, error) {
	var p authority.RecoveryAttestationPayload
	if json.Unmarshal(att.Payload, &p) != nil || p.RecoveryID != id || p.Generation != generation || p.FenceID == "" {
		return "", "", errors.New("completion attestation lacks exact fence/generation")
	}
	admission, err := s.recoveryAdmission(ctx, tenant, id, generation)
	if err != nil {
		return "", "", err
	}
	lineage := p.NewLineage
	if lineage == authority.ZeroDigest {
		lineage = admission.PriorLineage
	}
	if lineage == authority.ZeroDigest {
		return "", "", errors.New("completion image has no admitted lineage")
	}
	var systemID, database, schema string
	if err := tx.QueryRow(ctx, `SELECT system_identifier::text,current_database(),current_schema() FROM pg_control_system()`).Scan(&systemID, &database, &schema); err != nil {
		return "", "", err
	}
	encoded, err := json.Marshal([]any{"pp10-recovery-image-v1", s.AC.Deployment(), tenant, id, generation, p.FenceID, lineage, systemID, database, schema})
	if err != nil {
		return "", "", err
	}
	return p.FenceID, digest(encoded).String(), nil
}

// completedRecoveryReadback is read-only exact retry, never a new append or
// acknowledgment. A genuinely later active owner cannot be bypassed by an old
// completion, and an advanced ordinary head must prove its current image.
func (s *Service) completedRecoveryReadback(ctx context.Context, tenant, id string, generation uint64, att, completion *authority.Record, head authority.HeadInfo, chain []authority.Record) error {
	if err := s.AC.VerifyChain(chain, head); err != nil {
		return err
	}
	if head.ControlSlot.Kind != "" || head.RecoveryActive {
		return errors.New("historical completion cannot bypass an active control owner")
	}
	var p authority.RecoveryCompletePayload
	if json.Unmarshal(completion.Payload, &p) != nil || p.RecoveryID != id || p.Generation != generation || p.AttestationPosition != att.Position || p.AttestationDigest != att.Digest || p.FenceID == "" || p.ImageGeneration == "" {
		return errors.New("historical completion binding mismatch")
	}
	var ap authority.RecoveryAttestationPayload
	if json.Unmarshal(att.Payload, &ap) != nil || ap.FenceID != p.FenceID || ap.Generation != generation {
		return errors.New("completion does not bind its authenticated fence")
	}
	tx, err := s.PG.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	var locked bool
	if err := tx.QueryRow(ctx, `SELECT true FROM tenants WHERE id=$1 FOR NO KEY UPDATE`, tenant).Scan(&locked); err != nil {
		return err
	}
	var encoded, recordDigest, receiptDigest, root []byte
	var audit int64
	if err := tx.QueryRow(ctx, `SELECT completion_payload,record_digest,receipt_digest,completion_root,audit_id FROM synthetic_control_acknowledgments WHERE tenant_id=$1 AND kind='recovery_attestation' AND position=$2`, tenant, att.Position).Scan(&encoded, &recordDigest, &receiptDigest, &root, &audit); err != nil {
		return err
	}
	var local authority.RecoveryCompletePayload
	if json.Unmarshal(encoded, &local) != nil || local != p || !equalBytes(recordDigest, p.AttestationDigest[:]) || !equalBytes(receiptDigest, p.ReceiptDigest[:]) || !equalBytes(root, p.NewRoot[:]) || fmt.Sprint(audit) != p.AuditID {
		return errors.New("historical completion receipt tuple mismatch")
	}
	var auditMatches bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM synthetic_recovery_audit WHERE tenant_id=$1 AND id=$2 AND action='completion' AND outcome='allow' AND detail_digest=$3)`, tenant, audit, p.ReceiptDigest[:]).Scan(&auditMatches); err != nil || !auditMatches {
		return errors.New("historical completion audit missing or mismatched")
	}
	var position, acked uint64
	var ackDigest, completionRoot []byte
	if err := tx.QueryRow(ctx, `SELECT position,acked_position,acked_digest,completion_root FROM synthetic_authority_position WHERE tenant_id=$1`, tenant).Scan(&position, &acked, &ackDigest, &completionRoot); err != nil {
		return err
	}
	if position != head.AuthorityHead || acked != head.AuthorityHead || !equalBytes(ackDigest, head.AuthorityHeadDigest[:]) || !equalBytes(completionRoot, head.CompletionRoot[:]) {
		return errors.New("historical completion cannot prove current acknowledged image")
	}
	var current *authority.Record
	for i := range chain {
		if chain[i].Position == position {
			current = &chain[i]
		}
	}
	if current == nil || current.Digest != head.AuthorityHeadDigest {
		return errors.New("current positioned record absent from verified history")
	}
	gov, err := records.GoverningDigest(ctx, tx, tenant)
	if err != nil || gov != current.GoverningDigest {
		return errors.New("historical completion current governing rows mismatch")
	}
	if err := records.VerifyCommittedCompletionHistory(ctx, tx, tenant, chain, head); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
