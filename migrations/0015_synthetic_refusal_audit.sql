-- Preserve the 0014 audit bytes, including any historical escalation
-- denials. NOT VALID exempts existing rows only; new decisions must carry
-- a bounded reason class unless they are allows. No grants are changed.
ALTER TABLE synthetic_inspection_audit ADD COLUMN reason_class text;
ALTER TABLE synthetic_inspection_audit ADD CONSTRAINT synthetic_inspection_audit_reason
CHECK (
    (outcome = 'allow' AND reason_class IS NULL)
    OR (outcome = 'deny' AND reason_class IS NOT NULL AND reason_class IN (
        'authority_invalid', 'selection_mismatch', 'approver_unavailable',
        'independence_required', 'request_not_pending', 'policy_revision_mismatch',
        'grant_expired', 'grant_revoked'
    ))
    OR (outcome = 'unknown' AND reason_class IS NOT NULL AND reason_class = 'coverage_unavailable')
) NOT VALID;
