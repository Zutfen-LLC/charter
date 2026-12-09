-- Bind recovery drain evidence to the exact admitted recovery generation.
-- Existing audit history remains untouched and is not retroactively trusted.
ALTER TABLE synthetic_recovery_audit ADD COLUMN IF NOT EXISTS recovery_id text;
ALTER TABLE synthetic_recovery_audit ADD COLUMN IF NOT EXISTS generation bigint;
ALTER TABLE synthetic_recovery_audit ADD COLUMN IF NOT EXISTS evidence_payload bytea;

CREATE INDEX IF NOT EXISTS synthetic_recovery_drain_proof_lookup
    ON synthetic_recovery_audit(tenant_id, recovery_id, generation, id)
    WHERE action = 'drain' AND outcome = 'allow';
