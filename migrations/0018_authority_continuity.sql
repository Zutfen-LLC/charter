-- PP10 #74. Additive authority-continuity schema only: no backfill, no seed,
-- no change to existing rows; immutability and revoke-once triggers are
-- preserved. Constraint widenings use the 0015 NOT VALID + VALIDATE swap so
-- existing rows are never rewritten. Ordinary, evidence, identity and
-- historical profiles receive nothing (fixture grants only, below).
ALTER TABLE instance ADD COLUMN deployment_id text;

-- Per-tenant authority markers (C1/C2/C3). One row per protected tenant,
-- created by the gated composition's first-boot genesis binding (I-5).
CREATE TABLE synthetic_authority_position (
    tenant_id uuid PRIMARY KEY REFERENCES tenants(id),
    position bigint NOT NULL CHECK (position >= 0),
    acked_position bigint NOT NULL CHECK (acked_position >= 0 AND acked_position <= position),
    acked_digest bytea NOT NULL CHECK (octet_length(acked_digest) = 32),
    completion_root bytea NOT NULL DEFAULT '\x0000000000000000000000000000000000000000000000000000000000000000'::bytea
        CHECK (octet_length(completion_root) = 32)
);

-- Pending Phase-1 transitions awaiting acknowledgment (C1, §7.1).
CREATE TABLE synthetic_authority_pending (
    tenant_id uuid NOT NULL REFERENCES tenants(id),
    position bigint NOT NULL,
    kind text NOT NULL CHECK (kind IN ('approve','revoke','epoch_advance')),
    sub_kind text CHECK (sub_kind IS NULL OR sub_kind IN ('disable','re-enable','remap')),
    grant_table text NOT NULL CHECK (grant_table IN ('synthetic_inspection_requests','synthetic_membership_grants','synthetic_read_grants','users','projects')),
    grant_id uuid,
    actor_id uuid NOT NULL,
    project_id uuid,
    matter_id uuid,
    scope text,
    governing_digest bytea NOT NULL CHECK (octet_length(governing_digest) = 32),
    db_binding text,
    intent_id text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, position)
);

-- R6 recovery invalidation markers, one row per invalidated grant (the
-- stale markers included in the canonical governing digest, §9.2).
CREATE TABLE synthetic_grant_invalidations (
    tenant_id uuid NOT NULL REFERENCES tenants(id),
    grant_table text NOT NULL CHECK (grant_table IN ('synthetic_inspection_requests','synthetic_membership_grants','synthetic_read_grants')),
    grant_id uuid NOT NULL,
    recovery_id text NOT NULL,
    reason text NOT NULL CHECK (reason IN ('gap_touched','uncertain')),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, grant_table, grant_id)
);

-- Atomic recovery-step receipts and the local step cursor (§9.4): written
-- in the same commit as the prepared mutation, never updated or deleted.
CREATE TABLE synthetic_recovery_steps (
    tenant_id uuid NOT NULL REFERENCES tenants(id),
    recovery_id text NOT NULL,
    step_id text NOT NULL,
    step_index bigint NOT NULL CHECK (step_index >= 0),
    prepare_digest bytea NOT NULL CHECK (octet_length(prepare_digest) = 32),
    after_digest bytea NOT NULL CHECK (octet_length(after_digest) = 32),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, recovery_id, step_id)
);

-- Guarded control-operation acknowledgments (§7.7 step 4, S6): the target
-- image's proof that the grant or attestation position/digest was committed
-- with a receipt and audit row (C7/C8).
CREATE TABLE synthetic_control_acknowledgments (
    tenant_id uuid NOT NULL REFERENCES tenants(id),
    kind text NOT NULL CHECK (kind IN ('lineage_grant','recovery_attestation')),
    position bigint NOT NULL CHECK (position > 0),
    record_digest bytea NOT NULL CHECK (octet_length(record_digest) = 32),
    receipt_digest bytea NOT NULL CHECK (octet_length(receipt_digest) = 32),
    audit_id bigint,
    completion_root bytea NOT NULL CHECK (octet_length(completion_root) = 32),
    completion_payload jsonb,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, position)
);
-- The serialized completion payload is retained so an interrupted completion
-- (S6 committed, AC append lost) resumes with the EXACT record rather than a
-- re-derived one (Q-21c idempotent resume).
ALTER TABLE synthetic_control_acknowledgments ADD COLUMN IF NOT EXISTS completion_payload jsonb;

-- Append-only recovery audit (S6's audit-before-authority row).
CREATE TABLE synthetic_recovery_audit (
    id bigserial PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES tenants(id),
    action text NOT NULL CHECK (action IN ('admission','drain','capture','fence','replay','invalidate','attestation','completion','refusal')),
    outcome text NOT NULL CHECK (outcome IN ('allow','deny','unknown')),
    actor_id uuid,
    detail_digest bytea CHECK (octet_length(detail_digest) = 32),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

-- Reason classes for the continuity gate (I-1): authority_unproven as
-- unknown; stale/recovery_required as deny. Each widened constraint keeps
-- every existing branch verbatim and only adds the new class.
ALTER TABLE synthetic_inspection_audit DROP CONSTRAINT synthetic_inspection_audit_reason;
ALTER TABLE synthetic_inspection_audit ADD CONSTRAINT synthetic_inspection_audit_reason
CHECK (
    (outcome = 'allow' AND reason_class IS NULL)
    OR (outcome = 'deny' AND reason_class IS NOT NULL AND reason_class IN (
        'authority_invalid', 'selection_mismatch', 'approver_unavailable',
        'independence_required', 'request_not_pending', 'policy_revision_mismatch',
        'grant_expired', 'grant_revoked', 'stale', 'recovery_required'
    ))
    OR (outcome = 'unknown' AND reason_class IS NOT NULL AND reason_class IN ('coverage_unavailable','authority_unproven'))
) NOT VALID;
ALTER TABLE synthetic_inspection_audit VALIDATE CONSTRAINT synthetic_inspection_audit_reason;

ALTER TABLE synthetic_membership_audit DROP CONSTRAINT synthetic_membership_audit_outcome_check;
ALTER TABLE synthetic_membership_audit ADD CONSTRAINT synthetic_membership_audit_outcome_check
CHECK (outcome IN ('allow','deny','unknown')) NOT VALID;
ALTER TABLE synthetic_membership_audit VALIDATE CONSTRAINT synthetic_membership_audit_outcome_check;
ALTER TABLE synthetic_membership_audit DROP CONSTRAINT synthetic_membership_audit_check;
ALTER TABLE synthetic_membership_audit ADD CONSTRAINT synthetic_membership_audit_check
CHECK (
    (outcome='allow' AND reason IS NULL AND request_id IS NOT NULL AND intent_digest IS NOT NULL)
    OR (outcome='deny' AND reason IS NOT NULL AND reason IN ('authority','independence','intent','stale','scope','expired','revoked','recovery_required'))
    OR (outcome='unknown' AND reason IS NOT NULL AND reason IN ('fixture_unavailable','authority_unproven'))
) NOT VALID;
ALTER TABLE synthetic_membership_audit VALIDATE CONSTRAINT synthetic_membership_audit_check;

ALTER TABLE synthetic_read_decisions DROP CONSTRAINT synthetic_read_decisions_outcome_check;
ALTER TABLE synthetic_read_decisions ADD CONSTRAINT synthetic_read_decisions_outcome_check
CHECK (outcome IN ('allow','deny','unknown')) NOT VALID;
ALTER TABLE synthetic_read_decisions VALIDATE CONSTRAINT synthetic_read_decisions_outcome_check;
ALTER TABLE synthetic_read_decisions DROP CONSTRAINT synthetic_read_decisions_check;
ALTER TABLE synthetic_read_decisions ADD CONSTRAINT synthetic_read_decisions_check
CHECK (
    (outcome='allow' AND reason_class IS NULL AND request_id IS NOT NULL AND intent_digest IS NOT NULL
            AND ((action='request')=(grant_id IS NULL)))
    OR (outcome='deny' AND reason_class IS NOT NULL AND reason_class IN ('authority','scope','independence','intent','stale','expired','revoked','cursor','recovery_required')
            AND request_id IS NULL AND grant_id IS NULL AND intent_digest IS NULL)
    OR (outcome='unknown' AND reason_class IS NOT NULL AND reason_class='authority_unproven'
            AND request_id IS NULL AND grant_id IS NULL AND intent_digest IS NULL)
) NOT VALID;
ALTER TABLE synthetic_read_decisions VALIDATE CONSTRAINT synthetic_read_decisions_check;

-- Immutability: the recovery ledgers and acknowledgments are append-only;
-- the authority markers advance monotonically and never rewind or delete.
CREATE FUNCTION synthetic_authority_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'authority continuity ledger is immutable'; END $$;
CREATE FUNCTION synthetic_authority_forward() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id THEN
        RAISE EXCEPTION 'authority markers are tenant-bound';
    END IF;
    IF NEW.position < OLD.position OR NEW.acked_position < OLD.acked_position
       OR NEW.acked_position > NEW.position THEN
        RAISE EXCEPTION 'authority markers never rewind';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER authority_position_forward BEFORE UPDATE ON synthetic_authority_position
    FOR EACH ROW EXECUTE FUNCTION synthetic_authority_forward();
CREATE TRIGGER authority_position_no_delete BEFORE DELETE OR TRUNCATE ON synthetic_authority_position
    FOR EACH STATEMENT EXECUTE FUNCTION synthetic_authority_immutable();
CREATE TRIGGER authority_pending_immutable BEFORE UPDATE ON synthetic_authority_pending
    FOR EACH STATEMENT EXECUTE FUNCTION synthetic_authority_immutable();
CREATE TRIGGER grant_invalidation_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON synthetic_grant_invalidations
    FOR EACH STATEMENT EXECUTE FUNCTION synthetic_authority_immutable();
CREATE TRIGGER recovery_step_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON synthetic_recovery_steps
    FOR EACH STATEMENT EXECUTE FUNCTION synthetic_authority_immutable();
CREATE TRIGGER control_ack_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON synthetic_control_acknowledgments
    FOR EACH STATEMENT EXECUTE FUNCTION synthetic_authority_immutable();
CREATE TRIGGER recovery_audit_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON synthetic_recovery_audit
    FOR EACH STATEMENT EXECUTE FUNCTION synthetic_authority_immutable();
REVOKE ALL ON FUNCTION synthetic_authority_immutable() FROM PUBLIC;

REVOKE ALL ON synthetic_authority_position, synthetic_authority_pending, synthetic_grant_invalidations,
    synthetic_recovery_steps, synthetic_control_acknowledgments, synthetic_recovery_audit FROM PUBLIC;
REVOKE ALL ON SEQUENCE synthetic_recovery_audit_id_seq FROM PUBLIC;

-- Fixture ACL extension, following the 0014 pattern: the serving fixture
-- reads markers, writes pending/ack/audit rows; a distinct guarded recovery
-- writer (D-8, §9.4) owns the recovery ledgers and prepared mutations.
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='charter_synthetic_inspection') THEN
    BEGIN
      CREATE ROLE charter_synthetic_inspection NOLOGIN;
    EXCEPTION WHEN insufficient_privilege OR duplicate_object THEN NULL;
    END;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='charter_synthetic_recovery') THEN
    BEGIN
      CREATE ROLE charter_synthetic_recovery NOLOGIN;
    EXCEPTION WHEN insufficient_privilege OR duplicate_object THEN NULL;
    END;
  END IF;
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname='charter_synthetic_inspection') THEN
    GRANT SELECT ON synthetic_authority_position, synthetic_authority_pending, synthetic_grant_invalidations,
        synthetic_recovery_steps, synthetic_control_acknowledgments, synthetic_recovery_audit TO charter_synthetic_inspection;
    GRANT INSERT, UPDATE (position, acked_position, acked_digest, completion_root) ON synthetic_authority_position TO charter_synthetic_inspection;
    GRANT INSERT, DELETE ON synthetic_authority_pending TO charter_synthetic_inspection;
    -- The gate's tenant-scoped refusal ledger (unknown/authority_unproven).
    GRANT INSERT ON synthetic_recovery_audit TO charter_synthetic_inspection;
    GRANT USAGE ON SEQUENCE synthetic_recovery_audit_id_seq TO charter_synthetic_inspection;
  END IF;
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname='charter_synthetic_recovery') THEN
    GRANT SELECT ON synthetic_authority_position, synthetic_authority_pending, synthetic_grant_invalidations,
        synthetic_recovery_steps, synthetic_control_acknowledgments, synthetic_recovery_audit,
        synthetic_inspection_requests, synthetic_membership_grants, synthetic_read_grants,
        synthetic_inspection_audit, synthetic_membership_audit, synthetic_read_decisions,
        users, projects, tenants, instance TO charter_synthetic_recovery;
    GRANT INSERT, UPDATE (position, acked_position, acked_digest, completion_root) ON synthetic_authority_position TO charter_synthetic_recovery;
    GRANT INSERT, DELETE ON synthetic_authority_pending TO charter_synthetic_recovery;
    GRANT INSERT ON synthetic_grant_invalidations, synthetic_recovery_steps, synthetic_control_acknowledgments,
        synthetic_recovery_audit TO charter_synthetic_recovery;
    GRANT USAGE ON SEQUENCE synthetic_recovery_audit_id_seq TO charter_synthetic_recovery;
    GRANT UPDATE (revoked_at) ON synthetic_inspection_requests, synthetic_membership_grants, synthetic_read_grants TO charter_synthetic_recovery;
    GRANT UPDATE (protected_membership_epoch) ON users TO charter_synthetic_recovery;
    GRANT UPDATE (matter_id, protected_membership_epoch) ON projects TO charter_synthetic_recovery;
    -- The guarded writer takes the same tenant fence as the serving path
    -- (SELECT ... FOR NO KEY UPDATE requires an UPDATE privilege).
    GRANT UPDATE (name) ON tenants TO charter_synthetic_recovery;
    GRANT UPDATE (deployment_id) ON instance TO charter_synthetic_recovery;
  END IF;
END $$;
