-- PP10's isolated synthetic inspection authority. No backfill, no legacy
-- credential or lifecycle changes, and no production composition.
CREATE TABLE IF NOT EXISTS synthetic_preserve_duties (
    tenant_id uuid NOT NULL REFERENCES tenants(id),
    matter_id uuid NOT NULL,
    actor_id uuid NOT NULL,
    active boolean NOT NULL DEFAULT true,
    PRIMARY KEY (tenant_id, matter_id, actor_id),
    FOREIGN KEY (actor_id, tenant_id) REFERENCES users(id, tenant_id)
);

CREATE TABLE IF NOT EXISTS synthetic_inspection_policy_revisions (
    tenant_id uuid NOT NULL REFERENCES tenants(id),
    matter_id uuid NOT NULL,
    project_id uuid NOT NULL,
    revision bigint NOT NULL CHECK (revision > 0),
    prior_revision bigint NOT NULL CHECK (prior_revision = revision - 1),
    editor_id uuid NOT NULL,
    approvers uuid[] NOT NULL CHECK (cardinality(approvers) <= 32),
    reviewers uuid[] NOT NULL CHECK (cardinality(reviewers) <= 32),
    max_lifetime_seconds bigint NOT NULL CHECK (max_lifetime_seconds BETWEEN 1 AND 604800),
    escalation text NOT NULL CHECK (escalation IN ('','records_desk','alternate_desk')),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, matter_id, revision),
    FOREIGN KEY (project_id, tenant_id) REFERENCES projects(id, tenant_id),
    FOREIGN KEY (editor_id, tenant_id) REFERENCES users(id, tenant_id)
);

CREATE TABLE IF NOT EXISTS synthetic_inspection_requests (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL REFERENCES tenants(id),
    project_id uuid NOT NULL,
    matter_id uuid NOT NULL,
    turn_id uuid NOT NULL,
    hold_id uuid NOT NULL REFERENCES holds(id),
    scope_epoch bigint NOT NULL CHECK (scope_epoch > 0),
    reviewer_id uuid NOT NULL,
    sponsor_id uuid NOT NULL,
    purpose text NOT NULL CHECK (length(purpose) BETWEEN 1 AND 500),
    selection_digest bytea NOT NULL CHECK (octet_length(selection_digest)=32),
    policy_revision bigint NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    grant_id uuid UNIQUE,
    approver_id uuid,
    approval_revision bigint,
    approved_at timestamptz,
    expires_at timestamptz,
    revoked_at timestamptz,
    CHECK ((grant_id IS NULL AND approver_id IS NULL AND approval_revision IS NULL AND approved_at IS NULL AND expires_at IS NULL)
        OR (grant_id IS NOT NULL AND approver_id IS NOT NULL AND approval_revision IS NOT NULL AND approved_at IS NOT NULL AND expires_at IS NOT NULL)),
    CHECK (approver_id IS NULL OR (approver_id <> sponsor_id AND approver_id <> reviewer_id)),
    CHECK (expires_at IS NULL OR expires_at > approved_at),
    UNIQUE (tenant_id, id),
    FOREIGN KEY (project_id, tenant_id) REFERENCES projects(id, tenant_id),
    FOREIGN KEY (reviewer_id, tenant_id) REFERENCES users(id, tenant_id),
    FOREIGN KEY (sponsor_id, tenant_id) REFERENCES users(id, tenant_id),
    FOREIGN KEY (approver_id, tenant_id) REFERENCES users(id, tenant_id),
    FOREIGN KEY (tenant_id, matter_id, policy_revision) REFERENCES synthetic_inspection_policy_revisions(tenant_id, matter_id, revision),
    FOREIGN KEY (tenant_id, matter_id, approval_revision) REFERENCES synthetic_inspection_policy_revisions(tenant_id, matter_id, revision)
);

CREATE TABLE IF NOT EXISTS synthetic_inspection_audit (
    audit_id bigserial PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES tenants(id),
    matter_id uuid NOT NULL,
    actor_id uuid NOT NULL,
    action text NOT NULL CHECK (action IN ('policy_edit','request','approve','revoke','use','deny')),
    request_id uuid,
    grant_id uuid,
    prior_revision bigint,
    policy_revision bigint,
    selection_digest bytea CHECK (octet_length(selection_digest)=32),
    outcome text NOT NULL CHECK (outcome IN ('allow','deny','unknown')),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    FOREIGN KEY (actor_id, tenant_id) REFERENCES users(id, tenant_id)
);

CREATE OR REPLACE FUNCTION synthetic_inspection_audit_immutable() RETURNS trigger
LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'synthetic inspection audit is append only'; END $$;
DROP TRIGGER IF EXISTS synthetic_inspection_audit_no_update ON synthetic_inspection_audit;
CREATE TRIGGER synthetic_inspection_audit_no_update BEFORE UPDATE OR DELETE ON synthetic_inspection_audit
FOR EACH ROW EXECUTE FUNCTION synthetic_inspection_audit_immutable();
DROP TRIGGER IF EXISTS synthetic_inspection_audit_no_truncate ON synthetic_inspection_audit;
CREATE TRIGGER synthetic_inspection_audit_no_truncate BEFORE TRUNCATE ON synthetic_inspection_audit
FOR EACH STATEMENT EXECUTE FUNCTION synthetic_inspection_audit_immutable();

-- An ordinary migration need not provision a lab role: a bootstrap owner may
-- be unable to create cluster roles. No fallback role may serve the lab.
REVOKE ALL ON synthetic_preserve_duties, synthetic_inspection_policy_revisions,
  synthetic_inspection_requests, synthetic_inspection_audit FROM PUBLIC;
REVOKE ALL ON SEQUENCE synthetic_inspection_audit_audit_id_seq FROM PUBLIC;
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='charter_synthetic_inspection') THEN
    BEGIN
      CREATE ROLE charter_synthetic_inspection NOLOGIN;
    EXCEPTION WHEN insufficient_privilege OR duplicate_object THEN NULL;
    END;
  END IF;
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname='charter_synthetic_inspection') THEN
    GRANT SELECT ON synthetic_preserve_duties TO charter_synthetic_inspection;
    GRANT SELECT, INSERT ON synthetic_inspection_policy_revisions, synthetic_inspection_requests TO charter_synthetic_inspection;
    GRANT INSERT ON synthetic_inspection_audit TO charter_synthetic_inspection;
    GRANT UPDATE (grant_id,approver_id,approval_revision,approved_at,expires_at,revoked_at)
      ON synthetic_inspection_requests TO charter_synthetic_inspection;
    GRANT USAGE ON SEQUENCE synthetic_inspection_audit_audit_id_seq TO charter_synthetic_inspection;
  END IF;
END $$;
