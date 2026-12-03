-- PP10 #67: additive, disposable protected workspace authority. No legacy
-- role grants, backfill, or ordinary membership writes. The lab bootstrap
-- explicitly grants only the membership profile's allowlisted privileges.
CREATE TABLE synthetic_membership_policies (
    tenant_id uuid NOT NULL,
    project_id uuid NOT NULL,
    matter_id uuid NOT NULL,
    sponsors uuid[] NOT NULL CHECK (cardinality(sponsors) BETWEEN 1 AND 32 AND array_position(sponsors,NULL) IS NULL),
    owners uuid[] NOT NULL CHECK (cardinality(owners) BETWEEN 1 AND 32 AND array_position(owners,NULL) IS NULL),
    revokers uuid[] NOT NULL CHECK (cardinality(revokers) <= 32 AND array_position(revokers,NULL) IS NULL),
    max_seconds bigint NOT NULL CHECK (max_seconds BETWEEN 1 AND 604800),
    PRIMARY KEY (tenant_id,project_id),
    UNIQUE (tenant_id,project_id,matter_id),
    FOREIGN KEY (project_id,tenant_id) REFERENCES projects(id,tenant_id)
);
CREATE TABLE synthetic_membership_documents (
    tenant_id uuid NOT NULL,
    project_id uuid NOT NULL,
    matter_id uuid NOT NULL,
    title text NOT NULL CHECK (octet_length(title) BETWEEN 1 AND 256),
    body text NOT NULL CHECK (octet_length(body) BETWEEN 1 AND 16384),
    PRIMARY KEY (tenant_id,project_id,matter_id),
    FOREIGN KEY (tenant_id,project_id,matter_id) REFERENCES synthetic_membership_policies(tenant_id,project_id,matter_id)
);
CREATE TABLE synthetic_membership_requests (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL,
    project_id uuid NOT NULL,
    matter_id uuid NOT NULL,
    proposer_id uuid NOT NULL,
    proposer_epoch bigint NOT NULL CHECK (proposer_epoch >= 0),
    subject_id uuid NOT NULL,
    subject_epoch bigint NOT NULL CHECK (subject_epoch >= 0),
    mapping_epoch bigint NOT NULL CHECK (mapping_epoch >= 0),
    operation text NOT NULL CHECK (operation IN ('read','summary')),
    purpose text NOT NULL CHECK (octet_length(purpose) BETWEEN 1 AND 256),
    lifetime_seconds bigint NOT NULL CHECK (lifetime_seconds BETWEEN 1 AND 604800),
    intent_digest bytea NOT NULL CHECK (octet_length(intent_digest)=32),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (tenant_id,id),
    UNIQUE (tenant_id,id,proposer_id,subject_id),
    FOREIGN KEY (tenant_id,project_id,matter_id) REFERENCES synthetic_membership_policies(tenant_id,project_id,matter_id),
    FOREIGN KEY (proposer_id,tenant_id) REFERENCES users(id,tenant_id),
    FOREIGN KEY (subject_id,tenant_id) REFERENCES users(id,tenant_id)
);
-- Each grant is one effective membership entry, not an ordinary workspace
-- grant. Its exact scope is the immutable, tenant-bound request it approves.
CREATE TABLE synthetic_membership_grants (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL,
    request_id uuid NOT NULL UNIQUE,
    proposer_id uuid NOT NULL,
    subject_id uuid NOT NULL,
    approver_id uuid NOT NULL CHECK (approver_id <> proposer_id AND approver_id <> subject_id),
    approver_epoch bigint NOT NULL CHECK (approver_epoch >= 0),
    approved_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL CHECK (expires_at > approved_at),
    revoked_at timestamptz CHECK (revoked_at >= approved_at),
    UNIQUE (tenant_id,id),
    FOREIGN KEY (tenant_id,request_id,proposer_id,subject_id)
      REFERENCES synthetic_membership_requests(tenant_id,id,proposer_id,subject_id),
    FOREIGN KEY (approver_id,tenant_id) REFERENCES users(id,tenant_id)
);
CREATE TABLE synthetic_membership_audit (
    id bigserial PRIMARY KEY,
    tenant_id uuid NOT NULL,
    project_id uuid NOT NULL,
    matter_id uuid NOT NULL,
    actor_id uuid NOT NULL,
    action text NOT NULL CHECK (action IN ('request','approve','revoke','use')),
    outcome text NOT NULL CHECK (outcome IN ('allow','deny','unknown')),
    reason text,
    request_id uuid,
    grant_id uuid,
    intent_digest bytea CHECK (octet_length(intent_digest)=32),
    decided_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CHECK ((outcome='allow' AND reason IS NULL AND request_id IS NOT NULL AND intent_digest IS NOT NULL
            AND ((action='request')=(grant_id IS NULL))) OR
           (outcome='deny' AND reason IS NOT NULL AND reason IN ('authority','independence','intent','stale','scope','expired','revoked')
            AND request_id IS NULL AND grant_id IS NULL AND intent_digest IS NULL) OR
           (outcome='unknown' AND reason IS NOT NULL AND reason='fixture_unavailable'
            AND request_id IS NULL AND grant_id IS NULL AND intent_digest IS NULL)),
    FOREIGN KEY (tenant_id,project_id,matter_id) REFERENCES synthetic_membership_policies(tenant_id,project_id,matter_id),
    FOREIGN KEY (actor_id,tenant_id) REFERENCES users(id,tenant_id),
    FOREIGN KEY (tenant_id,request_id) REFERENCES synthetic_membership_requests(tenant_id,id),
    FOREIGN KEY (tenant_id,grant_id) REFERENCES synthetic_membership_grants(tenant_id,id)
);
CREATE FUNCTION synthetic_membership_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'synthetic membership records are immutable'; END $$;
CREATE TRIGGER membership_policy_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON synthetic_membership_policies
FOR EACH STATEMENT EXECUTE FUNCTION synthetic_membership_immutable();
CREATE TRIGGER membership_request_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON synthetic_membership_requests
FOR EACH STATEMENT EXECUTE FUNCTION synthetic_membership_immutable();
CREATE TRIGGER membership_document_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON synthetic_membership_documents
FOR EACH STATEMENT EXECUTE FUNCTION synthetic_membership_immutable();
CREATE TRIGGER membership_grant_no_delete BEFORE DELETE OR TRUNCATE ON synthetic_membership_grants
FOR EACH STATEMENT EXECUTE FUNCTION synthetic_membership_immutable();
CREATE TRIGGER membership_audit_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON synthetic_membership_audit
FOR EACH STATEMENT EXECUTE FUNCTION synthetic_membership_immutable();
CREATE FUNCTION synthetic_membership_revoke_once() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.revoked_at IS NOT NULL OR NEW.revoked_at IS NULL OR
       (to_jsonb(OLD)-'revoked_at') IS DISTINCT FROM (to_jsonb(NEW)-'revoked_at') THEN
        RAISE EXCEPTION 'synthetic membership grant only permits first revocation';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER membership_grant_revoke_once BEFORE UPDATE ON synthetic_membership_grants
FOR EACH ROW EXECUTE FUNCTION synthetic_membership_revoke_once();

-- Give disable/re-enable and mapping changes durable negative authority even
-- if nobody attempts a read between the transitions. The invoker trigger
-- acquires the same tenant fence as the release transaction. The application
-- never takes a conflicting user/project lock while holding the tenant fence.
ALTER TABLE users ADD COLUMN protected_membership_epoch bigint NOT NULL DEFAULT 0;
ALTER TABLE projects ADD COLUMN protected_membership_epoch bigint NOT NULL DEFAULT 0;
CREATE FUNCTION synthetic_membership_advance_epoch() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE changed boolean;
BEGIN
    NEW.protected_membership_epoch := OLD.protected_membership_epoch;
    IF TG_TABLE_NAME='users' THEN
        changed := NEW.disabled_at IS DISTINCT FROM OLD.disabled_at;
    ELSE
        changed := NEW.matter_id IS DISTINCT FROM OLD.matter_id;
    END IF;
    IF changed AND EXISTS (SELECT 1 FROM instance WHERE singleton AND deployment_mode='pp10-synthetic-membership') THEN
        PERFORM 1 FROM tenants WHERE id=OLD.tenant_id FOR NO KEY UPDATE;
        NEW.protected_membership_epoch := OLD.protected_membership_epoch + 1;
    END IF;
    RETURN NEW;
END $$;
DO $$ BEGIN
    EXECUTE format('ALTER FUNCTION synthetic_membership_advance_epoch() SET search_path TO pg_catalog, %I, pg_temp', current_schema());
END $$;
CREATE TRIGGER membership_user_epoch BEFORE UPDATE OF disabled_at,protected_membership_epoch ON users
FOR EACH ROW EXECUTE FUNCTION synthetic_membership_advance_epoch();
CREATE TRIGGER membership_project_epoch BEFORE UPDATE OF matter_id,protected_membership_epoch ON projects
FOR EACH ROW EXECUTE FUNCTION synthetic_membership_advance_epoch();

REVOKE ALL ON synthetic_membership_policies, synthetic_membership_documents, synthetic_membership_requests,
    synthetic_membership_grants, synthetic_membership_audit FROM PUBLIC;
REVOKE ALL ON SEQUENCE synthetic_membership_audit_id_seq FROM PUBLIC;
REVOKE ALL ON FUNCTION synthetic_membership_immutable(), synthetic_membership_revoke_once(), synthetic_membership_advance_epoch() FROM PUBLIC;
