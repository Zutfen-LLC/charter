-- PP10 #69. Additive fixture schema only. No seed data, role grants or
-- changes to the inspection, workspace or historical profiles.
CREATE TABLE synthetic_read_policies (
    tenant_id uuid NOT NULL,
    project_id uuid NOT NULL,
    matter_id uuid NOT NULL,
    sponsors uuid[] NOT NULL CHECK (cardinality(sponsors) BETWEEN 1 AND 32 AND array_position(sponsors,NULL) IS NULL),
    owners uuid[] NOT NULL CHECK (cardinality(owners) BETWEEN 1 AND 32 AND array_position(owners,NULL) IS NULL),
    revokers uuid[] NOT NULL CHECK (cardinality(revokers) <= 32 AND array_position(revokers,NULL) IS NULL),
    max_seconds bigint NOT NULL CHECK (max_seconds BETWEEN 1 AND 604800),
    PRIMARY KEY (tenant_id,project_id,matter_id),
    FOREIGN KEY (project_id,tenant_id) REFERENCES projects(id,tenant_id)
);
CREATE TABLE synthetic_read_requests (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL,
    project_id uuid NOT NULL,
    matter_id uuid NOT NULL,
    sponsor_id uuid NOT NULL,
    sponsor_epoch bigint NOT NULL CHECK (sponsor_epoch >= 0),
    reader_id uuid NOT NULL,
    reader_epoch bigint NOT NULL CHECK (reader_epoch >= 0),
    mapping_epoch bigint NOT NULL CHECK (mapping_epoch >= 0),
    projection text NOT NULL CHECK (projection IN ('lifecycle','audit')),
    purpose text NOT NULL CHECK (octet_length(purpose) BETWEEN 1 AND 256),
    lifetime_seconds bigint NOT NULL CHECK (lifetime_seconds BETWEEN 1 AND 604800),
    intent_digest bytea NOT NULL CHECK (octet_length(intent_digest)=32),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (tenant_id,id),
    UNIQUE (tenant_id,id,sponsor_id,reader_id),
    FOREIGN KEY (tenant_id,project_id,matter_id) REFERENCES synthetic_read_policies(tenant_id,project_id,matter_id),
    FOREIGN KEY (sponsor_id,tenant_id) REFERENCES users(id,tenant_id),
    FOREIGN KEY (reader_id,tenant_id) REFERENCES users(id,tenant_id)
);
CREATE TABLE synthetic_read_grants (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL,
    request_id uuid NOT NULL UNIQUE,
    sponsor_id uuid NOT NULL,
    reader_id uuid NOT NULL,
    owner_id uuid NOT NULL CHECK (owner_id <> sponsor_id AND owner_id <> reader_id),
    owner_epoch bigint NOT NULL CHECK (owner_epoch >= 0),
    approved_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL CHECK (expires_at > approved_at),
    revoked_at timestamptz CHECK (revoked_at >= approved_at),
    UNIQUE (tenant_id,id),
    FOREIGN KEY (tenant_id,request_id,sponsor_id,reader_id)
        REFERENCES synthetic_read_requests(tenant_id,id,sponsor_id,reader_id),
    FOREIGN KEY (owner_id,tenant_id) REFERENCES users(id,tenant_id)
);
CREATE TABLE synthetic_read_decisions (
    id bigserial PRIMARY KEY,
    tenant_id uuid NOT NULL,
    project_id uuid NOT NULL,
    matter_id uuid NOT NULL,
    actor_id uuid NOT NULL,
    projection text NOT NULL CHECK (projection IN ('lifecycle','audit')),
    action text NOT NULL CHECK (action IN ('request','approve','read','revoke')),
    outcome text NOT NULL CHECK (outcome IN ('allow','deny')),
    reason_class text,
    request_id uuid,
    grant_id uuid,
    intent_digest bytea CHECK (octet_length(intent_digest)=32),
    decided_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CHECK ((outcome='allow' AND reason_class IS NULL AND request_id IS NOT NULL AND intent_digest IS NOT NULL
            AND ((action='request')=(grant_id IS NULL))) OR
           (outcome='deny' AND reason_class IS NOT NULL AND reason_class IN ('authority','scope','independence','intent','stale','expired','revoked','cursor')
            AND request_id IS NULL AND grant_id IS NULL AND intent_digest IS NULL)),
    FOREIGN KEY (tenant_id,project_id,matter_id) REFERENCES synthetic_read_policies(tenant_id,project_id,matter_id),
    FOREIGN KEY (actor_id,tenant_id) REFERENCES users(id,tenant_id),
    FOREIGN KEY (tenant_id,request_id) REFERENCES synthetic_read_requests(tenant_id,id),
    FOREIGN KEY (tenant_id,grant_id) REFERENCES synthetic_read_grants(tenant_id,id)
);

-- The fixture records login can be granted this reduced projection without
-- getting SELECT on the original audit table's actors, IDs or refusal detail.
-- Only SELECT is allowed on the view; scope is enforced by the grant-bound
-- application query, not by possession of the fixture DB login.
CREATE VIEW synthetic_read_audit_source WITH (security_barrier = true) AS
    SELECT tenant_id,matter_id,audit_id,action,outcome,created_at
    FROM synthetic_inspection_audit;
CREATE INDEX synthetic_read_audit_scope ON synthetic_inspection_audit(tenant_id,matter_id,audit_id);

CREATE FUNCTION synthetic_read_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'protected read authority or audit is immutable'; END $$;
CREATE TRIGGER read_policy_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON synthetic_read_policies
    FOR EACH STATEMENT EXECUTE FUNCTION synthetic_read_immutable();
CREATE TRIGGER read_request_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON synthetic_read_requests
    FOR EACH STATEMENT EXECUTE FUNCTION synthetic_read_immutable();
CREATE TRIGGER read_grant_no_delete BEFORE DELETE OR TRUNCATE ON synthetic_read_grants
    FOR EACH STATEMENT EXECUTE FUNCTION synthetic_read_immutable();
CREATE TRIGGER read_decision_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON synthetic_read_decisions
    FOR EACH STATEMENT EXECUTE FUNCTION synthetic_read_immutable();

CREATE FUNCTION synthetic_read_revoke_once() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.revoked_at IS NOT NULL OR NEW.revoked_at IS NULL OR
       (to_jsonb(OLD)-'revoked_at') IS DISTINCT FROM (to_jsonb(NEW)-'revoked_at') THEN
        RAISE EXCEPTION 'protected read grant only permits first revocation';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER read_grant_revoke_once BEFORE UPDATE ON synthetic_read_grants
    FOR EACH ROW EXECUTE FUNCTION synthetic_read_revoke_once();

REVOKE ALL ON synthetic_read_policies, synthetic_read_requests, synthetic_read_grants,
    synthetic_read_decisions, synthetic_read_audit_source FROM PUBLIC;
REVOKE ALL ON SEQUENCE synthetic_read_decisions_id_seq FROM PUBLIC;
REVOKE ALL ON FUNCTION synthetic_read_immutable(), synthetic_read_revoke_once() FROM PUBLIC;
