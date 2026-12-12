-- GL-a (#33): protected-matter evidence inspection grants (ADR 0002 P02/P03/
-- P06/P09/P11 inspection parts).
--
-- Additive and idempotent; safe to re-run. Running it on a database at 0025
-- and on a fresh database converge to the same catalog. No existing table,
-- row or ACL changes except: users.authority_generation (new column, default
-- 0) and its increment trigger. 0026 IS operator-gated (see UPGRADING.md):
-- an older binary refuses to serve on a 0026 database by design, because
-- its exact-ACL startup audit rejects the records-login grants on the new
-- tables; the users trigger itself only fires on the disable transition
-- the workspace UPDATE(disabled_at) already performs. Apply with
-- CHARTER_MIGRATE_ACK=0026_inspection_grants on an existing database and
-- deploy the new binary immediately.
--
-- Provisioning (tenant protected profile, per-project policies and
-- appointments) is an out-of-band schema-owner action; exact SQL is in
-- docs/pp10-inspection-grants.md. The records credential
-- (charter_records_app) may only SELECT the profile/policy/appointment
-- tables and append requests, grants (revocation columns only) and
-- decisions. The workspace credential holds no privilege on any new table.
-- Turning a tenant's protected profile off is owner SQL (DELETE the
-- profile row); it never revives a grant (see the docs).
--
-- Rollback (docs/pp10-inspection-grants.md): DELETE the tenant's
-- tenant_protected_profile row (owner credential). Tables and rows are
-- retained; an older binary will not serve on a 0026 database at all
-- (operator-gated, above).

ALTER TABLE users ADD COLUMN IF NOT EXISTS authority_generation bigint NOT NULL DEFAULT 0;

CREATE TABLE IF NOT EXISTS tenant_protected_profile (
    tenant_id  uuid PRIMARY KEY REFERENCES tenants(id),
    enabled_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    enabled_by uuid NOT NULL,
    FOREIGN KEY (enabled_by, tenant_id) REFERENCES users(id, tenant_id)
);

CREATE TABLE IF NOT EXISTS matter_inspection_policies (
    id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id           uuid NOT NULL,
    project_id          uuid NOT NULL,
    max_lifetime_seconds bigint NOT NULL CHECK (max_lifetime_seconds > 0),
    escalation_text     text CHECK (escalation_text IS NULL OR length(escalation_text) BETWEEN 1 AND 500),
    created_at          timestamptz NOT NULL DEFAULT clock_timestamp(),
    ended_at            timestamptz,
    FOREIGN KEY (project_id, tenant_id) REFERENCES projects(id, tenant_id),
    UNIQUE (id, tenant_id)
);
CREATE UNIQUE INDEX IF NOT EXISTS matter_inspection_policies_live
    ON matter_inspection_policies (tenant_id, project_id) WHERE ended_at IS NULL;

CREATE TABLE IF NOT EXISTS matter_appointments (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id  uuid NOT NULL,
    project_id uuid NOT NULL,
    user_id    uuid NOT NULL,
    kind       text NOT NULL CHECK (kind IN ('sponsor', 'owner', 'reviewer')),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    ended_at   timestamptz,
    FOREIGN KEY (project_id, tenant_id) REFERENCES projects(id, tenant_id),
    FOREIGN KEY (user_id, tenant_id) REFERENCES users(id, tenant_id),
    UNIQUE (id, tenant_id)
);
CREATE UNIQUE INDEX IF NOT EXISTS matter_appointments_live
    ON matter_appointments (tenant_id, project_id, user_id, kind) WHERE ended_at IS NULL;

CREATE TABLE IF NOT EXISTS inspection_requests (
    id                         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id                  uuid NOT NULL,
    project_id                 uuid NOT NULL,
    matter_id                  uuid NOT NULL,
    sponsor_id                 uuid NOT NULL,
    reviewer_id                uuid NOT NULL,
    turn_ids                   uuid[] NOT NULL CHECK (cardinality(turn_ids) BETWEEN 1 AND 100),
    purpose                    text NOT NULL CHECK (length(purpose) BETWEEN 1 AND 500),
    lifetime_seconds           bigint NOT NULL CHECK (lifetime_seconds > 0),
    intent_digest              bytea NOT NULL CHECK (octet_length(intent_digest) = 32),
    sponsor_appointment_id     uuid NOT NULL,
    reviewer_appointment_id    uuid NOT NULL,
    sponsor_authority_generation  bigint NOT NULL,
    reviewer_authority_generation bigint NOT NULL,
    policy_id                  uuid NOT NULL,
    created_at                 timestamptz NOT NULL DEFAULT clock_timestamp(),
    FOREIGN KEY (project_id, tenant_id) REFERENCES projects(id, tenant_id),
    FOREIGN KEY (sponsor_id, tenant_id) REFERENCES users(id, tenant_id),
    FOREIGN KEY (reviewer_id, tenant_id) REFERENCES users(id, tenant_id),
    FOREIGN KEY (sponsor_appointment_id, tenant_id) REFERENCES matter_appointments(id, tenant_id),
    FOREIGN KEY (reviewer_appointment_id, tenant_id) REFERENCES matter_appointments(id, tenant_id),
    FOREIGN KEY (policy_id, tenant_id) REFERENCES matter_inspection_policies(id, tenant_id)
);

CREATE TABLE IF NOT EXISTS inspection_grants (
    id                          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    request_id                  uuid NOT NULL UNIQUE REFERENCES inspection_requests(id),
    approver_id                 uuid NOT NULL REFERENCES users(id),
    approver_appointment_id     uuid NOT NULL REFERENCES matter_appointments(id),
    approver_authority_generation bigint NOT NULL,
    approved_at                 timestamptz NOT NULL,
    expires_at                  timestamptz NOT NULL CHECK (expires_at > approved_at),
    revoked_at                  timestamptz,
    revoked_by                  uuid REFERENCES users(id),
    CHECK ((revoked_at IS NULL) = (revoked_by IS NULL))
);

CREATE TABLE IF NOT EXISTS inspection_decisions (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id    uuid NOT NULL REFERENCES tenants(id),
    actor_id     uuid NOT NULL,
    project_id   uuid,
    matter_id    uuid,
    operation    text NOT NULL CHECK (operation IN ('request', 'approve', 'revoke', 'use_events', 'use_object', 'legacy_events', 'legacy_object')),
    outcome      text NOT NULL CHECK (outcome IN ('allow', 'deny', 'unknown')),
    reason_class text NOT NULL CHECK (reason_class IN (
                     'ok', 'grant_not_found', 'not_reviewer', 'grant_revoked', 'grant_expired',
                     'authority_changed', 'appointment_ended', 'policy_ended', 'policy_missing',
                     'turn_not_in_grant', 'object_unreferenced', 'hold_not_effective',
                     'item_unavailable', 'protected_profile', 'project_mismatch',
                     'escalation_no_approver', 'lifetime_exceeded', 'separation_of_duties',
                     'not_sponsor', 'not_owner', 'digest_mismatch', 'request_not_found')),
    request_id   uuid,
    grant_id     uuid,
    turn_id      uuid,
    object_sha   text,
    at           timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX IF NOT EXISTS inspection_decisions_tenant_at
    ON inspection_decisions (tenant_id, at);

-- ACLs (packet D-GL-6): the records credential appends requests, grants and
-- decisions and may set only the two revocation columns on grants; it reads
-- the profile/policy/appointment tables. The workspace credential holds
-- nothing on any new table. No other role gains anything.
DO $$
BEGIN
    REVOKE ALL ON tenant_protected_profile, matter_inspection_policies, matter_appointments,
                   inspection_requests, inspection_grants, inspection_decisions FROM PUBLIC;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'charter_workspace_app') THEN
        EXECUTE 'REVOKE ALL ON tenant_protected_profile, matter_inspection_policies, matter_appointments, inspection_requests, inspection_grants, inspection_decisions FROM charter_workspace_app';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'charter_records_app') THEN
        EXECUTE format('GRANT USAGE ON SCHEMA %I TO charter_records_app', current_schema());
        EXECUTE 'GRANT SELECT ON tenant_protected_profile, matter_inspection_policies, matter_appointments TO charter_records_app';
        EXECUTE 'GRANT SELECT, INSERT (tenant_id, project_id, matter_id, sponsor_id, reviewer_id, turn_ids, purpose, lifetime_seconds, intent_digest, sponsor_appointment_id, reviewer_appointment_id, sponsor_authority_generation, reviewer_authority_generation, policy_id) ON inspection_requests TO charter_records_app';
        EXECUTE 'GRANT SELECT, INSERT (request_id, approver_id, approver_appointment_id, approver_authority_generation, approved_at, expires_at), UPDATE (revoked_at, revoked_by) ON inspection_grants TO charter_records_app';
        EXECUTE 'GRANT SELECT, INSERT (tenant_id, actor_id, project_id, matter_id, operation, outcome, reason_class, request_id, grant_id, turn_id, object_sha) ON inspection_decisions TO charter_records_app';
    END IF;
END $$;

-- users.authority_generation increments on the disable transition (NULL ->
-- non-NULL disabled_at) for every login, including the workspace disable
-- path (whose only users write is UPDATE(disabled_at)). Plain invoker
-- function, pinned search_path (D-84-5 pattern).
CREATE OR REPLACE FUNCTION users_authority_generation_guard() RETURNS trigger
    LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF OLD.disabled_at IS NULL AND NEW.disabled_at IS NOT NULL THEN
        NEW.authority_generation := OLD.authority_generation + 1;
    END IF;
    RETURN NEW;
END $$;
ALTER FUNCTION users_authority_generation_guard() SET search_path = pg_catalog, pg_temp;

DROP TRIGGER IF EXISTS users_authority_generation_guard ON users;
CREATE TRIGGER users_authority_generation_guard
    BEFORE UPDATE ON users
    FOR EACH ROW EXECUTE FUNCTION users_authority_generation_guard();

-- Append-only lifecycle guards. Each is a plain SECURITY INVOKER function
-- with pinned search_path; the schema owner / superuser administering the
-- schema is exempt (migration 0024/0025 guard precedent), which is also the
-- credential that provisions and ends policies/appointments out of band.
CREATE OR REPLACE FUNCTION matter_inspection_policies_guard() RETURNS trigger
    LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    is_super boolean;
    table_owner text;
BEGIN
    SELECT rolsuper INTO is_super FROM pg_catalog.pg_roles WHERE rolname = current_user;
    SELECT pg_catalog.pg_get_userbyid(c.relowner) INTO table_owner
        FROM pg_catalog.pg_class c WHERE c.oid = TG_RELID;
    IF COALESCE(is_super, false) OR current_user::text = table_owner THEN
        IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
        RETURN NEW;
    END IF;
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'matter inspection policies are append-only' USING ERRCODE = '42501';
    END IF;
    IF OLD.tenant_id IS DISTINCT FROM NEW.tenant_id
       OR OLD.project_id IS DISTINCT FROM NEW.project_id
       OR OLD.max_lifetime_seconds IS DISTINCT FROM NEW.max_lifetime_seconds
       OR OLD.escalation_text IS DISTINCT FROM NEW.escalation_text
       OR OLD.created_at IS DISTINCT FROM NEW.created_at
       OR OLD.ended_at IS NOT NULL OR NEW.ended_at IS NULL THEN
        RAISE EXCEPTION 'matter inspection policies may only be ended (ended_at NULL to set)' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END $$;
ALTER FUNCTION matter_inspection_policies_guard() SET search_path = pg_catalog, pg_temp;

DROP TRIGGER IF EXISTS matter_inspection_policies_guard ON matter_inspection_policies;
CREATE TRIGGER matter_inspection_policies_guard
    BEFORE UPDATE OR DELETE ON matter_inspection_policies
    FOR EACH ROW EXECUTE FUNCTION matter_inspection_policies_guard();

CREATE OR REPLACE FUNCTION matter_appointments_guard() RETURNS trigger
    LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    is_super boolean;
    table_owner text;
BEGIN
    SELECT rolsuper INTO is_super FROM pg_catalog.pg_roles WHERE rolname = current_user;
    SELECT pg_catalog.pg_get_userbyid(c.relowner) INTO table_owner
        FROM pg_catalog.pg_class c WHERE c.oid = TG_RELID;
    IF COALESCE(is_super, false) OR current_user::text = table_owner THEN
        IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
        RETURN NEW;
    END IF;
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'matter appointments are append-only' USING ERRCODE = '42501';
    END IF;
    IF OLD.tenant_id IS DISTINCT FROM NEW.tenant_id
       OR OLD.project_id IS DISTINCT FROM NEW.project_id
       OR OLD.user_id IS DISTINCT FROM NEW.user_id
       OR OLD.kind IS DISTINCT FROM NEW.kind
       OR OLD.created_at IS DISTINCT FROM NEW.created_at
       OR OLD.ended_at IS NOT NULL OR NEW.ended_at IS NULL THEN
        RAISE EXCEPTION 'matter appointments may only be ended (ended_at NULL to set)' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END $$;
ALTER FUNCTION matter_appointments_guard() SET search_path = pg_catalog, pg_temp;

DROP TRIGGER IF EXISTS matter_appointments_guard ON matter_appointments;
CREATE TRIGGER matter_appointments_guard
    BEFORE UPDATE OR DELETE ON matter_appointments
    FOR EACH ROW EXECUTE FUNCTION matter_appointments_guard();

CREATE OR REPLACE FUNCTION inspection_requests_guard() RETURNS trigger
    LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    is_super boolean;
    table_owner text;
BEGIN
    SELECT rolsuper INTO is_super FROM pg_catalog.pg_roles WHERE rolname = current_user;
    SELECT pg_catalog.pg_get_userbyid(c.relowner) INTO table_owner
        FROM pg_catalog.pg_class c WHERE c.oid = TG_RELID;
    IF COALESCE(is_super, false) OR current_user::text = table_owner THEN
        IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
        RETURN NEW;
    END IF;
    RAISE EXCEPTION 'inspection requests are immutable' USING ERRCODE = '42501';
END $$;
ALTER FUNCTION inspection_requests_guard() SET search_path = pg_catalog, pg_temp;

DROP TRIGGER IF EXISTS inspection_requests_guard ON inspection_requests;
CREATE TRIGGER inspection_requests_guard
    BEFORE UPDATE OR DELETE ON inspection_requests
    FOR EACH ROW EXECUTE FUNCTION inspection_requests_guard();

CREATE OR REPLACE FUNCTION inspection_grants_guard() RETURNS trigger
    LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    is_super boolean;
    table_owner text;
BEGIN
    SELECT rolsuper INTO is_super FROM pg_catalog.pg_roles WHERE rolname = current_user;
    SELECT pg_catalog.pg_get_userbyid(c.relowner) INTO table_owner
        FROM pg_catalog.pg_class c WHERE c.oid = TG_RELID;
    IF COALESCE(is_super, false) OR current_user::text = table_owner THEN
        IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
        RETURN NEW;
    END IF;
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'inspection grants are append-only' USING ERRCODE = '42501';
    END IF;
    IF OLD.request_id IS DISTINCT FROM NEW.request_id
       OR OLD.approver_id IS DISTINCT FROM NEW.approver_id
       OR OLD.approver_appointment_id IS DISTINCT FROM NEW.approver_appointment_id
       OR OLD.approver_authority_generation IS DISTINCT FROM NEW.approver_authority_generation
       OR OLD.approved_at IS DISTINCT FROM NEW.approved_at
       OR OLD.expires_at IS DISTINCT FROM NEW.expires_at
       OR OLD.revoked_at IS NOT NULL OR OLD.revoked_by IS NOT NULL
       OR NEW.revoked_at IS NULL OR NEW.revoked_by IS NULL THEN
        RAISE EXCEPTION 'inspection grants may only be revoked (revoked_at/revoked_by NULL to set)' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END $$;
ALTER FUNCTION inspection_grants_guard() SET search_path = pg_catalog, pg_temp;

DROP TRIGGER IF EXISTS inspection_grants_guard ON inspection_grants;
CREATE TRIGGER inspection_grants_guard
    BEFORE UPDATE OR DELETE ON inspection_grants
    FOR EACH ROW EXECUTE FUNCTION inspection_grants_guard();

CREATE OR REPLACE FUNCTION inspection_decisions_guard() RETURNS trigger
    LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    is_super boolean;
    table_owner text;
BEGIN
    SELECT rolsuper INTO is_super FROM pg_catalog.pg_roles WHERE rolname = current_user;
    SELECT pg_catalog.pg_get_userbyid(c.relowner) INTO table_owner
        FROM pg_catalog.pg_class c WHERE c.oid = TG_RELID;
    IF COALESCE(is_super, false) OR current_user::text = table_owner THEN
        IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
        RETURN NEW;
    END IF;
    RAISE EXCEPTION 'inspection decisions are append-only' USING ERRCODE = '42501';
END $$;
ALTER FUNCTION inspection_decisions_guard() SET search_path = pg_catalog, pg_temp;

DROP TRIGGER IF EXISTS inspection_decisions_guard ON inspection_decisions;
CREATE TRIGGER inspection_decisions_guard
    BEFORE UPDATE OR DELETE ON inspection_decisions
    FOR EACH ROW EXECUTE FUNCTION inspection_decisions_guard();

CREATE OR REPLACE FUNCTION inspection_decisions_truncate_guard() RETURNS trigger
    LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    is_super boolean;
    table_owner text;
BEGIN
    SELECT rolsuper INTO is_super FROM pg_catalog.pg_roles WHERE rolname = current_user;
    SELECT pg_catalog.pg_get_userbyid(c.relowner) INTO table_owner
        FROM pg_catalog.pg_class c WHERE c.oid = TG_RELID;
    IF COALESCE(is_super, false) OR current_user::text = table_owner THEN
        RETURN NULL;
    END IF;
    RAISE EXCEPTION 'inspection decisions are append-only' USING ERRCODE = '42501';
END $$;
ALTER FUNCTION inspection_decisions_truncate_guard() SET search_path = pg_catalog, pg_temp;

DROP TRIGGER IF EXISTS inspection_decisions_truncate_guard ON inspection_decisions;
CREATE TRIGGER inspection_decisions_truncate_guard
    BEFORE TRUNCATE ON inspection_decisions
    FOR EACH STATEMENT EXECUTE FUNCTION inspection_decisions_truncate_guard();
