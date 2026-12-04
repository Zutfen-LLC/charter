-- SPDX-License-Identifier: Apache-2.0
-- D-13: new gated allows carry the exact acknowledged authority tuple.
-- Historical audit rows remain byte-identical; ungated profiles retain NULL.
ALTER TABLE synthetic_inspection_audit
 ADD COLUMN IF NOT EXISTS authority_position bigint,
 ADD COLUMN IF NOT EXISTS authority_digest bytea;
ALTER TABLE synthetic_membership_audit
 ADD COLUMN IF NOT EXISTS authority_position bigint,
 ADD COLUMN IF NOT EXISTS authority_digest bytea;
ALTER TABLE synthetic_read_decisions
 ADD COLUMN IF NOT EXISTS authority_position bigint,
 ADD COLUMN IF NOT EXISTS authority_digest bytea;

CREATE OR REPLACE FUNCTION synthetic_bind_allow_authority() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
 -- Callers cannot supply or override a binding. The same tenant-fenced
 -- transaction already proved these markers against the authenticated AC.
 NEW.authority_position := NULL;
 NEW.authority_digest := NULL;
 IF NEW.outcome = 'allow' THEN
  SELECT acked_position, acked_digest
    INTO NEW.authority_position, NEW.authority_digest
    FROM synthetic_authority_position WHERE tenant_id=NEW.tenant_id;
 END IF;
 RETURN NEW;
END $$;

CREATE OR REPLACE TRIGGER inspection_allow_authority
 BEFORE INSERT ON synthetic_inspection_audit
 FOR EACH ROW EXECUTE FUNCTION synthetic_bind_allow_authority();
CREATE OR REPLACE TRIGGER membership_allow_authority
 BEFORE INSERT ON synthetic_membership_audit
 FOR EACH ROW EXECUTE FUNCTION synthetic_bind_allow_authority();
CREATE OR REPLACE TRIGGER read_allow_authority
 BEFORE INSERT ON synthetic_read_decisions
 FOR EACH ROW EXECUTE FUNCTION synthetic_bind_allow_authority();
