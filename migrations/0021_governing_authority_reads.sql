-- D-5 guarded authority snapshot access and canonical row serialization.
-- This role can read only authorization metadata; no protected content/effect
-- tables are granted. Existing serving grants are unchanged.
CREATE OR REPLACE FUNCTION synthetic_governing_row(anyelement)
RETURNS text
LANGUAGE sql
STABLE
SET TimeZone = 'UTC'
AS $$ SELECT to_jsonb($1)::text $$;

REVOKE ALL ON FUNCTION synthetic_governing_row(anyelement) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION synthetic_governing_row(anyelement)
  TO charter_synthetic_inspection, charter_synthetic_recovery;

GRANT SELECT ON synthetic_preserve_duties,
  synthetic_inspection_policy_revisions,
  synthetic_inspection_requests,
  synthetic_membership_policies,
  synthetic_membership_requests,
  synthetic_membership_grants,
  synthetic_read_policies,
  synthetic_read_requests,
  synthetic_read_grants,
  synthetic_grant_invalidations,
  tenant_roles
TO charter_synthetic_recovery;
