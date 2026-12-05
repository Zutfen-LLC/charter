-- The §7.1.1 auto-resolution re-drive must be executable by the gated
-- inspection family under the scoped pp10 roles: classifyIntent's disable
-- and remap narrowing writes need exactly these columns. The recovery
-- writer already holds the analogous epoch/matter grants; this pins the
-- same minimal column sets for the inspection family so a crashed
-- disable/remap intent (AC intent appended, Phase 1 not committed) can
-- actually resume, instead of failing closed forever on a silent
-- permission denial. No broader table or column access is granted, and
-- every existing grant is unchanged.
DO $$ BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname='charter_synthetic_inspection') THEN
    GRANT SELECT ON users, projects TO charter_synthetic_inspection;
    GRANT UPDATE (disabled_at) ON users TO charter_synthetic_inspection;
    GRANT UPDATE (matter_id, protected_membership_epoch) ON projects TO charter_synthetic_inspection;
  END IF;
END $$;
