-- PP10 #74 F03. Additive durable pending-fence state only: no backfill, no
-- seed, no change to existing rows or constraints. One row per tenant exists
-- exactly while a control-owner fence append (recovery admission or handoff
-- lineage fence) is in flight or unresolved; every authority-sensitive
-- ordinary window (protected release, fresh transition, resolver re-drive)
-- refuses fail-closed while it exists, so no incompatible ordinary
-- transaction can commit across an ambiguous append outcome, controller
-- cancellation, controller crash, or loss of the PostgreSQL lock-owning
-- session (the marker is durable, unlike the lock).
CREATE TABLE synthetic_fence_pending (
    tenant_id uuid PRIMARY KEY REFERENCES tenants(id),
    kind text NOT NULL CHECK (kind IN ('recovery','handoff')),
    op_id text NOT NULL,
    generation bigint NOT NULL CHECK (generation >= 0),
    expected_slot bigint NOT NULL CHECK (expected_slot >= 1),
    expected_authority_head bigint NOT NULL CHECK (expected_authority_head >= 0),
    request json NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

REVOKE ALL ON synthetic_fence_pending FROM PUBLIC;

-- Fixture ACL extension, following the 0018 pattern: the serving fixture
-- only reads the marker (its ordinary windows refuse on presence); the
-- distinct guarded recovery writer (D-8, §9.4) owns marker insertion and
-- terminal-resolution clears for both control classes.
DO $$ BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname='charter_synthetic_inspection') THEN
    GRANT SELECT ON synthetic_fence_pending TO charter_synthetic_inspection;
  END IF;
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname='charter_synthetic_recovery') THEN
    GRANT SELECT, INSERT, DELETE ON synthetic_fence_pending TO charter_synthetic_recovery;
  END IF;
END $$;
