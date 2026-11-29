-- Corrects 0011 (PP02 review, #25): a NOT VALID CHECK is still evaluated for
-- every UPDATE of an existing row, so it blocked protective lifecycle updates
-- (hold placement, scope expansion: purging/disposal_pending -> active) on
-- historical rows whose materialized expiry was already invalid. Invalid
-- retention obligations must prevent destruction, never preservation.
--
-- Additive and value-preserving: no row is rewritten. The expiry rule now
-- binds only writes that SET the expiry (INSERT, or an UPDATE that changes
-- retention_expires_at or recorded_at), so an invalid historical value cannot
-- be introduced or carried forward by a change to it, yet state transitions on
-- a historical row remain possible. Disposition is blocked in the application
-- until the value is explicitly reconciled. The retention_policies bounds from
-- 0011 are unchanged: that table is only ever rewritten by SetPolicy, which
-- supplies fresh values, so reconciling an invalid policy stays possible.

ALTER TABLE retention_items DROP CONSTRAINT IF EXISTS retention_items_expiry_sane;

CREATE FUNCTION retention_items_expiry_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'INSERT'
       OR NEW.retention_expires_at IS DISTINCT FROM OLD.retention_expires_at
       OR NEW.recorded_at IS DISTINCT FROM OLD.recorded_at THEN
        IF NOT (NEW.retention_expires_at > NEW.recorded_at
                AND NEW.retention_expires_at < '10000-01-01 00:00:00+00'::timestamptz) THEN
            RAISE EXCEPTION 'retention_expires_at must be finite, after recorded_at and before year 10000'
                USING ERRCODE = 'check_violation', CONSTRAINT = 'retention_items_expiry_sane';
        END IF;
    END IF;
    RETURN NEW;
END $$;

CREATE TRIGGER retention_items_expiry_guard
    BEFORE INSERT OR UPDATE ON retention_items
    FOR EACH ROW EXECUTE FUNCTION retention_items_expiry_guard();
