-- Retention / grace arithmetic bounds (PP02, #25).
--
-- Additive. Policies and materialized expiry dates are preservation
-- obligations: this migration never rewrites, clamps or deletes an existing
-- row. The constraints are NOT VALID so they bind every new INSERT/UPDATE
-- while leaving historical rows untouched; a historical row outside the
-- bounds is NOT repaired here. The application treats it as an invalid
-- obligation and blocks disposition until an operator reconciles it
-- explicitly (then VALIDATE CONSTRAINT may be run).
--
-- Bounds (keep in sync with internal/records/policy_bounds.go):
--   retention_seconds  1 .. 3153600000  (100 years of 365 days)
--   grace_seconds      0 .. 315360000   (10 years of 365 days)
-- Both are far below the ~292-year limit of a Go time.Duration in
-- nanoseconds, so the conversions cannot overflow.

ALTER TABLE retention_policies
    ADD CONSTRAINT retention_policies_retention_bounds
        CHECK (retention_seconds BETWEEN 1 AND 3153600000) NOT VALID,
    ADD CONSTRAINT retention_policies_grace_bounds
        CHECK (grace_seconds BETWEEN 0 AND 315360000) NOT VALID;

-- A materialized expiry must be finite, strictly after the record time and
-- not beyond year 9999 (the JSON/RFC 3339 representable range).
ALTER TABLE retention_items
    ADD CONSTRAINT retention_items_expiry_sane
        CHECK (retention_expires_at > recorded_at
               AND retention_expires_at < '10000-01-01 00:00:00+00'::timestamptz) NOT VALID;
