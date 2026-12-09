-- Guarded administrative epoch transitions only. The recovery principal may
-- change the enabled marker and append the resulting admin audit, but receives
-- no broader users or audit-log authority.
GRANT UPDATE (disabled_at) ON users TO charter_synthetic_recovery;
GRANT INSERT ON audit_log TO charter_synthetic_recovery;
GRANT USAGE ON SEQUENCE audit_log_id_seq TO charter_synthetic_recovery;
