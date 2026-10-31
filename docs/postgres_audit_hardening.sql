-- Run once by a DBA on PostgreSQL (SQLite gets equivalent triggers automatically from init_db()).
-- 1) the application role must not be able to rewrite history
REVOKE UPDATE, DELETE, TRUNCATE ON audit_logs, audit_checkpoints FROM argon_app;
-- 2) belt and braces: trigger that rejects UPDATE/DELETE even for privileged roles
CREATE OR REPLACE FUNCTION argon_audit_append_only() RETURNS trigger AS $$
BEGIN RAISE EXCEPTION 'audit tables are append-only'; END; $$ LANGUAGE plpgsql;
CREATE TRIGGER audit_logs_append_only BEFORE UPDATE OR DELETE ON audit_logs FOR EACH ROW EXECUTE FUNCTION argon_audit_append_only();
CREATE TRIGGER audit_ckpt_append_only BEFORE UPDATE OR DELETE ON audit_checkpoints FOR EACH ROW EXECUTE FUNCTION argon_audit_append_only();
