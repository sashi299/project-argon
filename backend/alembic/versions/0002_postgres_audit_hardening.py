"""postgres_audit_hardening

Revision ID: 0002_postgres_audit_hardening
Revises: 0cc815308be1
Create Date: 2026-10-31 22:32:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '0002_postgres_audit_hardening'
down_revision: Union[str, None] = '0cc815308be1'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    conn = op.get_bind()
    if conn.dialect.name == "postgresql":
        # 1. Create or ensure role argon_app exists
        conn.execute(sa.text("""
            DO $$
            BEGIN
                IF NOT EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = 'argon_app') THEN
                    CREATE ROLE argon_app WITH LOGIN PASSWORD 'argon_app_pass';
                END IF;
            END
            $$;
        """))
        # 2. Grant normal operations on schema public and tables
        conn.execute(sa.text("""
            GRANT USAGE ON SCHEMA public TO argon_app;
            GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO argon_app;
            GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO argon_app;
        """))
        # 3. REVOKE UPDATE, DELETE, TRUNCATE on audit tables from argon_app
        conn.execute(sa.text("""
            REVOKE UPDATE, DELETE, TRUNCATE ON audit_logs, audit_checkpoints FROM argon_app;
        """))
        # 4. Trigger function and triggers enforcing append-only for everyone
        conn.execute(sa.text("""
            CREATE OR REPLACE FUNCTION argon_audit_append_only() RETURNS trigger AS $$
            BEGIN RAISE EXCEPTION 'audit tables are append-only'; END; $$ LANGUAGE plpgsql;
        """))
        conn.execute(sa.text("""
            DROP TRIGGER IF EXISTS audit_logs_append_only ON audit_logs;
            CREATE TRIGGER audit_logs_append_only BEFORE UPDATE OR DELETE ON audit_logs FOR EACH ROW EXECUTE FUNCTION argon_audit_append_only();
        """))
        conn.execute(sa.text("""
            DROP TRIGGER IF EXISTS audit_ckpt_append_only ON audit_checkpoints;
            CREATE TRIGGER audit_ckpt_append_only BEFORE UPDATE OR DELETE ON audit_checkpoints FOR EACH ROW EXECUTE FUNCTION argon_audit_append_only();
        """))


def downgrade() -> None:
    conn = op.get_bind()
    if conn.dialect.name == "postgresql":
        conn.execute(sa.text("DROP TRIGGER IF EXISTS audit_logs_append_only ON audit_logs;"))
        conn.execute(sa.text("DROP TRIGGER IF EXISTS audit_ckpt_append_only ON audit_checkpoints;"))
        conn.execute(sa.text("DROP FUNCTION IF EXISTS argon_audit_append_only();"))
