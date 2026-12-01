"""credential brokering: org opt-in and one row per minted upstream credential

app/broker.py. The org columns hold the GitHub App (the private key is sealed).
brokered_credentials is one issued token: scope, expiry, revoke state, and the
sealed token so it can be revoked at GitHub. The token is never in this migration's
comments and is wiped from the row on revoke. Tenant-scoped, RLS like every tenant
table, fail-closed predicate copied from 62b62c30efd5.

Revision ID: c9d4e2a7b1f6
Revises: 62b62c30efd5
"""
import sqlalchemy as sa
from alembic import op

revision = "c9d4e2a7b1f6"
down_revision = "62b62c30efd5"
branch_labels = None
depends_on = None

_PREDICATE = (
    "current_setting('app.cross_tenant', true) = 'on' "
    "OR ("
    " COALESCE(current_setting('app.tenant_id', true), '') <> '' "
    " AND (tenant_id IS NULL "
    " OR tenant_id::text = current_setting('app.tenant_id', true))"
    ")"
)


def upgrade() -> None:
    op.add_column("tenants", sa.Column("credential_broker", sa.Boolean(), nullable=False,
                                       server_default=sa.false()))
    op.add_column("tenants", sa.Column("github_app_id", sa.String(20), server_default=""))
    op.add_column("tenants", sa.Column("github_installation_id", sa.String(20), server_default=""))
    op.add_column("tenants", sa.Column("github_org", sa.String(128), server_default=""))
    op.add_column("tenants", sa.Column("github_app_key", sa.Text(), server_default=""))
    op.create_table(
        "brokered_credentials",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("tenant_id", sa.Integer(), sa.ForeignKey("tenants.id"), nullable=False),
        sa.Column("passport_id", sa.Integer(), nullable=False),
        sa.Column("agent_id", sa.Integer(), nullable=False),
        sa.Column("agent_name", sa.String(128), server_default=""),
        sa.Column("provider", sa.String(16), server_default="github"),
        sa.Column("repositories", sa.JSON(), nullable=True),
        sa.Column("permissions", sa.JSON(), nullable=True),
        sa.Column("token_sealed", sa.Text(), server_default=""),
        sa.Column("token_fp", sa.String(64), server_default=""),
        sa.Column("issued_at", sa.DateTime(), nullable=True),
        sa.Column("expires_at", sa.DateTime(), nullable=True),
        sa.Column("revoked_at", sa.DateTime(), nullable=True),
        sa.Column("revoked_by", sa.String(320), server_default=""),
        sa.Column("revoke_error", sa.String(200), server_default=""),
    )
    op.create_index("ix_brokered_credentials_tenant_id", "brokered_credentials", ["tenant_id"])
    op.create_index("ix_brokered_credentials_passport_id", "brokered_credentials", ["passport_id"])
    op.create_index("ix_brokered_credentials_agent_id", "brokered_credentials", ["agent_id"])
    op.create_index("ix_brokered_credentials_expires_at", "brokered_credentials", ["expires_at"])
    if op.get_bind().dialect.name != "postgresql":
        return
    t = "brokered_credentials"
    op.execute(f"ALTER TABLE {t} ENABLE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE {t} FORCE ROW LEVEL SECURITY")
    op.execute(f"DROP POLICY IF EXISTS tenant_isolation ON {t}")
    op.execute(f"CREATE POLICY tenant_isolation ON {t} "
               f"USING ({_PREDICATE}) WITH CHECK ({_PREDICATE})")


def downgrade() -> None:
    if op.get_bind().dialect.name == "postgresql":
        t = "brokered_credentials"
        op.execute(f"DROP POLICY IF EXISTS tenant_isolation ON {t}")
        op.execute(f"ALTER TABLE {t} NO FORCE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {t} DISABLE ROW LEVEL SECURITY")
    op.drop_index("ix_brokered_credentials_expires_at", table_name="brokered_credentials")
    op.drop_index("ix_brokered_credentials_agent_id", table_name="brokered_credentials")
    op.drop_index("ix_brokered_credentials_passport_id", table_name="brokered_credentials")
    op.drop_index("ix_brokered_credentials_tenant_id", table_name="brokered_credentials")
    op.drop_table("brokered_credentials")
    op.drop_column("tenants", "github_app_key")
    op.drop_column("tenants", "github_org")
    op.drop_column("tenants", "github_installation_id")
    op.drop_column("tenants", "github_app_id")
    op.drop_column("tenants", "credential_broker")
