"""saas_agents: agents employees build in Copilot Studio and Agentforce

One row per (tenant, platform, environment, external id), replaced when a sync reads
that environment completely. Tenant-scoped, so it gets the fail-closed RLS policy
from c8f1a3e5b7d9 (copied from 62b62c30efd5): a bound tenant sees its rows, an
explicit app.cross_tenant='on' sees all, and an unbound session sees nothing.

Revision ID: c4e8a1b7d2f6
Revises: 62b62c30efd5
"""

import sqlalchemy as sa
from alembic import op

revision = "c4e8a1b7d2f6"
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
    op.create_table(
        "saas_agents",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("tenant_id", sa.Integer(), sa.ForeignKey("tenants.id"), nullable=False),
        sa.Column("platform", sa.String(32), server_default=""),
        sa.Column("external_id", sa.String(128), server_default=""),
        sa.Column("name", sa.String(255), server_default=""),
        sa.Column("owner", sa.String(320), server_default=""),
        sa.Column("audience", sa.String(16), server_default=""),
        sa.Column("audience_label", sa.String(128), server_default=""),
        sa.Column("authentication", sa.String(128), server_default=""),
        sa.Column("environment", sa.String(255), server_default=""),
        sa.Column("status", sa.String(16), server_default=""),
        sa.Column("connections", sa.JSON(), nullable=True),
        sa.Column("permissions", sa.JSON(), nullable=True),
        sa.Column("risky", sa.Boolean(), server_default=sa.false()),
        sa.Column("detail", sa.String(512), server_default=""),
        sa.Column("first_seen", sa.DateTime()),
        sa.Column("last_seen", sa.DateTime()),
        sa.UniqueConstraint("tenant_id", "platform", "environment", "external_id",
                            name="uq_saas_agent_identity"),
    )
    op.create_index("ix_saas_agents_tenant_id", "saas_agents", ["tenant_id"])
    op.create_index("ix_saas_agents_platform", "saas_agents", ["platform"])
    op.create_index("ix_saas_agents_last_seen", "saas_agents", ["last_seen"])
    if op.get_bind().dialect.name == "postgresql":
        t = "saas_agents"
        op.execute(f"ALTER TABLE {t} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {t} FORCE ROW LEVEL SECURITY")
        op.execute(f"DROP POLICY IF EXISTS tenant_isolation ON {t}")
        op.execute(f"CREATE POLICY tenant_isolation ON {t} "
                   f"USING ({_PREDICATE}) WITH CHECK ({_PREDICATE})")


def downgrade() -> None:
    if op.get_bind().dialect.name == "postgresql":
        t = "saas_agents"
        op.execute(f"DROP POLICY IF EXISTS tenant_isolation ON {t}")
        op.execute(f"ALTER TABLE {t} NO FORCE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {t} DISABLE ROW LEVEL SECURITY")
    op.drop_index("ix_saas_agents_last_seen", table_name="saas_agents")
    op.drop_index("ix_saas_agents_platform", table_name="saas_agents")
    op.drop_index("ix_saas_agents_tenant_id", table_name="saas_agents")
    op.drop_table("saas_agents")
