"""mcp_tool_pins: the approved tool list of each MCP server, one row per tenant

The launcher hash palivane-mcp keeps on the device does not cover a package that
changes behind npx, and a remote server has no binary. This row is the fleet pin
of tool names, descriptions and input schemas. Tenant-scoped, so it gets the same
fail-closed RLS policy as every other tenant table (copied from 62b62c30efd5,
which itself copied c8f1a3e5b7d9): a bound tenant sees its rows, an explicit
app.cross_tenant='on' sees all, and an unbound session sees nothing.

Revision ID: c6d8e0f2a4b1
Revises: 62b62c30efd5
"""

import sqlalchemy as sa
from alembic import op

revision = "c6d8e0f2a4b1"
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
        "mcp_tool_pins",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("tenant_id", sa.Integer(), sa.ForeignKey("tenants.id"), nullable=False),
        sa.Column("server", sa.String(200), nullable=False, server_default=""),
        sa.Column("transport", sa.String(16), nullable=False, server_default="local"),
        sa.Column("pin_hash", sa.String(64), nullable=False, server_default=""),
        sa.Column("tools", sa.JSON(), nullable=True),
        sa.Column("status", sa.String(16), nullable=False, server_default="pinned"),
        sa.Column("observed_hash", sa.String(64), nullable=True, server_default=""),
        sa.Column("observed_tools", sa.JSON(), nullable=True),
        sa.Column("devices", sa.JSON(), nullable=True),
        sa.Column("approved_by", sa.String(320), nullable=True, server_default=""),
        sa.Column("created_at", sa.DateTime(), nullable=True),
        sa.Column("approved_at", sa.DateTime(), nullable=True),
        sa.Column("last_seen", sa.DateTime(), nullable=True),
        sa.UniqueConstraint("tenant_id", "server", "transport", name="uq_mcp_tool_pin"),
    )
    op.create_index("ix_mcp_tool_pins_tenant_id", "mcp_tool_pins", ["tenant_id"])
    op.create_index("ix_mcp_tool_pins_last_seen", "mcp_tool_pins", ["last_seen"])
    op.create_index("ix_mcp_tool_pins_tenant_status", "mcp_tool_pins", ["tenant_id", "status"])
    if op.get_bind().dialect.name == "postgresql":
        t = "mcp_tool_pins"
        op.execute(f"ALTER TABLE {t} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {t} FORCE ROW LEVEL SECURITY")
        op.execute(f"DROP POLICY IF EXISTS tenant_isolation ON {t}")
        op.execute(
            f"CREATE POLICY tenant_isolation ON {t} "
            f"USING ({_PREDICATE}) WITH CHECK ({_PREDICATE})")


def downgrade() -> None:
    if op.get_bind().dialect.name == "postgresql":
        t = "mcp_tool_pins"
        op.execute(f"DROP POLICY IF EXISTS tenant_isolation ON {t}")
        op.execute(f"ALTER TABLE {t} NO FORCE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {t} DISABLE ROW LEVEL SECURITY")
    op.drop_index("ix_mcp_tool_pins_tenant_status", table_name="mcp_tool_pins")
    op.drop_index("ix_mcp_tool_pins_last_seen", table_name="mcp_tool_pins")
    op.drop_index("ix_mcp_tool_pins_tenant_id", table_name="mcp_tool_pins")
    op.drop_table("mcp_tool_pins")
