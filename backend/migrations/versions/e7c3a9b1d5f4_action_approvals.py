"""action approvals: human hold on high-impact agent actions

app/approvals.py. One row per open request (the fingerprint occupies dedupe_key until
the decision's window ends). The org's rules live on tenants.approval_policy. Tenant-
scoped, RLS like every tenant table.

Revision ID: e7c3a9b1d5f4
Revises: 62b62c30efd5
"""
import sqlalchemy as sa
from alembic import op

revision = "e7c3a9b1d5f4"
down_revision = "62b62c30efd5"
branch_labels = None
depends_on = None

# Fail closed, as c8f1a3e5b7d9 made every tenant policy (copied, so a later edit of that
# file cannot change this migration). A bound tenant sees its rows and the NULL-tenant
# globals; app.cross_tenant='on' sees all; an unbound session sees nothing.
_PREDICATE = (
    "current_setting('app.cross_tenant', true) = 'on' "
    "OR ("
    " COALESCE(current_setting('app.tenant_id', true), '') <> '' "
    " AND (tenant_id IS NULL "
    " OR tenant_id::text = current_setting('app.tenant_id', true))"
    ")"
)


def upgrade() -> None:
    op.add_column("tenants", sa.Column("approval_policy", sa.JSON(), nullable=True))
    op.create_table(
        "action_approvals",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("tenant_id", sa.Integer(), sa.ForeignKey("tenants.id"), nullable=False),
        sa.Column("dedupe_key", sa.String(96), nullable=False),
        sa.Column("fingerprint", sa.String(64), nullable=False),
        sa.Column("status", sa.String(16), nullable=False, server_default="pending"),
        sa.Column("kind", sa.String(32), server_default=""),
        sa.Column("rule_id", sa.String(64), server_default=""),
        sa.Column("approver", sa.String(320), server_default=""),
        sa.Column("actor", sa.String(320), server_default=""),
        sa.Column("agent", sa.String(128), server_default=""),
        sa.Column("tool", sa.String(128), server_default=""),
        sa.Column("server", sa.String(255), server_default=""),
        sa.Column("summary", sa.String(300), server_default=""),
        sa.Column("timeout_action", sa.String(8), server_default="deny"),
        sa.Column("created_at", sa.DateTime(), nullable=True),
        sa.Column("expires_at", sa.DateTime(), nullable=True),
        sa.Column("decided_at", sa.DateTime(), nullable=True),
        sa.Column("decided_by", sa.String(320), server_default=""),
        sa.Column("grant_until", sa.DateTime(), nullable=True),
        sa.Column("released_at", sa.DateTime(), nullable=True),
        sa.Column("finding_id", sa.Integer(), nullable=True),
        sa.Column("slack_channel", sa.String(64), server_default=""),
        sa.Column("slack_ts", sa.String(32), server_default=""),
        sa.Column("notify_error", sa.String(200), server_default=""),
        sa.UniqueConstraint("tenant_id", "dedupe_key", name="uq_action_approval_open"),
    )
    op.create_index("ix_action_approvals_tenant_id", "action_approvals", ["tenant_id"])
    op.create_index("ix_action_approvals_fingerprint", "action_approvals",
                    ["tenant_id", "fingerprint"])
    if op.get_bind().dialect.name == "postgresql":
        t = "action_approvals"
        op.execute(f"ALTER TABLE {t} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {t} FORCE ROW LEVEL SECURITY")
        op.execute(f"DROP POLICY IF EXISTS tenant_isolation ON {t}")
        op.execute(f"CREATE POLICY tenant_isolation ON {t} "
                   f"USING ({_PREDICATE}) WITH CHECK ({_PREDICATE})")


def downgrade() -> None:
    if op.get_bind().dialect.name == "postgresql":
        t = "action_approvals"
        op.execute(f"DROP POLICY IF EXISTS tenant_isolation ON {t}")
        op.execute(f"ALTER TABLE {t} NO FORCE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {t} DISABLE ROW LEVEL SECURITY")
    op.drop_index("ix_action_approvals_fingerprint", table_name="action_approvals")
    op.drop_index("ix_action_approvals_tenant_id", table_name="action_approvals")
    op.drop_table("action_approvals")
    op.drop_column("tenants", "approval_policy")
