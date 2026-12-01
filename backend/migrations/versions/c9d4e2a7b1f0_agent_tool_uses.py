"""agents.tool_uses: observed tool heads for toxic-flow scoring

app/toxic_flow.py. A capped JSON list of {server, tool, heads, sensitive, n, at}.
Heads are command names only, never arguments. Nullable so existing rows stay valid.

Revision ID: c9d4e2a7b1f0
Revises: 62b62c30efd5
"""
import sqlalchemy as sa
from alembic import op

revision = "c9d4e2a7b1f0"
down_revision = "62b62c30efd5"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("agents", sa.Column("tool_uses", sa.JSON(), nullable=True))


def downgrade() -> None:
    op.drop_column("agents", "tool_uses")
