"""Drop the stored verification_pending flag; it is derived from applied evidence.

Revision ID: 0002
Revises: 0001
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0002"
down_revision: str | None = "0001"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.drop_column("findings", "verification_pending")


def downgrade() -> None:
    op.add_column(
        "findings",
        sa.Column("verification_pending", sa.Boolean(), nullable=False, server_default=sa.false()),
    )
