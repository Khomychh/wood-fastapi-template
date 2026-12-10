"""rename profile avatar to avatar_key

Revision ID: a6a4db7e2c5c
Revises: f0f0c5be3738
Create Date: 2026-12-10 23:31:49.159696

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = 'a6a4db7e2c5c'
down_revision: Union[str, Sequence[str], None] = 'f0f0c5be3738'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    # autogenerate зробив би drop + add і втратив дані
    op.alter_column("user_profiles", "avatar", new_column_name="avatar_key")


def downgrade() -> None:
    """Downgrade schema."""
    op.alter_column("user_profiles", "avatar_key", new_column_name="avatar")
