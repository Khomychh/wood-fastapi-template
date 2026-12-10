"""group names as strings and permissions

Revision ID: f0f0c5be3738
Revises: c9434bb6a5f2
Create Date: 2026-12-10 17:08:19.697529

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = 'f0f0c5be3738'
down_revision: Union[str, Sequence[str], None] = 'c9434bb6a5f2'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    # ENUM → рядок: нові групи з'являються в БД без змін у коді
    op.alter_column('user_groups', 'name',
               existing_type=postgresql.ENUM('user', 'moderator', 'admin', name='user_group_enum'),
               type_=sa.String(length=255),
               existing_nullable=False,
               postgresql_using='name::text')
    op.execute("DROP TYPE user_group_enum")

    op.add_column('user_groups', sa.Column('permissions', sa.ARRAY(sa.String(length=100)), server_default='{}', nullable=False))
    # Група admin отримує всі права, які є зараз
    op.execute(
        "UPDATE user_groups SET permissions = "
        "'{admin.access,users.view,users.edit,audit.view}' WHERE name = 'admin'"
    )


def downgrade() -> None:
    """Downgrade schema.

    Впаде, якщо в БД є групи з іншими назвами: старий ENUM їх не вмістить
    """
    op.drop_column('user_groups', 'permissions')

    group_enum = postgresql.ENUM('user', 'moderator', 'admin', name='user_group_enum')
    group_enum.create(op.get_bind())
    op.alter_column('user_groups', 'name',
               existing_type=sa.String(length=255),
               type_=group_enum,
               existing_nullable=False,
               postgresql_using='name::user_group_enum')
