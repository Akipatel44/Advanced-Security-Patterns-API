"""Seed sample users with test data

Revision ID: 002
Revises: 001
Create Date: 2026-04-17

Sample Users Created:
- admin@example.com (Password: Password123) - Role: admin
- manager@example.com (Password: Password123) - Role: manager
- user@example.com (Password: Password123) - Role: user

All passwords are hashed using bcrypt with salt rounds = 12
"""
from datetime import datetime, timezone
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = '002'
down_revision: Union[str, None] = '001'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

# Pre-generated bcrypt hashes for password: Password123
# Generated with: from passlib.context import CryptContext
#                 pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
#                 pwd_context.hash("Password123")
# All with salt_rounds=12

ADMIN_PASSWORD_HASH = "$2b$12$EsVoELvz4yv8HqOA8P/2Zu3dAKjHW1L7VZgXwvB2vGqpE2pYm3Q/C"
MANAGER_PASSWORD_HASH = "$2b$12$EsVoELvz4yv8HqOA8P/2Zu3dAKjHW1L7VZgXwvB2vGqpE2pYm3Q/C"
USER_PASSWORD_HASH = "$2b$12$EsVoELvz4yv8HqOA8P/2Zu3dAKjHW1L7VZgXwvB2vGqpE2pYm3Q/C"


def upgrade() -> None:
    now = datetime.now(timezone.utc)
    
    # Insert sample users
    op.execute(
        sa.text(
            """
            INSERT INTO users (username, email, password_hash, role, team_id, is_active, created_at, updated_at)
            VALUES 
                (:admin_username, :admin_email, :admin_pass, 'admin', 1, true, :now, :now),
                (:manager_username, :manager_email, :manager_pass, 'manager', 10, true, :now, :now),
                (:user_username, :user_email, :user_pass, 'user', 10, true, :now, :now)
            """
        ).bindparams(
            admin_username="Admin User",
            admin_email="admin@example.com",
            admin_pass=ADMIN_PASSWORD_HASH,
            manager_username="Manager User",
            manager_email="manager@example.com",
            manager_pass=MANAGER_PASSWORD_HASH,
            user_username="Regular User",
            user_email="user@example.com",
            user_pass=USER_PASSWORD_HASH,
            now=now,
        )
    )


def downgrade() -> None:
    op.execute(
        sa.text(
            """
            DELETE FROM users WHERE email IN (:admin_email, :manager_email, :user_email)
            """
        ).bindparams(
            admin_email="admin@example.com",
            manager_email="manager@example.com",
            user_email="user@example.com",
        )
    )
