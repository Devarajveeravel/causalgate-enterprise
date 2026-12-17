"""Session revocation, OIDC login state, cross-process scenario controls.

Revision ID: 0004
Revises: 0003
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

import causalgate.db.models

revision: str = "0004"
down_revision: Union[str, Sequence[str], None] = "0003"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

UTC = causalgate.db.models.UTCDateTime


def upgrade() -> None:
    op.create_table(
        "auth_sessions",
        sa.Column("jti", sa.String(length=40), nullable=False),
        sa.Column("user_id", sa.String(length=64), nullable=False),
        sa.Column("environment", sa.String(length=16), nullable=False),
        sa.Column("auth_method", sa.String(length=16), nullable=False),
        sa.Column("visitor", sa.Boolean(), nullable=False),
        sa.Column("mfa", sa.Boolean(), nullable=False),
        sa.Column("idp_subject", sa.String(length=255), nullable=True),
        sa.Column("user_agent", sa.String(length=200), nullable=True),
        sa.Column("issued_at", UTC(timezone=True), nullable=False),
        sa.Column("expires_at", UTC(timezone=True), nullable=False),
        sa.Column("revoked_at", UTC(timezone=True), nullable=True),
        sa.Column("revoked_by", sa.String(length=64), nullable=True),
        sa.Column("revoke_reason", sa.String(length=200), nullable=True),
        sa.PrimaryKeyConstraint("jti"),
    )
    with op.batch_alter_table("auth_sessions") as b:
        b.create_index("ix_auth_sessions_user_id", ["user_id"])
        b.create_index("ix_auth_sessions_expires_at", ["expires_at"])
        b.create_index("ix_auth_sessions_revoked_at", ["revoked_at"])
    op.create_table(
        "auth_session_cutoffs",
        sa.Column("user_id", sa.String(length=64), nullable=False),
        sa.Column("not_after_ms", sa.BigInteger(), nullable=False),
        sa.Column("updated_at", UTC(timezone=True), nullable=False),
        sa.Column("updated_by", sa.String(length=64), nullable=False),
        sa.Column("reason", sa.String(length=200), nullable=True),
        sa.PrimaryKeyConstraint("user_id"),
    )
    op.create_table(
        "oidc_login_states",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("kind", sa.String(length=16), nullable=False),
        sa.Column("nonce", sa.String(length=64), nullable=True),
        sa.Column("code_verifier", sa.String(length=128), nullable=True),
        sa.Column("next_path", sa.String(length=300), nullable=True),
        sa.Column("payload", sa.JSON(), nullable=False),
        sa.Column("created_at", UTC(timezone=True), nullable=False),
        sa.Column("expires_at", UTC(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    with op.batch_alter_table("oidc_login_states") as b:
        b.create_index("ix_oidc_login_states_expires_at", ["expires_at"])
    op.create_table(
        "scenario_controls",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("execution_id", sa.String(length=40), nullable=False),
        sa.Column("command", sa.String(length=16), nullable=False),
        sa.Column("payload", sa.JSON(), nullable=False),
        sa.Column("issued_by", sa.String(length=64), nullable=False),
        sa.Column("created_at", UTC(timezone=True), nullable=False),
        sa.Column("processed_at", UTC(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint("id"),
    )
    with op.batch_alter_table("scenario_controls") as b:
        b.create_index("ix_scenario_controls_execution_id", ["execution_id"])
        b.create_index("ix_scenario_controls_processed_at", ["processed_at"])
    with op.batch_alter_table("scenario_executions") as b:
        b.add_column(sa.Column("owner_node", sa.String(length=64), nullable=True))
        b.add_column(sa.Column("heartbeat_at", UTC(timezone=True), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("scenario_executions") as b:
        b.drop_column("heartbeat_at")
        b.drop_column("owner_node")
    op.drop_table("scenario_controls")
    op.drop_table("oidc_login_states")
    op.drop_table("auth_session_cutoffs")
    op.drop_table("auth_sessions")
