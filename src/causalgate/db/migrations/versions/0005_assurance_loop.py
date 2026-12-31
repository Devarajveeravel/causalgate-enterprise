"""Assurance loop: decision journal + receipts (Policy Time Machine, Decision Receipts) and autonomy budgets.

Revision ID: 0005
Revises: 0004
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

import causalgate.db.models

revision: str = "0005"
down_revision: Union[str, Sequence[str], None] = "0004"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

UTC = causalgate.db.models.UTCDateTime


def upgrade() -> None:
    op.create_table(
        "decision_journal",
        sa.Column("id", sa.String(length=40), nullable=False),
        sa.Column("ts", sa.String(length=40), nullable=False),
        sa.Column("source", sa.String(length=32), nullable=False),
        sa.Column("run_id", sa.String(length=64), nullable=True),
        sa.Column("principal_id", sa.String(length=64), nullable=False),
        sa.Column("principal_role", sa.String(length=32), nullable=False),
        sa.Column("tool_name", sa.String(length=128), nullable=False),
        sa.Column("server_id", sa.String(length=64), nullable=True),
        sa.Column("plan_step_id", sa.String(length=64), nullable=True),
        sa.Column("arguments", sa.JSON(), nullable=False),
        sa.Column("observed", sa.JSON(), nullable=False),
        sa.Column("policy_version", sa.Integer(), nullable=False),
        sa.Column("policy_hash", sa.String(length=64), nullable=False),
        sa.Column("base_action", sa.String(length=32), nullable=False),
        sa.Column("action", sa.String(length=32), nullable=False),
        sa.Column("codes", sa.JSON(), nullable=False),
        sa.Column("engine_version", sa.String(length=32), nullable=False),
        sa.Column("input_salt", sa.String(length=64), nullable=False),
        sa.Column("receipt", sa.Text(), nullable=False),
        sa.Column("leaf_hash", sa.String(length=64), nullable=False),
        sa.Column("batch_id", sa.Integer(), nullable=True),
        sa.Column("leaf_index", sa.Integer(), nullable=True),
        sa.PrimaryKeyConstraint("id"),
    )
    with op.batch_alter_table("decision_journal") as b:
        for col in ("ts", "source", "run_id", "principal_id", "tool_name", "action", "batch_id"):
            b.create_index(f"ix_decision_journal_{col}", [col], unique=False)
    op.create_table(
        "receipt_batches",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("root", sa.String(length=64), nullable=False),
        sa.Column("size", sa.Integer(), nullable=False),
        sa.Column("head", sa.Text(), nullable=False),
        sa.Column("signature", sa.String(length=128), nullable=False),
        sa.Column("public_key_id", sa.String(length=32), nullable=False),
        sa.Column("audit_seq", sa.Integer(), nullable=True),
        sa.Column("created_at", sa.String(length=40), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_table(
        "autonomy_budgets",
        sa.Column("principal_id", sa.String(length=64), nullable=False),
        sa.Column("balance", sa.Float(), nullable=False),
        sa.Column("spent_total", sa.Float(), nullable=False),
        sa.Column("earned_total", sa.Float(), nullable=False),
        sa.Column("decisions", sa.Integer(), nullable=False),
        sa.Column("history", sa.JSON(), nullable=False),
        sa.Column("updated_at", UTC(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("principal_id"),
    )


def downgrade() -> None:
    op.drop_table("autonomy_budgets")
    op.drop_table("receipt_batches")
    with op.batch_alter_table("decision_journal") as b:
        for col in ("ts", "source", "run_id", "principal_id", "tool_name", "action", "batch_id"):
            b.drop_index(f"ix_decision_journal_{col}")
    op.drop_table("decision_journal")
