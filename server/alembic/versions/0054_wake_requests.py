# SPDX-License-Identifier: AGPL-3.0-only
"""Wake an offline endpoint through a same-site wake proxy (issue #369).

* ``commandkind`` gains ``wake_on_lan`` (PostgreSQL only; SQLite stores the
  enum as text).
* ``wake_requests`` holds one row per operator wake request: the target, who
  asked, the chosen wake proxies and their command ids, and the outcome.

Compatibility and rollout: additive. A new enum value and a new table, which
an older application binary never reads, so the schema is safe to apply ahead
of the build that uses it and safe to leave applied if that build is rolled
back.

Rollback: forward-only. Crossing back below this revision requires the
exact-revision restore procedure in docs/ROLLBACK.md.

Revision ID: 0054
Revises: 0053
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0054"
down_revision = "0053"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        op.execute("ALTER TYPE commandkind ADD VALUE IF NOT EXISTS 'wake_on_lan'")

    op.create_table(
        "wake_requests",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column(
            "target_agent_id",
            sa.String(length=36),
            sa.ForeignKey("agents.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "requested_by_operator_id",
            sa.String(length=36),
            sa.ForeignKey("operators.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("requested_by_email", sa.String(length=320), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("proxies", sa.JSON(), nullable=False),
        sa.Column("mac_count", sa.Integer(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index(
        "ix_wake_requests_target_created",
        "wake_requests",
        ["target_agent_id", "created_at"],
    )


def downgrade() -> None:
    raise RuntimeError(
        "NodeLink migrations are forward-only; restore a tested backup or apply a forward fix"
    )
