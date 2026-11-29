# SPDX-License-Identifier: AGPL-3.0-only
"""Link a ticket to the support chat started from it (issue #353).

* ``tickets.support_conversation_id`` names the conversation an operator last
  started from the ticket. It is ``SET NULL`` on delete, because chat retention
  prunes closed conversations and the ticket outlives them.

Compatibility and rollout: additive. The column is nullable and starts empty,
and an older application binary never reads it, so the schema is safe to apply
ahead of the build that uses it and safe to leave applied if that build is
rolled back.

Rollback: forward-only. Crossing back below this revision requires the
exact-revision restore procedure in docs/ROLLBACK.md.

Revision ID: 0053
Revises: 0052
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0053"
down_revision = "0052"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("tickets") as batch:
        batch.add_column(sa.Column("support_conversation_id", sa.String(length=36), nullable=True))
        batch.create_foreign_key(
            "fk_tickets_support_conversation_id",
            "support_conversations",
            ["support_conversation_id"],
            ["id"],
            ondelete="SET NULL",
        )


def downgrade() -> None:
    raise RuntimeError(
        "NodeLink migrations are forward-only; restore a tested backup or apply a forward fix"
    )
