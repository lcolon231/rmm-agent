# SPDX-License-Identifier: AGPL-3.0-only
"""Endpoint support tickets: intakes and tickets (issue #350).

* ``ticket_intakes`` holds single-use intake credentials an agent mints for
  the end-user form. Only the SHA-256 of the token is stored; submitting
  clears it. Rows also back the hourly per-endpoint intake bound.
* ``tickets`` holds submitted tickets: scrubbed subject and description, a
  per-tenant number, and the endpoint context snapshot taken at submission.

Statuses and priorities are application-validated short strings, not database
ENUM types, so no PostgreSQL type is created here.

Compatibility and rollout: every change is additive. Both tables start empty
and are never read by an older application binary, so the schema is safe to
apply ahead of the build that uses it and safe to leave applied if that build
is rolled back. Agents opt in by advertising ``support-ticket-v1``.

Rollback: forward-only. Crossing back below this revision requires the
exact-revision restore procedure in docs/ROLLBACK.md.

Revision ID: 0052
Revises: 0051
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0052"
down_revision = "0051"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "ticket_intakes",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("agent_id", sa.String(length=36), sa.ForeignKey("agents.id", ondelete="CASCADE"), nullable=False),
        sa.Column("client_id", sa.String(length=36), sa.ForeignKey("clients.id", ondelete="CASCADE"), nullable=False),
        sa.Column("token_hash", sa.String(length=64), nullable=False),
        sa.Column("token_expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("submitter_username", sa.String(length=256)),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("spent_at", sa.DateTime(timezone=True)),
    )
    op.create_index("ix_ticket_intakes_agent_created", "ticket_intakes", ["agent_id", "created_at"])
    op.create_table(
        "tickets",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("client_id", sa.String(length=36), sa.ForeignKey("clients.id", ondelete="CASCADE"), nullable=False),
        sa.Column("agent_id", sa.String(length=36), sa.ForeignKey("agents.id", ondelete="SET NULL")),
        sa.Column("number", sa.Integer(), nullable=False),
        sa.Column("status", sa.String(length=11), nullable=False),
        sa.Column("priority", sa.String(length=6), nullable=False),
        sa.Column("category", sa.String(length=64)),
        sa.Column("assignee_operator_id", sa.String(length=36), sa.ForeignKey("operators.id", ondelete="SET NULL")),
        sa.Column("subject", sa.String(length=255), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("submitter_username", sa.String(length=256)),
        sa.Column("hostname", sa.String(length=255), nullable=False),
        sa.Column("os", sa.String(length=201), nullable=False),
        sa.Column("agent_version", sa.String(length=50), nullable=False),
        sa.Column("last_heartbeat_at", sa.DateTime(timezone=True)),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("viewed_at", sa.DateTime(timezone=True)),
        sa.UniqueConstraint("client_id", "number", name="uq_ticket_client_number"),
    )
    op.create_index("ix_tickets_client_status", "tickets", ["client_id", "status"])
    op.create_index("ix_tickets_agent_status", "tickets", ["agent_id", "status"])


def downgrade() -> None:
    raise RuntimeError(
        "NodeLink migrations are forward-only; restore a tested backup or apply a forward fix"
    )
