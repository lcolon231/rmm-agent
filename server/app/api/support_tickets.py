# SPDX-License-Identifier: AGPL-3.0-only
"""Support tickets (issue #350). Three surfaces, mirroring support chat:

* agent router: the agent's own credential opens an intake for its endpoint;
* intake router: the single-use intake token alone submits one ticket;
* operator router: tenant-scoped list, detail, and new-ticket count, plus
  starting a support chat from a ticket (issue #353).
"""
from uuid import UUID

from fastapi import APIRouter, Depends, Header, HTTPException, Request
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_current_agent, require_role
from app.api.support_chat import can_launch_chat, evidence, launch_response, launch_technician_chat, no_store
from app.core import support_tickets as core
from app.core.database import get_db
from app.core.ratelimit import support_ticket_submit_limiter
from app.core.tenant_scope import assert_client_action, assert_client_visible, client_id_filter
from app.models.models import Agent, AgentTrustState, ClientRole, Operator, OperatorRole, Ticket, TicketIntake, TicketStatus
from app.schemas.support_tickets import TicketIntakeIn, TicketSubmitIn

agent_router = APIRouter(prefix="/support/agent", dependencies=[Depends(no_store)])
intake_router = APIRouter(prefix="/support/ticket-intakes", dependencies=[Depends(no_store)])
operator_router = APIRouter(prefix="/support/tickets", tags=["support-tickets"])

NOT_FOUND = "Ticket not found"


def limit(limiter, key):
    # Ticket-owned so a refusal carries a ticket code, never a chat one.
    if limiter.retry_after(key) is not None:
        core.fail("rate_limited", 429)
    limiter.record_failure(key)


@agent_router.post("/ticket-intakes")
async def open_intake(
    body: TicketIntakeIn | None = None,
    agent: Agent = Depends(get_current_agent),
    db: AsyncSession = Depends(get_db),
):
    # The lock serializes this endpoint's intake and open-ticket bounds.
    agent = await db.scalar(select(Agent).where(Agent.id == agent.id).with_for_update().execution_options(populate_existing=True))
    if agent.trust_state != AgentTrustState.active:
        core.fail("agent_untrusted", 403)
    if core.CAPABILITY not in (agent.supported_capabilities or []):
        core.fail("unsupported", 403)
    return await core.open_intake(db, agent, body.submitter_username if body else None)


async def authorized_intake(intake_id: UUID, authorization: str | None = Header(default=None), db: AsyncSession = Depends(get_db)):
    scheme, _, token = (authorization or "").partition(" ")
    if scheme.lower() != "bearer" or not token or len(token) > 128:
        core.fail("token_required", 401)
    limit(support_ticket_submit_limiter, str(intake_id))
    intake = await db.scalar(select(TicketIntake).where(TicketIntake.id == str(intake_id)).with_for_update())
    if intake is None:
        core.fail("token_invalid", 403)
    core.verify(intake, token)
    agent = await db.scalar(select(Agent).where(Agent.id == intake.agent_id).with_for_update())
    # Quarantining or revoking the endpoint stops its intake tokens working.
    if agent is None or agent.trust_state != AgentTrustState.active:
        core.fail("token_invalid", 403)
    return intake, agent


@intake_router.post("/{intake_id}", status_code=201)
async def submit(body: TicketSubmitIn, request: Request, authorized=Depends(authorized_intake), db: AsyncSession = Depends(get_db)):
    intake, agent = authorized
    ticket = await core.submit(db, intake, agent, body.subject, body.description, **evidence(request, core.END_USER))
    return {"number": ticket.number}


# --- Operator router ---------------------------------------------------------
# Same tenant model as support chat: a cross-tenant or missing ticket is a 404,
# never a 403, so the boundary does not confirm existence.

def _summary(ticket):
    return {
        "id": ticket.id,
        "number": ticket.number,
        "agent_id": ticket.agent_id,
        "endpoint": ticket.hostname or None,
        "subject": ticket.subject,
        "status": ticket.status.value,
        "priority": ticket.priority.value,
        "category": ticket.category,
        "assignee": None,  # assignment arrives with triage
        "created_at": ticket.created_at,
        "new": ticket.viewed_at is None,
    }


@operator_router.get("/new-count")
async def new_count(operator: Operator = Depends(require_role(OperatorRole.operator)), db: AsyncSession = Depends(get_db)):
    total = await db.scalar(select(func.count()).select_from(Ticket).where(
        Ticket.viewed_at.is_(None), client_id_filter(operator, Ticket.client_id),
    ))
    return {"new": int(total or 0)}


@operator_router.get("")
async def list_tickets(operator: Operator = Depends(require_role(OperatorRole.operator)), db: AsyncSession = Depends(get_db)):
    rows = (await db.scalars(
        select(Ticket)
        .where(client_id_filter(operator, Ticket.client_id))
        # Open tickets first, then newest.
        .order_by(Ticket.status != TicketStatus.open, Ticket.created_at.desc())
    )).all()
    return {"tickets": [_summary(ticket) for ticket in rows]}


@operator_router.get("/{ticket_id}")
async def ticket_detail(ticket_id: UUID, operator: Operator = Depends(require_role(OperatorRole.operator)), db: AsyncSession = Depends(get_db)):
    ticket = await db.scalar(select(Ticket).where(Ticket.id == str(ticket_id)).with_for_update())
    if ticket is None:
        raise HTTPException(404, detail=NOT_FOUND)
    await assert_client_visible(operator, ticket.client_id, db, detail=NOT_FOUND)
    # The first operator to open a ticket clears its new-ticket badge.
    if ticket.viewed_at is None:
        ticket.viewed_at = core.now()
        await db.flush()
    agent = await db.get(Agent, ticket.agent_id) if ticket.agent_id else None
    return {
        **_summary(ticket),
        "description": ticket.description,
        "submitter_username": ticket.submitter_username,
        "support_conversation_id": ticket.support_conversation_id,
        # The launch route's own gate, so the button is never live for an
        # endpoint that cannot honor a technician launch.
        "endpoint_trusted": agent is not None and agent.trust_state == AgentTrustState.active,
        "chat_launch_capable": can_launch_chat(agent),
        "context": {
            "hostname": ticket.hostname,
            "os": ticket.os,
            "agent_version": ticket.agent_version,
            "last_heartbeat_at": ticket.last_heartbeat_at,
        },
    }


@operator_router.post("/{ticket_id}/support-chat", status_code=201)
async def start_support_chat(ticket_id: UUID, request: Request, operator: Operator = Depends(require_role(OperatorRole.operator)), db: AsyncSession = Depends(get_db)):
    """Launch (or reuse) the endpoint's support chat and link it to the ticket,
    since a ticket gives the end user no way to reply."""
    ticket = await db.scalar(select(Ticket).where(Ticket.id == str(ticket_id)).with_for_update())
    if ticket is None:
        raise HTTPException(404, detail=NOT_FOUND)
    await assert_client_action(operator, ticket.client_id, db, minimum=ClientRole.client_operator, detail=NOT_FOUND)
    if ticket.agent_id is None:
        core.fail("endpoint_removed", 409)
    conversation = await launch_technician_chat(db, request, operator, ticket.agent_id, not_found=NOT_FOUND)
    ticket.support_conversation_id = conversation.id
    await db.flush()
    return launch_response(conversation)
