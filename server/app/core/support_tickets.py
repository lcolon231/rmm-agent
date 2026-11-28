# SPDX-License-Identifier: AGPL-3.0-only
"""Support ticket write boundary (issue #350). Callers own transactions and
lock the agent row first, which serializes every bound checked here."""
from datetime import datetime, timedelta, timezone
import hmac
import secrets
from urllib.parse import urlencode

from fastapi import HTTPException
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core import audit
from app.core.config import settings
from app.core.redaction import scrub_text
from app.core.security import hash_token
from app.core.support_chat import configured_origin
from app.models.models import TICKET_ACTIVE_STATUSES, Agent, Client, Site, Ticket, TicketIntake

CAPABILITY = "support-ticket-v1"
# The end user is authenticated only by the single-use intake token, so the
# chain names the role rather than an identity it cannot prove.
END_USER = "support_ticket:end_user"


def now():
    return datetime.now(timezone.utc)


def utc(value):
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def fail(code, status=400):
    raise HTTPException(status, detail={"code": "support_ticket_" + code})


async def open_ticket_count(db, agent_id):
    return int(await db.scalar(select(func.count()).select_from(Ticket).where(
        Ticket.agent_id == agent_id, Ticket.status.in_(TICKET_ACTIVE_STATUSES),
    )) or 0)


def require_open_capacity(count):
    if count >= settings.support_ticket_max_open_per_agent:
        fail("open_limit", 409)


async def open_intake(db: AsyncSession, agent: Agent, submitter_username: str | None):
    """Mint a single-use intake token and return the form URL carrying it."""
    origin = configured_origin()
    if origin is None:
        fail("not_configured", 503)
    since = now() - timedelta(hours=1)
    recent = await db.scalar(select(func.count()).select_from(TicketIntake).where(
        TicketIntake.agent_id == agent.id, TicketIntake.created_at > since,
    ))
    if recent >= settings.support_ticket_max_intakes_per_hour:
        fail("intake_rate_limited", 429)
    # Refuse early so the end user is not handed a form they cannot submit;
    # submission re-checks, since tickets may be filed between the two.
    require_open_capacity(await open_ticket_count(db, agent.id))
    client_id = await db.scalar(select(Site.client_id).where(Site.id == agent.site_id))
    token = secrets.token_urlsafe(32)
    intake = TicketIntake(
        agent_id=agent.id,
        client_id=client_id,
        token_hash=hash_token(token),
        token_expires_at=now() + timedelta(seconds=settings.support_ticket_intake_ttl_seconds),
        submitter_username=submitter_username,
    )
    db.add(intake)
    await db.flush()
    # A fragment never reaches access logs or the Referer header.
    url = origin + "/ticket#" + urlencode({"i": intake.id, "t": token, "expires": intake.token_expires_at.isoformat()})
    return {"intake_id": intake.id, "url": url, "token_expires_at": intake.token_expires_at}


def verify(intake, token):
    # A spent intake's hash is cleared, so it fails the same comparison.
    if not hmac.compare_digest(hash_token(token), intake.token_hash):
        fail("token_invalid", 403)
    if utc(intake.token_expires_at) <= now():
        fail("token_expired", 401)


def bounded(text, name, limit):
    if not text.strip():
        fail(f"{name}_required")
    if len(text.encode("utf-8")) > limit:
        fail(f"{name}_too_large")
    scrubbed = scrub_text(text)
    # Redaction markers can lengthen the text; the stored value obeys the bound too.
    if len(scrubbed.encode("utf-8")) > limit:
        fail(f"{name}_too_large")
    return scrubbed


async def submit(db: AsyncSession, intake: TicketIntake, agent: Agent, subject: str, description: str, **evidence):
    """Spend the intake and file the ticket. Only scrubbed text is stored."""
    subject = bounded(subject.strip(), "subject", settings.support_ticket_max_subject_bytes)
    description = bounded(description, "description", settings.support_ticket_max_description_bytes)
    require_open_capacity(await open_ticket_count(db, agent.id))
    # Locking the tenant row serializes numbering across the tenant's endpoints.
    await db.scalar(select(Client.id).where(Client.id == intake.client_id).with_for_update())
    number = (await db.scalar(select(func.max(Ticket.number)).where(Ticket.client_id == intake.client_id)) or 0) + 1
    ticket = Ticket(
        client_id=intake.client_id,
        agent_id=agent.id,
        number=number,
        subject=subject,
        description=description,
        submitter_username=intake.submitter_username,
        hostname=agent.hostname or "",
        os=" ".join(part for part in (agent.os, agent.os_version) if part),
        agent_version=agent.agent_version or "",
        last_heartbeat_at=agent.last_seen_at,
    )
    db.add(ticket)
    intake.spent_at = now()
    intake.token_hash = ""
    await db.flush()
    # Identifiers only: the subject and description never enter the chain.
    await audit.record(
        db,
        action="ticket.created",
        agent_id=agent.id,
        detail={"ticket_id": ticket.id, "ticket_number": ticket.number, "intake_id": intake.id},
        **evidence,
    )
    return ticket
