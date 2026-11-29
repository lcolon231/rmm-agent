# SPDX-License-Identifier: AGPL-3.0-only
"""Support tickets tracer bullet (issue #350): an agent opens an intake, the end
user submits the form with the intake token, and an operator sees the ticket."""
import os
from datetime import timedelta
from urllib.parse import parse_qs, urlsplit

os.environ.setdefault("DATABASE_URL", "sqlite+aiosqlite:///./test_support_tickets.db")
os.environ.setdefault("SECRET_KEY", "test-secret")
os.environ.setdefault("DEBUG", "false")

import httpx
import pytest
from sqlalchemy import func, select

from app.core import audit
from app.core import support_tickets as core
from app.core.config import Settings, settings
from app.core.database import AsyncSessionLocal, Base, engine
from app.core.ratelimit import support_chat_open_limiter, support_ticket_submit_limiter
from app.core.retention import prune_expired
from app.core.security import hash_password, hash_token
from app.main import app
from app.models.models import (
    Agent,
    AgentTrustState,
    AuditEvent,
    Client,
    ClientRole,
    Operator,
    OperatorClientMembership,
    OperatorRole,
    Site,
    SupportConversation,
    Ticket,
    TicketIntake,
)

CAPABILITY = "support-ticket-v1"
CHAT_LAUNCH = "support-chat-launch-v1"


@pytest.fixture
async def env(monkeypatch):
    monkeypatch.setattr(settings, "support_chat_base_url", "https://support.example.test")
    support_ticket_submit_limiter.reset()
    support_chat_open_limiter.reset()
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
        await conn.run_sync(Base.metadata.create_all)
    async with AsyncSessionLocal() as db:
        tenant = Client(name="Ticket tenant")
        other = Client(name="Other tenant")
        db.add_all([tenant, other])
        await db.flush()
        site = Site(client_id=tenant.id, name="HQ")
        db.add(site)
        await db.flush()
        # index 0 and 1: ticket-capable, and only 0 honors a technician chat
        # launch; index 2: predates support-ticket-v1.
        capabilities = {0: ["support-chat-v1", CHAT_LAUNCH, CAPABILITY], 1: [CAPABILITY], 2: ["support-chat-v1"]}
        agents = [
            Agent(site_id=site.id, hostname=f"TICKET-{i}", os="windows", os_version="10.0.22631",
                  agent_version="0.1.13", last_seen_at=core.now() - timedelta(minutes=2),
                  token_hash=hash_token(f"agent-{i}"), supported_capabilities=capabilities[i])
            for i in range(3)
        ]
        tech = Operator(email="tech@nodelink.test", password_hash=hash_password("pw"), role=OperatorRole.operator)
        outsider = Operator(email="outsider@nodelink.test", password_hash=hash_password("pw"), role=OperatorRole.operator)
        viewer = Operator(email="viewer@nodelink.test", password_hash=hash_password("pw"), role=OperatorRole.operator)
        db.add_all([*agents, tech, outsider, viewer])
        await db.flush()
        db.add_all([
            OperatorClientMembership(operator_id=tech.id, client_id=tenant.id, role=ClientRole.client_operator,
                                     granted_by="test-seed", reason="test-seed"),
            OperatorClientMembership(operator_id=outsider.id, client_id=other.id, role=ClientRole.client_operator,
                                     granted_by="test-seed", reason="test-seed"),
            OperatorClientMembership(operator_id=viewer.id, client_id=tenant.id, role=ClientRole.client_readonly,
                                     granted_by="test-seed", reason="test-seed"),
        ])
        await db.commit()
        ids = [a.id for a in agents]
        tenant_id = tenant.id
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://t/api/v1") as api:
        yield api, ids, tenant_id
    await engine.dispose()


def agent_auth(agent=0):
    return {"Authorization": f"Bearer agent-{agent}"}


async def intake(api, agent=0, **body):
    return await api.post("/support/agent/ticket-intakes", headers=agent_auth(agent), json=body or None)


async def opened(api, agent=0, **body):
    response = await intake(api, agent, **body)
    assert response.status_code == 200, response.text
    data = response.json()
    url = urlsplit(data["url"])
    assert url.path == "/ticket" and not url.query
    fragment = parse_qs(url.fragment)
    assert fragment["i"] == [data["intake_id"]]
    return "/support/ticket-intakes/" + data["intake_id"], {"Authorization": "Bearer " + fragment["t"][0]}


async def submit(api, path, auth, subject="Printer offline", description="The second-floor printer shows offline."):
    return await api.post(path, headers=auth, json={"subject": subject, "description": description})


async def login(api, email="tech@nodelink.test"):
    response = await api.post("/auth/login", json={"email": email, "password": "pw"})
    assert response.status_code == 200, response.text
    return {"Authorization": "Bearer " + response.json()["access_token"]}


def code(response):
    return response.json()["detail"]["code"]


async def test_end_user_submits_and_operator_sees_ticket_with_context(env):
    api, ids, tenant = env
    path, auth = await opened(api, submitter_username="CLINIC\\jdoe")
    submitted = await submit(api, path, auth)
    assert submitted.status_code == 201, submitted.text
    assert submitted.json() == {"number": 1}
    assert submitted.headers["cache-control"] == "no-store"

    tech = await login(api)
    assert (await api.get("/support/tickets/new-count", headers=tech)).json() == {"new": 1}
    listing = (await api.get("/support/tickets", headers=tech)).json()["tickets"]
    assert len(listing) == 1
    summary = listing[0]
    assert summary["number"] == 1 and summary["agent_id"] == ids[0] and summary["endpoint"] == "TICKET-0"
    assert summary["subject"] == "Printer offline"
    assert (summary["status"], summary["priority"], summary["category"], summary["assignee"]) == ("open", "normal", None, None)
    assert summary["new"] is True

    detail = (await api.get(f"/support/tickets/{summary['id']}", headers=tech)).json()
    assert detail["description"] == "The second-floor printer shows offline."
    assert detail["submitter_username"] == "CLINIC\\jdoe"
    assert detail["context"]["hostname"] == "TICKET-0"
    assert detail["context"]["os"] == "windows 10.0.22631"
    assert detail["context"]["agent_version"] == "0.1.13"
    assert detail["context"]["last_heartbeat_at"]
    # Opening the ticket clears the new-ticket badge.
    assert (await api.get("/support/tickets/new-count", headers=tech)).json() == {"new": 0}
    assert (await api.get("/support/tickets", headers=tech)).json()["tickets"][0]["new"] is False
    async with AsyncSessionLocal() as db:
        ticket = await db.scalar(select(Ticket))
        assert ticket.client_id == tenant


# --- Agent intake refusals ---------------------------------------------------

@pytest.mark.parametrize("trust", [AgentTrustState.quarantined, AgentTrustState.revoked])
async def test_untrusted_agent_cannot_open_intake_and_its_tokens_stop_working(env, trust):
    api, ids, _ = env
    path, auth = await opened(api)
    async with AsyncSessionLocal() as db:
        (await db.get(Agent, ids[0])).trust_state = trust
        await db.commit()
    refused = await intake(api)
    if trust is AgentTrustState.quarantined:
        # A quarantined credential still authenticates; the intake route refuses it.
        assert refused.status_code == 403 and code(refused) == "support_ticket_agent_untrusted"
    else:
        assert refused.status_code == 401  # a revoked credential no longer authenticates
    refused = await submit(api, path, auth)
    assert refused.status_code == 403 and code(refused) == "support_ticket_token_invalid"
    async with AsyncSessionLocal() as db:
        assert await db.scalar(select(func.count()).select_from(Ticket)) == 0


async def test_agent_without_capability_is_refused(env):
    api, _, _ = env
    refused = await intake(api, 2)
    assert refused.status_code == 403 and code(refused) == "support_ticket_unsupported"


async def test_intake_requires_configured_origin(env, monkeypatch):
    api, _, _ = env
    monkeypatch.setattr(settings, "support_chat_base_url", None)
    refused = await intake(api)
    assert refused.status_code == 503 and code(refused) == "support_ticket_not_configured"


async def test_intake_rejects_unknown_fields_and_oversized_username(env):
    api, _, _ = env
    assert (await intake(api, submitter_username="u" * 257)).status_code == 422
    assert (await intake(api, ticket_id="x")).status_code == 422


# --- Token: single use, expiry, separation from agent credentials ------------

async def test_intake_token_is_single_use(env):
    api, _, _ = env
    path, auth = await opened(api)
    assert (await submit(api, path, auth)).status_code == 201
    again = await submit(api, path, auth, subject="Second try")
    assert again.status_code == 403 and code(again) == "support_ticket_token_invalid"
    async with AsyncSessionLocal() as db:
        row = await db.scalar(select(TicketIntake))
        assert row.spent_at and row.token_hash == ""
        assert await db.scalar(select(func.count()).select_from(Ticket)) == 1


async def test_intake_token_expires(env):
    api, _, _ = env
    path, auth = await opened(api)
    async with AsyncSessionLocal() as db:
        (await db.scalar(select(TicketIntake))).token_expires_at = core.now() - timedelta(seconds=1)
        await db.commit()
    refused = await submit(api, path, auth)
    assert refused.status_code == 401 and code(refused) == "support_ticket_token_expired"


async def test_token_is_scoped_to_its_intake_and_required(env):
    api, _, _ = env
    path, auth = await opened(api)
    other, _ = await opened(api, 1)
    wrong = await submit(api, other, auth)
    assert wrong.status_code == 403 and code(wrong) == "support_ticket_token_invalid"
    missing = await api.post(path, json={"subject": "s", "description": "d"})
    assert missing.status_code == 401 and code(missing) == "support_ticket_token_required"
    unknown = await submit(api, "/support/ticket-intakes/00000000-0000-4000-8000-000000000000", auth)
    assert unknown.status_code == 403 and code(unknown) == "support_ticket_token_invalid"


async def test_agent_credentials_cannot_submit_and_intake_token_cannot_call_agent_routes(env):
    api, _, _ = env
    path, auth = await opened(api)
    refused = await submit(api, path, agent_auth(0))
    assert refused.status_code == 403 and code(refused) == "support_ticket_token_invalid"
    assert (await api.post("/support/agent/ticket-intakes", headers=auth)).status_code == 401
    assert (await api.post("/support/agent/conversations", headers=auth)).status_code == 401
    assert (await api.post("/heartbeat", headers=auth, json={})).status_code == 401


async def test_submissions_are_rate_limited_per_intake(env):
    api, _, _ = env
    path, auth = await opened(api)
    for _ in range(10):
        assert (await submit(api, path, auth, subject=" ")).status_code == 400
    limited = await submit(api, path, auth)
    assert limited.status_code == 429 and code(limited) == "support_ticket_rate_limited"


# --- Byte bounds, scrubbing, caps --------------------------------------------

@pytest.mark.parametrize("subject,description,expected", [
    ("   ", "body", "support_ticket_subject_required"),
    ("é" * 101, "body", "support_ticket_subject_too_large"),
    ("subject", " \n ", "support_ticket_description_required"),
    ("subject", "é" * 2049, "support_ticket_description_too_large"),
    # Within the bound as typed, over it once the scrubber inserts its marker.
    ("subject", "a" * (4096 - 11) + " password=x", "support_ticket_description_too_large"),
])
async def test_byte_bounds_refuse_without_spending_the_token(env, subject, description, expected):
    api, _, _ = env
    path, auth = await opened(api)
    refused = await submit(api, path, auth, subject=subject, description=description)
    assert refused.status_code == 400 and code(refused) == expected
    assert (await submit(api, path, auth, subject="s" * 200, description="d" * 4096)).status_code == 201


async def test_credentials_in_ticket_text_never_reach_the_database(env, caplog):
    api, _, _ = env
    path, auth = await opened(api)
    _, other_auth = await opened(api, 1)
    other_token = other_auth["Authorization"].split()[1]
    pasted_link = "https://support.example.test/ticket#i=x&t=" + other_token
    description = f"VPN fails. Bearer very-secret-ticket-credential-12345 and {pasted_link}"
    submitted = await submit(api, path, auth, subject="password=hunter2-secret", description=description)
    assert submitted.status_code == 201, submitted.text
    async with AsyncSessionLocal() as db:
        ticket = await db.scalar(select(Ticket))
    for secret in ("very-secret-ticket", "hunter2-secret", other_token):
        assert secret not in ticket.subject and secret not in ticket.description
        assert secret not in caplog.text
    assert "VPN fails." in ticket.description


async def test_open_ticket_cap_refuses_new_intakes_and_submissions(env, monkeypatch):
    api, _, _ = env
    monkeypatch.setattr(settings, "support_ticket_max_open_per_agent", 1)
    path, auth = await opened(api)
    late_path, late_auth = await opened(api)
    assert (await submit(api, path, auth)).status_code == 201
    refused = await intake(api)
    assert refused.status_code == 409 and code(refused) == "support_ticket_open_limit"
    # An intake minted before the cap filled is refused at submission too.
    refused = await submit(api, late_path, late_auth)
    assert refused.status_code == 409 and code(refused) == "support_ticket_open_limit"
    # The cap is per endpoint.
    assert (await intake(api, 1)).status_code == 200


async def test_intakes_are_bounded_per_hour_per_endpoint(env):
    api, ids, _ = env
    for _ in range(settings.support_ticket_max_intakes_per_hour):
        assert (await intake(api)).status_code == 200
    refused = await intake(api)
    assert refused.status_code == 429 and code(refused) == "support_ticket_intake_rate_limited"
    assert (await intake(api, 1)).status_code == 200
    async with AsyncSessionLocal() as db:
        for row in (await db.scalars(select(TicketIntake).where(TicketIntake.agent_id == ids[0]))).all():
            row.created_at = core.now() - timedelta(hours=1, seconds=1)
        await db.commit()
    assert (await intake(api)).status_code == 200


@pytest.mark.parametrize("field,value", [
    ("support_ticket_max_open_per_agent", 6),
    ("support_ticket_max_open_per_agent", 0),
    ("support_ticket_max_intakes_per_hour", 6),
    ("support_ticket_max_subject_bytes", 201),
    ("support_ticket_max_description_bytes", 4097),
    ("support_ticket_intake_ttl_seconds", 59),
    ("support_ticket_intake_ttl_seconds", 3601),
])
def test_configuration_bounds(field, value):
    from pydantic import ValidationError
    with pytest.raises(ValidationError):
        Settings(**{field: value})


# --- Operator side -------------------------------------------------------------

async def test_ticket_numbers_are_per_tenant_and_sequential(env):
    api, _, _ = env
    numbers = []
    for agent in (0, 1, 0):
        path, auth = await opened(api, agent)
        numbers.append((await submit(api, path, auth)).json()["number"])
    assert numbers == [1, 2, 3]


async def test_cross_tenant_operator_gets_404_and_empty_list(env):
    api, _, _ = env
    path, auth = await opened(api)
    assert (await submit(api, path, auth)).status_code == 201
    tech = await login(api)
    ticket_id = (await api.get("/support/tickets", headers=tech)).json()["tickets"][0]["id"]
    outsider = await login(api, "outsider@nodelink.test")
    assert (await api.get("/support/tickets", headers=outsider)).json() == {"tickets": []}
    assert (await api.get("/support/tickets/new-count", headers=outsider)).json() == {"new": 0}
    assert (await api.get(f"/support/tickets/{ticket_id}", headers=outsider)).status_code == 404
    assert (await api.get("/support/tickets/00000000-0000-4000-8000-000000000000", headers=tech)).status_code == 404
    # The outsider's 404 did not mark the ticket seen.
    assert (await api.get("/support/tickets/new-count", headers=tech)).json() == {"new": 1}


async def test_ticket_created_audit_event_carries_no_ticket_text(env):
    api, ids, _ = env
    path, auth = await opened(api, submitter_username="jdoe-private")
    subject, description = "Jane Roe cannot print", "patient DOB 1970-01-01 on screen"
    assert (await submit(api, path, auth, subject=subject, description=description)).status_code == 201
    async with AsyncSessionLocal() as db:
        events = (await db.scalars(select(AuditEvent).where(AuditEvent.action == "ticket.created"))).all()
        ticket = await db.scalar(select(Ticket))
        ok, broken = await audit.verify_chain(db)
    assert ok, broken
    assert len(events) == 1
    event = events[0]
    assert event.actor == "support_ticket:end_user" and event.agent_id == ids[0]
    assert set(event.detail) == {"ticket_id", "ticket_number", "intake_id"}
    assert event.detail["ticket_id"] == ticket.id and event.detail["ticket_number"] == 1
    stored = str(event.detail)
    for secret in (subject, description, "jdoe-private", auth["Authorization"].split()[1]):
        assert secret not in stored


# --- Support chat from a ticket (issue #353) ---------------------------------

async def filed(api, agent=0):
    path, auth = await opened(api, agent)
    assert (await submit(api, path, auth)).status_code == 201
    tech = await login(api)
    return tech, (await api.get("/support/tickets", headers=tech)).json()["tickets"][0]["id"]


async def test_starting_a_chat_from_a_ticket_launches_it_and_links_the_conversation(env):
    api, _, _ = env
    tech, ticket_id = await filed(api)
    before = (await api.get(f"/support/tickets/{ticket_id}", headers=tech)).json()
    assert before["support_conversation_id"] is None
    assert before["chat_launch_capable"] is True

    started = await api.post(f"/support/tickets/{ticket_id}/support-chat", headers=tech)
    assert started.status_code == 201, started.text
    conversation_id = started.json()["conversation_id"]

    # The endpoint is asked to open the chat on its next heartbeat.
    beat = await api.post("/heartbeat", headers=agent_auth(0), json={})
    assert beat.status_code == 200, beat.text
    assert urlsplit(beat.json()["chat_launch_requested"]).path == "/chat"
    detail = (await api.get(f"/support/tickets/{ticket_id}", headers=tech)).json()
    assert detail["support_conversation_id"] == conversation_id
    transcript = await api.get(f"/support/conversations/{conversation_id}", headers=tech)
    assert transcript.status_code == 200
    # Audited as the operator, exactly like a launch from the endpoint page.
    async with AsyncSessionLocal() as db:
        opened_events = (await db.scalars(select(AuditEvent).where(AuditEvent.action == "support_chat.opened"))).all()
    assert [(e.actor, e.detail["conversation_id"]) for e in opened_events] == [("tech@nodelink.test", conversation_id)]


async def test_endpoint_that_cannot_honor_a_technician_launch_is_not_launchable(env):
    api, _, _ = env
    # Agent 1 files tickets but does not advertise support-chat-launch-v1.
    tech, ticket_id = await filed(api, agent=1)
    detail = (await api.get(f"/support/tickets/{ticket_id}", headers=tech)).json()
    assert (detail["endpoint_trusted"], detail["chat_launch_capable"]) == (True, False)
    refused = await api.post(f"/support/tickets/{ticket_id}/support-chat", headers=tech)
    assert refused.status_code == 409
    assert refused.json()["detail"]["code"] == "support_chat_unsupported"
    assert (await api.get(f"/support/tickets/{ticket_id}", headers=tech)).json()["support_conversation_id"] is None


async def test_starting_again_reuses_the_open_conversation_and_keeps_the_link(env):
    api, _, _ = env
    tech, first_ticket = await filed(api)
    first = (await api.post(f"/support/tickets/{first_ticket}/support-chat", headers=tech)).json()["conversation_id"]
    again = await api.post(f"/support/tickets/{first_ticket}/support-chat", headers=tech)
    assert again.status_code == 201 and again.json()["conversation_id"] == first
    # A second ticket on the same endpoint joins the conversation already open.
    path, auth = await opened(api)
    assert (await submit(api, path, auth, subject="Scanner jammed")).status_code == 201
    second_ticket = next(t["id"] for t in (await api.get("/support/tickets", headers=tech)).json()["tickets"] if t["id"] != first_ticket)
    joined = await api.post(f"/support/tickets/{second_ticket}/support-chat", headers=tech)
    assert joined.json()["conversation_id"] == first
    for ticket_id in (first_ticket, second_ticket):
        assert (await api.get(f"/support/tickets/{ticket_id}", headers=tech)).json()["support_conversation_id"] == first


async def test_only_client_operators_in_the_tenant_can_start_a_chat(env):
    api, _, _ = env
    _, ticket_id = await filed(api)
    route = f"/support/tickets/{ticket_id}/support-chat"
    viewer = await login(api, "viewer@nodelink.test")
    assert (await api.get(f"/support/tickets/{ticket_id}", headers=viewer)).status_code == 200
    assert (await api.post(route, headers=viewer)).status_code == 403
    outsider = await login(api, "outsider@nodelink.test")
    assert (await api.post(route, headers=outsider)).status_code == 404
    tech = await login(api)
    assert (await api.post("/support/tickets/00000000-0000-4000-8000-000000000000/support-chat", headers=tech)).status_code == 404
    # No refusal launched anything.
    assert (await api.post("/heartbeat", headers=agent_auth(0), json={})).json()["chat_launch_requested"] is None


async def test_ticket_whose_endpoint_was_removed_cannot_start_a_chat(env):
    api, ids, _ = env
    tech, ticket_id = await filed(api)
    async with AsyncSessionLocal() as db:
        ticket = await db.get(Ticket, ticket_id)
        ticket.agent_id = None  # what ondelete=SET NULL leaves behind
        await db.commit()
    detail = (await api.get(f"/support/tickets/{ticket_id}", headers=tech)).json()
    assert (detail["endpoint_trusted"], detail["chat_launch_capable"]) == (False, False)
    refused = await api.post(f"/support/tickets/{ticket_id}/support-chat", headers=tech)
    assert refused.status_code == 409 and code(refused) == "support_ticket_endpoint_removed"


async def test_chat_retention_clears_the_link_and_keeps_the_ticket(env):
    api, _, _ = env
    tech, ticket_id = await filed(api)
    conversation_id = (await api.post(f"/support/tickets/{ticket_id}/support-chat", headers=tech)).json()["conversation_id"]
    assert (await api.post(f"/support/conversations/{conversation_id}/close", headers=tech)).status_code == 200
    old = core.now() - timedelta(days=settings.support_chat_retention_days + 1)
    async with AsyncSessionLocal() as db:
        conversation = await db.get(SupportConversation, conversation_id)
        conversation.closed_at = old
        await db.commit()
    async with AsyncSessionLocal() as db:
        assert (await prune_expired(db, settings)).support_chat_conversations_deleted == 1
        await db.commit()
    detail = await api.get(f"/support/tickets/{ticket_id}", headers=tech)
    assert detail.status_code == 200
    assert detail.json()["support_conversation_id"] is None
