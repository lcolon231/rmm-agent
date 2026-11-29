# SPDX-License-Identifier: AGPL-3.0-only
"""Waking an offline endpoint through a same-site wake proxy (issue #369).

Everything is observed through the HTTP API: the wake response, which agents
receive a ``wake_on_lan`` command on their next heartbeat, the audit log, and
the wake read. Proxy ranking is checked by who gets the command, never by
calling the ranking code.
"""
from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone
from uuid import uuid4

os.environ.setdefault("DATABASE_URL", "sqlite+aiosqlite:///./test_wake.db")
os.environ.setdefault("DEBUG", "false")
os.environ.setdefault("SECRET_KEY", "test-secret")
os.environ.setdefault("COMMAND_SIGNING_KEY_PATH", "command_signing_key.pem")

import httpx  # noqa: E402
import pytest  # noqa: E402
import pytest_asyncio  # noqa: E402

from app.core.command_envelope import COMMAND_ENVELOPE_V3  # noqa: E402
from app.core.database import AsyncSessionLocal, Base, engine  # noqa: E402
from app.core.security import hash_password  # noqa: E402
from app.main import app  # noqa: E402
from app.core import wake as wake_core  # noqa: E402
from app.models.models import (  # noqa: E402
    Agent,
    AgentStatus,
    AuditEvent,
    ClientRole,
    Operator,
    OperatorClientMembership,
    OperatorRole,
)
from sqlalchemy import select  # noqa: E402
from tests._tenancy import grant_all_memberships  # noqa: E402

WAKE = "wake-on-lan-v1"
TARGET_MAC = "00:11:22:33:44:55"


@pytest_asyncio.fixture
async def client():
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
        await conn.run_sync(Base.metadata.create_all)
    async with AsyncSessionLocal() as db:
        db.add_all(
            [
                Operator(email="wake-admin@nodelink.test", password_hash=hash_password("admin-pass"), role=OperatorRole.admin, is_platform_admin=True),
                Operator(email="wake-op@nodelink.test", password_hash=hash_password("op-pass"), role=OperatorRole.operator),
                Operator(email="wake-ro@nodelink.test", password_hash=hash_password("ro-pass"), role=OperatorRole.readonly),
                Operator(email="wake-approver@nodelink.test", password_hash=hash_password("approver-pass"), role=OperatorRole.admin, is_platform_admin=True),
                Operator(email="wake-outsider@nodelink.test", password_hash=hash_password("outsider-pass"), role=OperatorRole.operator),
            ]
        )
        await db.commit()
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test/api/v1") as value:
        yield value
    await engine.dispose()


async def auth(client, email="wake-admin@nodelink.test", password="admin-pass"):
    response = await client.post("/auth/login", json={"email": email, "password": password})
    assert response.status_code == 200, response.text
    return {"Authorization": f"Bearer {response.json()['access_token']}"}


async def new_site(client, headers, *, client_id=None):
    if client_id is None:
        organization = (await client.post("/clients", json={"name": f"Wake {uuid4().hex}"}, headers=headers)).json()
        client_id = organization["id"]
    site = (await client.post("/sites", json={"client_id": client_id, "name": f"HQ {uuid4().hex[:6]}"}, headers=headers)).json()
    return client_id, site["id"]


def agent_headers(enrollment):
    return {"Authorization": f"Bearer {enrollment['agent_token']}"}


async def heartbeat(client, enrollment, capabilities=(WAKE,)):
    response = await client.post(
        "/heartbeat",
        headers=agent_headers(enrollment),
        json={
            "supported_command_envelope_versions": [COMMAND_ENVELOPE_V3],
            "supported_capabilities": list(capabilities),
        },
    )
    assert response.status_code == 200, response.text
    return response.json()


async def report_network(client, enrollment, adapters):
    response = await client.post(
        "/agents/me/inventory",
        headers=agent_headers(enrollment),
        json={
            "inventory_schema_version": 1,
            "agent_version": "0.1.2",
            "sections": [
                {
                    "section": "network",
                    "status": "ok",
                    "collected_at": datetime.now(timezone.utc).isoformat(),
                    "payload": {"adapters": adapters},
                }
            ],
        },
    )
    assert response.status_code == 200, response.text


def ethernet(mac=TARGET_MAC, address="192.168.1.10", mask="255.255.255.0", **extra):
    adapter = {"name": "Ethernet", "mac_address": mac, "adapter_type": "Ethernet 802.3", "addresses": [address]}
    if mask is not None:
        adapter["subnet_masks"] = [mask]
    adapter.update(extra)
    return adapter


async def enroll(client, headers, site_id, *, hostname=None, capabilities=(WAKE,), adapters=None):
    token = (await client.post("/enrollment-tokens", json={"site_id": site_id}, headers=headers)).json()["token"]
    response = await client.post(
        "/enroll",
        json={
            "enrollment_token": token,
            "hostname": hostname or f"PC-{uuid4().hex[:6]}",
            "os": "windows",
            "supported_command_envelope_versions": [COMMAND_ENVELOPE_V3],
            "supported_capabilities": list(capabilities),
        },
    )
    assert response.status_code == 200, response.text
    enrollment = response.json()
    await heartbeat(client, enrollment, capabilities)
    if adapters is not None:
        await report_network(client, enrollment, adapters)
    async with AsyncSessionLocal() as db:
        await grant_all_memberships(db)
        # The outsider must stay outside every client.
        outsider = await db.scalar(select(Operator).where(Operator.email == "wake-outsider@nodelink.test"))
        for membership in (await db.execute(select(OperatorClientMembership).where(
            OperatorClientMembership.operator_id == outsider.id
        ))).scalars().all():
            await db.delete(membership)
        await db.commit()
    return enrollment


async def go_offline(enrollment):
    """What the offline sweeper does once heartbeats stop."""
    async with AsyncSessionLocal() as db:
        agent = await db.get(Agent, enrollment["agent_id"])
        agent.status = AgentStatus.offline
        await db.commit()


async def wake_commands(client, enrollment):
    """The wake_on_lan commands this agent receives on its next heartbeat."""
    ack = await heartbeat(client, enrollment)
    return [cmd for cmd in ack["pending_commands"] if cmd["kind"] == "wake_on_lan"]


async def offline_target(client, headers, site_id, **kwargs):
    kwargs.setdefault("adapters", [ethernet()])
    target = await enroll(client, headers, site_id, hostname="TARGET", **kwargs)
    await go_offline(target)
    return target


@pytest.mark.asyncio
async def test_wake_dispatches_signed_magic_packet_command_to_a_same_site_proxy(client):
    headers = await auth(client)
    _, site_id = await new_site(client, headers)
    proxy = await enroll(client, headers, site_id, hostname="PROXY", adapters=[ethernet(mac="aa:bb:cc:dd:ee:01", address="192.168.1.20")])
    target = await offline_target(client, headers, site_id)

    response = await client.post(f"/endpoints/{target['agent_id']}/wake", headers=headers, json={})

    assert response.status_code == 201, response.text
    wake = response.json()
    assert wake["status"] == "pending"
    assert [p["agent_id"] for p in wake["proxies"]] == [proxy["agent_id"]]
    assert wake["proxies"][0]["hostname"] == "PROXY"
    commands = await wake_commands(client, proxy)
    assert len(commands) == 1
    assert commands[0]["payload"] == {"mac_addresses": [TARGET_MAC]}
    assert commands[0]["id"] == wake["proxies"][0]["command_id"]
    assert commands[0]["signature"]


async def wake(client, headers, target, **body):
    return await client.post(f"/endpoints/{target['agent_id']}/wake", headers=headers, json=body)


async def wake_status(client, headers, target):
    response = await client.get(f"/endpoints/{target['agent_id']}/wake", headers=headers)
    assert response.status_code == 200, response.text
    return response.json()


async def audit_events(action):
    async with AsyncSessionLocal() as db:
        return list((await db.execute(select(AuditEvent).where(AuditEvent.action == action))).scalars().all())


@pytest.mark.asyncio
async def test_wake_includes_every_physical_mac_and_skips_virtual_adapters(client):
    headers = await auth(client)
    _, site_id = await new_site(client, headers)
    proxy = await enroll(client, headers, site_id, adapters=[ethernet(mac="aa:bb:cc:dd:ee:01")])
    target = await offline_target(client, headers, site_id, adapters=[
        ethernet(mac="00-11-22-33-44-55"),
        ethernet(mac="00:11:22:33:44:66", name="Dock Ethernet"),
        ethernet(mac="00:15:5d:00:00:01", name="vEthernet (Default Switch)"),
        ethernet(mac="00:00:00:00:00:00", name="Ethernet 3"),
        {"name": "No MAC", "addresses": []},
    ])

    assert (await wake(client, headers, target)).status_code == 201
    [command] = await wake_commands(client, proxy)
    assert command["payload"] == {"mac_addresses": ["00:11:22:33:44:55", "00:11:22:33:44:66"]}


@pytest.mark.asyncio
async def test_proxies_are_same_site_active_capable_and_never_the_target(client):
    headers = await auth(client)
    client_id, site_id = await new_site(client, headers)
    _, other_site = await new_site(client, headers, client_id=client_id)
    good = await enroll(client, headers, site_id, adapters=[ethernet(mac="aa:bb:cc:dd:ee:01")])
    elsewhere = await enroll(client, headers, other_site, adapters=[ethernet(mac="aa:bb:cc:dd:ee:02")])
    old_agent = await enroll(client, headers, site_id, capabilities=("power-operations-v1",), adapters=[ethernet(mac="aa:bb:cc:dd:ee:03")])
    quarantined = await enroll(client, headers, site_id, adapters=[ethernet(mac="aa:bb:cc:dd:ee:04")])
    response = await client.post(f"/agents/{quarantined['agent_id']}/quarantine", headers=headers, json={"reason": "investigation"})
    assert response.status_code == 200, response.text
    offline_peer = await enroll(client, headers, site_id, adapters=[ethernet(mac="aa:bb:cc:dd:ee:05")])
    await go_offline(offline_peer)
    target = await offline_target(client, headers, site_id)

    response = await wake(client, headers, target)

    assert response.status_code == 201, response.text
    assert [p["agent_id"] for p in response.json()["proxies"]] == [good["agent_id"]]
    assert await wake_commands(client, good)
    assert await wake_commands(client, elsewhere) == []
    ack = await heartbeat(client, old_agent, ("power-operations-v1",))
    assert [c for c in ack["pending_commands"] if c["kind"] == "wake_on_lan"] == []


@pytest.mark.asyncio
async def test_same_subnet_proxies_are_preferred_and_at_most_three_are_used(client):
    headers = await auth(client)
    _, site_id = await new_site(client, headers)
    same = await enroll(client, headers, site_id, hostname="SAME", adapters=[ethernet(mac="aa:bb:cc:dd:ee:10", address="192.168.1.50")])
    others = [
        await enroll(client, headers, site_id, hostname=f"OTHER{i}", adapters=[ethernet(mac=f"aa:bb:cc:dd:ee:2{i}", address=f"10.9.{i}.5")])
        for i in range(3)
    ]
    target = await offline_target(client, headers, site_id, adapters=[ethernet(address="192.168.1.10")])

    response = await wake(client, headers, target)

    assert response.status_code == 201, response.text
    chosen = [p["agent_id"] for p in response.json()["proxies"]]
    assert len(chosen) == 3
    assert chosen[0] == same["agent_id"]
    assert set(chosen[1:]) <= {o["agent_id"] for o in others}
    # Ties on subnet fall back to the most recent heartbeat.
    assert chosen[1:] == [others[2]["agent_id"], others[1]["agent_id"]]


@pytest.mark.asyncio
async def test_inventory_from_agents_without_masks_still_validates(client):
    headers = await auth(client)
    _, site_id = await new_site(client, headers)
    proxy = await enroll(client, headers, site_id, adapters=[ethernet(mac="aa:bb:cc:dd:ee:01", mask=None)])
    target = await offline_target(client, headers, site_id, adapters=[ethernet(mask=None)])
    assert (await wake(client, headers, target)).status_code == 201
    assert await wake_commands(client, proxy)


@pytest.mark.asyncio
async def test_wake_refuses_an_online_target(client):
    headers = await auth(client)
    _, site_id = await new_site(client, headers)
    await enroll(client, headers, site_id, adapters=[ethernet(mac="aa:bb:cc:dd:ee:01")])
    target = await enroll(client, headers, site_id, adapters=[ethernet()])
    response = await wake(client, headers, target)
    assert response.status_code == 409
    assert response.json()["detail"]["code"] == "wake_target_online"


@pytest.mark.asyncio
async def test_wake_refuses_a_revoked_target(client):
    headers = await auth(client)
    _, site_id = await new_site(client, headers)
    await enroll(client, headers, site_id, adapters=[ethernet(mac="aa:bb:cc:dd:ee:01")])
    target = await offline_target(client, headers, site_id)
    response = await client.post(f"/agents/{target['agent_id']}/revoke", headers=headers, json={"reason": "decommissioned"})
    assert response.status_code == 200, response.text
    response = await wake(client, headers, target)
    assert response.status_code == 409
    assert response.json()["detail"]["code"] == "wake_target_revoked"


@pytest.mark.asyncio
async def test_a_quarantined_target_can_be_woken(client):
    headers = await auth(client)
    _, site_id = await new_site(client, headers)
    await enroll(client, headers, site_id, adapters=[ethernet(mac="aa:bb:cc:dd:ee:01")])
    target = await offline_target(client, headers, site_id)
    response = await client.post(f"/agents/{target['agent_id']}/quarantine", headers=headers, json={"reason": "investigation"})
    assert response.status_code == 200, response.text
    assert (await wake(client, headers, target)).status_code == 201


@pytest.mark.asyncio
async def test_wake_refuses_when_no_mac_is_known(client):
    headers = await auth(client)
    _, site_id = await new_site(client, headers)
    await enroll(client, headers, site_id, adapters=[ethernet(mac="aa:bb:cc:dd:ee:01")])
    target = await offline_target(client, headers, site_id, adapters=[ethernet(mac="00:15:5d:00:00:01", name="Hyper-V Virtual Ethernet Adapter")])
    response = await wake(client, headers, target)
    assert response.status_code == 409
    assert response.json()["detail"]["code"] == "wake_no_mac_known"


@pytest.mark.asyncio
async def test_wake_refuses_when_no_proxy_is_online(client):
    headers = await auth(client)
    _, site_id = await new_site(client, headers)
    target = await offline_target(client, headers, site_id)
    response = await wake(client, headers, target)
    assert response.status_code == 409
    assert response.json()["detail"]["code"] == "wake_no_proxy_online"


@pytest.mark.asyncio
async def test_repeat_wake_while_pending_returns_the_existing_wake(client):
    headers = await auth(client)
    _, site_id = await new_site(client, headers)
    proxy = await enroll(client, headers, site_id, adapters=[ethernet(mac="aa:bb:cc:dd:ee:01")])
    target = await offline_target(client, headers, site_id)
    first = (await wake(client, headers, target)).json()

    again = await wake(client, headers, target)

    assert again.status_code == 409
    assert again.json()["detail"]["code"] == "wake_already_pending"
    assert again.json()["detail"]["wake"]["id"] == first["id"]
    assert len(await wake_commands(client, proxy)) == 1


@pytest.mark.asyncio
async def test_readonly_operator_cannot_wake(client):
    admin = await auth(client)
    _, site_id = await new_site(client, admin)
    await enroll(client, admin, site_id, adapters=[ethernet(mac="aa:bb:cc:dd:ee:01")])
    target = await offline_target(client, admin, site_id)
    readonly = await auth(client, "wake-ro@nodelink.test", "ro-pass")

    response = await wake(client, readonly, target)

    assert response.status_code == 403
    status = await wake_status(client, readonly, target)
    assert (status["available"], status["reason"]) == (False, "wake_not_authorized")


@pytest.mark.asyncio
async def test_operator_with_client_operator_membership_can_wake(client):
    admin = await auth(client)
    _, site_id = await new_site(client, admin)
    await enroll(client, admin, site_id, adapters=[ethernet(mac="aa:bb:cc:dd:ee:01")])
    target = await offline_target(client, admin, site_id)
    operator = await auth(client, "wake-op@nodelink.test", "op-pass")
    assert (await wake_status(client, operator, target))["available"] is True
    assert (await wake(client, operator, target)).status_code == 201


@pytest.mark.asyncio
async def test_client_readonly_membership_cannot_wake(client):
    admin = await auth(client)
    client_id, site_id = await new_site(client, admin)
    await enroll(client, admin, site_id, adapters=[ethernet(mac="aa:bb:cc:dd:ee:01")])
    target = await offline_target(client, admin, site_id)
    async with AsyncSessionLocal() as db:
        operator = await db.scalar(select(Operator).where(Operator.email == "wake-op@nodelink.test"))
        membership = await db.scalar(select(OperatorClientMembership).where(
            OperatorClientMembership.operator_id == operator.id,
            OperatorClientMembership.client_id == client_id,
        ))
        membership.role = ClientRole.client_readonly
        await db.commit()
    operator_headers = await auth(client, "wake-op@nodelink.test", "op-pass")
    assert (await wake(client, operator_headers, target)).status_code == 403
    status = await wake_status(client, operator_headers, target)
    assert (status["available"], status["reason"]) == (False, "wake_not_authorized")


@pytest.mark.asyncio
async def test_operator_outside_the_client_cannot_wake_or_see_the_endpoint(client):
    admin = await auth(client)
    _, site_id = await new_site(client, admin)
    await enroll(client, admin, site_id, adapters=[ethernet(mac="aa:bb:cc:dd:ee:01")])
    target = await offline_target(client, admin, site_id)
    outsider = await auth(client, "wake-outsider@nodelink.test", "outsider-pass")

    response = await wake(client, outsider, target)
    status = await client.get(f"/endpoints/{target['agent_id']}/wake", headers=outsider)
    missing = await client.post(f"/endpoints/{uuid4()}/wake", headers=outsider, json={})

    assert response.status_code == status.status_code == missing.status_code == 404
    assert response.json() == missing.json()


@pytest.mark.asyncio
async def test_generic_dispatch_refuses_raw_wake_on_lan(client):
    headers = await auth(client)
    _, site_id = await new_site(client, headers)
    proxy = await enroll(client, headers, site_id, adapters=[ethernet(mac="aa:bb:cc:dd:ee:01")])
    response = await client.post(
        f"/agents/{proxy['agent_id']}/commands",
        headers=headers,
        json={"kind": "wake_on_lan", "payload": {"mac_addresses": [TARGET_MAC]}},
    )
    assert response.status_code == 409
    assert response.json()["detail"]["code"] == "wake_on_lan_requires_wake_request"


@pytest.mark.asyncio
async def test_wake_is_audited_and_succeeds_on_the_targets_next_heartbeat(client):
    headers = await auth(client)
    _, site_id = await new_site(client, headers)
    proxy = await enroll(client, headers, site_id, adapters=[ethernet(mac="aa:bb:cc:dd:ee:01")])
    target = await offline_target(client, headers, site_id)
    created = (await wake(client, headers, target)).json()

    [requested] = await audit_events("wake.requested")
    assert requested.actor == "wake-admin@nodelink.test"
    assert requested.agent_id == target["agent_id"]
    assert requested.detail["proxy_agent_ids"] == [proxy["agent_id"]]
    assert requested.detail["mac_count"] == 1
    assert (await wake_status(client, headers, target))["latest"]["status"] == "pending"

    await heartbeat(client, target)

    status = await wake_status(client, headers, target)
    assert status["latest"]["id"] == created["id"]
    assert status["latest"]["status"] == "succeeded"
    assert status["reason"] == "wake_target_online"
    [decided] = await audit_events("wake.decided")
    assert decided.detail["status"] == "succeeded"
    assert decided.detail["wake_id"] == created["id"]


@pytest.mark.asyncio
async def test_wake_reads_no_response_after_five_minutes_and_can_be_retried(client, monkeypatch):
    headers = await auth(client)
    _, site_id = await new_site(client, headers)
    await enroll(client, headers, site_id, adapters=[ethernet(mac="aa:bb:cc:dd:ee:01")])
    target = await offline_target(client, headers, site_id)
    created = (await wake(client, headers, target)).json()

    almost = datetime.now(timezone.utc) + timedelta(minutes=4, seconds=50)
    monkeypatch.setattr(wake_core, "utcnow", lambda: almost)
    still = await wake_status(client, headers, target)
    assert (still["latest"]["status"], still["reason"]) == ("pending", "wake_already_pending")

    later = datetime.now(timezone.utc) + timedelta(minutes=5, seconds=1)
    monkeypatch.setattr(wake_core, "utcnow", lambda: later)
    status = await wake_status(client, headers, target)
    assert status["latest"]["id"] == created["id"]
    assert status["latest"]["status"] == "no_response"
    assert (status["available"], status["reason"]) == (True, None)
    [decided] = await audit_events("wake.decided")
    assert decided.detail["status"] == "no_response"

    # A late heartbeat does not rewrite a decided outcome.
    await heartbeat(client, target)
    assert len(await audit_events("wake.decided")) == 1


@pytest.mark.asyncio
async def test_wake_availability_reports_a_missing_proxy_then_becomes_available(client):
    headers = await auth(client)
    _, site_id = await new_site(client, headers)
    target = await offline_target(client, headers, site_id)
    assert await wake_status(client, headers, target) == {
        "available": False, "reason": "wake_no_proxy_online", "latest": None,
    }

    await enroll(client, headers, site_id, adapters=[ethernet(mac="aa:bb:cc:dd:ee:01")])
    assert await wake_status(client, headers, target) == {
        "available": True, "reason": None, "latest": None,
    }


@pytest.mark.asyncio
async def test_approval_policy_gates_wake_on_the_target(client):
    headers = await auth(client)
    client_id, site_id = await new_site(client, headers)
    proxy = await enroll(client, headers, site_id, adapters=[ethernet(mac="aa:bb:cc:dd:ee:01")])
    target = await offline_target(client, headers, site_id)
    policy = await client.post("/approval-policies", headers=headers, json={
        "name": "Wake needs a second person", "scope": "client", "scope_id": client_id,
        "command_kinds": ["wake_on_lan"], "required_approvals": 1,
    })
    assert policy.status_code == 201, policy.text

    refused = await wake(client, headers, target)
    assert refused.status_code == 409
    assert refused.json()["detail"]["code"] == "approval_required"
    assert await wake_commands(client, proxy) == []

    request = await client.post("/approval-requests", headers=headers, json={
        "agent_id": target["agent_id"], "kind": "wake_on_lan", "payload": {},
        "reason": "Wake for overnight patching",
    })
    assert request.status_code == 201, request.text
    approver = await auth(client, "wake-approver@nodelink.test", "approver-pass")
    approved = await client.post(
        f"/approval-requests/{request.json()['id']}/approve",
        headers=approver,
        json={"reason": "Approved for patching"},
    )
    assert approved.status_code == 200, approved.text

    response = await wake(client, headers, target, approval_request_id=request.json()["id"])
    assert response.status_code == 201, response.text
    [command] = await wake_commands(client, proxy)
    assert command["payload"] == {"mac_addresses": [TARGET_MAC]}


@pytest.mark.asyncio
async def test_api_token_can_read_and_request_a_wake(client):
    headers = await auth(client)
    client_id, site_id = await new_site(client, headers)
    proxy = await enroll(client, headers, site_id, adapters=[ethernet(mac="aa:bb:cc:dd:ee:01")])
    target = await offline_target(client, headers, site_id)
    operator = await auth(client, "wake-op@nodelink.test", "op-pass")
    minted = await client.post("/api-tokens", headers=operator, json={
        "name": "wake-script", "client_id": client_id,
        "role_ceiling": "operator", "client_role_ceiling": "client_operator",
    })
    assert minted.status_code == 201, minted.text
    token = {"Authorization": f"Bearer {minted.json()['token']}"}

    assert (await wake_status(client, token, target))["available"] is True
    response = await wake(client, token, target)

    assert response.status_code == 201, response.text
    assert await wake_commands(client, proxy)


@pytest.mark.asyncio
async def test_wake_retry_with_the_same_idempotency_key_replays_the_first_wake(client):
    headers = await auth(client)
    _, site_id = await new_site(client, headers)
    proxy = await enroll(client, headers, site_id, adapters=[ethernet(mac="aa:bb:cc:dd:ee:01")])
    target = await offline_target(client, headers, site_id)
    keyed = {**headers, "Idempotency-Key": "wake-retry-1"}

    first = await client.post(f"/endpoints/{target['agent_id']}/wake", headers=keyed, json={})
    second = await client.post(f"/endpoints/{target['agent_id']}/wake", headers=keyed, json={})

    assert first.status_code == second.status_code == 201
    assert first.json()["id"] == second.json()["id"]
    assert len(await wake_commands(client, proxy)) == 1


@pytest.mark.asyncio
async def test_a_heartbeat_after_the_timeout_is_no_response_even_if_nobody_read_the_wake(client, monkeypatch):
    headers = await auth(client)
    _, site_id = await new_site(client, headers)
    await enroll(client, headers, site_id, adapters=[ethernet(mac="aa:bb:cc:dd:ee:01")])
    target = await offline_target(client, headers, site_id)
    created = (await wake(client, headers, target)).json()

    # Switched on by hand hours later; the wake was never read in between.
    later = datetime.now(timezone.utc) + timedelta(hours=3)
    monkeypatch.setattr(wake_core, "utcnow", lambda: later)
    await heartbeat(client, target)

    status = await wake_status(client, headers, target)
    assert status["latest"]["id"] == created["id"]
    assert status["latest"]["status"] == "no_response"
    [decided] = await audit_events("wake.decided")
    assert decided.detail["status"] == "no_response"
