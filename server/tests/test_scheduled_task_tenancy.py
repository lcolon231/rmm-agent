# SPDX-License-Identifier: AGPL-3.0-only
"""Scheduled tasks honour the client boundary on every route (issue #385).

A task belongs to the client of its target (agent -> site -> client, or
site -> client). Another client's task is indistinguishable from a missing
one, ``client_readonly`` cannot change or fire a task, and run-now fires only
the task it names.
"""
from __future__ import annotations

import os

os.environ.setdefault(
    "DATABASE_URL", "sqlite+aiosqlite:///./test_scheduled_task_tenancy.db"
)
os.environ.setdefault("DEBUG", "false")
os.environ.setdefault("SECRET_KEY", "test-secret")
os.environ.setdefault("COMMAND_SIGNING_KEY_PATH", "command_signing_key.pem")
_OP_A_PW = os.environ.setdefault("NODELINK_TEST_OP_A_PW", "op-a-pw")
_RO_A_PW = os.environ.setdefault("NODELINK_TEST_RO_A_PW", "ro-a-pw")
_PLATFORM_PW = os.environ.setdefault("NODELINK_TEST_PLATFORM_PW", "platform-pw")

from datetime import datetime, timedelta, timezone  # noqa: E402

import httpx  # noqa: E402
import pytest  # noqa: E402
import pytest_asyncio  # noqa: E402
from sqlalchemy import select  # noqa: E402

from app.core.database import AsyncSessionLocal, Base, engine  # noqa: E402
from app.core.security import hash_password  # noqa: E402
from app.main import app  # noqa: E402
from app.models.models import (  # noqa: E402
    Agent,
    AgentTrustState,
    AuditEvent,
    Client as RMMClient,
    ClientRole,
    Command,
    CommandKind,
    Operator,
    OperatorClientMembership,
    OperatorRole,
    ScheduleTargetType,
    ScheduledTask,
    Site,
)


def _task(name: str, target_type: ScheduleTargetType, target_id: str) -> ScheduledTask:
    now = datetime.now(timezone.utc)
    return ScheduledTask(
        name=name,
        target_type=target_type,
        target_id=target_id,
        cron_expression="0 * * * *",
        timezone="UTC",
        kind=CommandKind.scan_updates,
        payload={},
        # Already due, so a run-now that fires every due task would fire it.
        next_run_at=now - timedelta(minutes=5),
        created_at=now,
        updated_at=now,
    )


@pytest_asyncio.fixture
async def tenancy():
    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.drop_all)
        await connection.run_sync(Base.metadata.create_all)

    async with AsyncSessionLocal() as db:
        op_a = Operator(
            email="sched-op-a@nodelink.test",
            password_hash=hash_password(_OP_A_PW),
            role=OperatorRole.operator,
        )
        # Globally an operator, but only client_readonly on A: the client tier
        # alone must stop the mutating routes.
        ro_a = Operator(
            email="sched-ro-a@nodelink.test",
            password_hash=hash_password(_RO_A_PW),
            role=OperatorRole.operator,
        )
        platform = Operator(
            email="sched-platform@nodelink.test",
            password_hash=hash_password(_PLATFORM_PW),
            role=OperatorRole.admin,
            is_platform_admin=True,
        )
        client_a = RMMClient(name="Alpha Clinic")
        client_b = RMMClient(name="Bravo Corp")
        db.add_all([op_a, ro_a, platform, client_a, client_b])
        await db.flush()

        site_a = Site(client_id=client_a.id, name="A-HQ")
        site_b = Site(client_id=client_b.id, name="B-HQ")
        db.add_all([site_a, site_b])
        await db.flush()

        agent_a = Agent(
            site_id=site_a.id, token_hash="agent-a-hash", hostname="A-1",
            os="windows", trust_state=AgentTrustState.active,
        )
        agent_b = Agent(
            site_id=site_b.id, token_hash="agent-b-hash", hostname="B-1",
            os="windows", trust_state=AgentTrustState.active,
        )
        db.add_all([agent_a, agent_b])
        await db.flush()

        task_a_agent = _task("A agent task", ScheduleTargetType.agent, agent_a.id)
        task_a_site = _task("A site task", ScheduleTargetType.site, site_a.id)
        task_b_agent = _task("B agent task", ScheduleTargetType.agent, agent_b.id)
        task_b_site = _task("B site task", ScheduleTargetType.site, site_b.id)
        # Its agent is gone: the task has no client any more.
        task_orphan = _task("Orphan task", ScheduleTargetType.agent, "gone-agent")
        tasks = [task_a_agent, task_a_site, task_b_agent, task_b_site, task_orphan]
        for task in tasks:
            # A fire runs as its creator (issue #384); op_a may run scan_updates.
            task.created_by_operator_id = op_a.id
        db.add_all(tasks)

        db.add_all([
            OperatorClientMembership(
                operator_id=op_a.id, client_id=client_a.id,
                role=ClientRole.client_operator, granted_by="seed", reason="seed",
            ),
            OperatorClientMembership(
                operator_id=ro_a.id, client_id=client_a.id,
                role=ClientRole.client_readonly, granted_by="seed", reason="seed",
            ),
        ])
        await db.commit()
        ids = {
            "client_a": client_a.id,
            "client_b": client_b.id,
            "agent_a": agent_a.id,
            "agent_b": agent_b.id,
            "task_a_agent": task_a_agent.id,
            "task_a_site": task_a_site.id,
            "task_b_agent": task_b_agent.id,
            "task_b_site": task_b_site.id,
            "task_orphan": task_orphan.id,
        }

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://t/api/v1") as client:
        async def login(email: str, password: str) -> dict[str, str]:
            resp = await client.post(
                "/auth/login", json={"email": email, "password": password}
            )
            assert resp.status_code == 200, resp.text
            return {"Authorization": f"Bearer {resp.json()['access_token']}"}

        auth = {
            "op_a": await login("sched-op-a@nodelink.test", _OP_A_PW),
            "ro_a": await login("sched-ro-a@nodelink.test", _RO_A_PW),
            "platform": await login("sched-platform@nodelink.test", _PLATFORM_PW),
        }
        yield client, ids, auth


def _by_id_requests(task_id: str) -> list[tuple[str, str, dict | None]]:
    return [
        ("GET", f"/scheduled-tasks/{task_id}", None),
        ("PUT", f"/scheduled-tasks/{task_id}", {"name": "renamed"}),
        ("POST", f"/scheduled-tasks/{task_id}/toggle", None),
        ("POST", f"/scheduled-tasks/{task_id}/run-now", None),
        ("DELETE", f"/scheduled-tasks/{task_id}", None),
    ]


async def _send(client, method, url, body, headers):
    return await client.request(method, url, json=body, headers=headers)


async def _audit_events(action: str) -> list[AuditEvent]:
    async with AsyncSessionLocal() as db:
        return list(
            (
                await db.execute(select(AuditEvent).where(AuditEvent.action == action))
            ).scalars().all()
        )


@pytest.mark.asyncio
@pytest.mark.parametrize("task_key", ["task_b_agent", "task_b_site"])
async def test_another_clients_task_is_a_404_like_a_missing_one(tenancy, task_key):
    client, ids, auth = tenancy
    task_id = ids[task_key]
    for method, url, body in _by_id_requests(task_id):
        foreign = await _send(client, method, url, body, auth["op_a"])
        missing = await _send(
            client, method, url.replace(task_id, "no-such-task"), body, auth["op_a"]
        )
        assert foreign.status_code == 404, (method, url, foreign.text)
        assert missing.status_code == 404, (method, url, missing.text)
        # The detail echoes only the id the caller sent, so the two bodies
        # differ by that id alone.
        assert foreign.json() == {"detail": f"Scheduled task {task_id} not found"}
        assert missing.json() == {"detail": "Scheduled task no-such-task not found"}

    # Each cross-tenant attempt is an abuse signal; a missing task is not.
    denials = await _audit_events("tenant.access_denied")
    assert len(denials) == len(_by_id_requests(task_id))
    for event in denials:
        assert event.detail["resource"] == "scheduled_task"
        assert event.detail["resource_id"] == task_id
        assert event.detail["client_id"] == ids["client_b"]

    async with AsyncSessionLocal() as db:
        task = await db.get(ScheduledTask, task_id)
        assert task is not None and task.name.startswith("B ")
        assert task.enabled is True
        assert (await db.execute(select(Command))).scalars().all() == []


@pytest.mark.asyncio
async def test_list_returns_only_visible_clients_tasks(tenancy):
    client, ids, auth = tenancy
    resp = await client.get("/scheduled-tasks", headers=auth["op_a"])
    assert resp.status_code == 200
    body = resp.json()
    assert {item["id"] for item in body["items"]} == {
        ids["task_a_agent"], ids["task_a_site"],
    }
    assert body["total"] == 2

    # A target filter naming another client's agent finds nothing.
    resp = await client.get(
        "/scheduled-tasks", params={"target_id": ids["agent_b"]}, headers=auth["op_a"]
    )
    assert resp.json()["items"] == [] and resp.json()["total"] == 0


@pytest.mark.asyncio
async def test_client_readonly_can_read_but_not_change_or_fire(tenancy):
    client, ids, auth = tenancy
    task_id = ids["task_a_agent"]
    for method, url, body in _by_id_requests(task_id):
        resp = await _send(client, method, url, body, auth["ro_a"])
        expected = 200 if method == "GET" else 403
        assert resp.status_code == expected, (method, url, resp.text)

    listed = await client.get("/scheduled-tasks", headers=auth["ro_a"])
    assert listed.json()["total"] == 2


@pytest.mark.asyncio
async def test_client_operator_manages_own_clients_task(tenancy):
    client, ids, auth = tenancy
    task_id = ids["task_a_site"]
    resp = await client.put(
        f"/scheduled-tasks/{task_id}", json={"name": "renamed"}, headers=auth["op_a"]
    )
    assert resp.status_code == 200 and resp.json()["name"] == "renamed"
    [updated] = await _audit_events("scheduled_task.updated")
    assert updated.organization_id == ids["client_a"]
    resp = await client.post(f"/scheduled-tasks/{task_id}/toggle", headers=auth["op_a"])
    assert resp.status_code == 200 and resp.json()["enabled"] is False
    resp = await client.delete(f"/scheduled-tasks/{task_id}", headers=auth["op_a"])
    assert resp.status_code == 204
    assert (
        await client.get(f"/scheduled-tasks/{task_id}", headers=auth["op_a"])
    ).status_code == 404


@pytest.mark.asyncio
async def test_run_now_dispatches_only_the_named_task(tenancy):
    """Four tasks are due; run-now on one fires that one and leaves the rest."""
    client, ids, auth = tenancy
    resp = await client.post(
        f"/scheduled-tasks/{ids['task_a_agent']}/run-now", headers=auth["op_a"]
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["dispatched"] == 1

    async with AsyncSessionLocal() as db:
        commands = (await db.execute(select(Command))).scalars().all()
        assert [c.agent_id for c in commands] == [ids["agent_a"]]
        for key in ("task_a_site", "task_b_agent", "task_b_site"):
            untouched = await db.get(ScheduledTask, ids[key])
            assert untouched.last_run_at is None, key


@pytest.mark.asyncio
async def test_orphaned_task_is_a_plain_404_but_a_platform_admin_can_remove_it(
    tenancy,
):
    """A task whose target is gone crossed no client boundary: operators get the
    missing-task 404 with no abuse signal, and a platform admin can clean up."""
    client, ids, auth = tenancy
    task_id = ids["task_orphan"]
    resp = await client.get(f"/scheduled-tasks/{task_id}", headers=auth["op_a"])
    assert resp.status_code == 404
    assert await _audit_events("tenant.access_denied") == []

    listed = await client.get("/scheduled-tasks", headers=auth["platform"])
    assert task_id in {item["id"] for item in listed.json()["items"]}
    assert listed.json()["total"] == 5
    resp = await client.delete(f"/scheduled-tasks/{task_id}", headers=auth["platform"])
    assert resp.status_code == 204
