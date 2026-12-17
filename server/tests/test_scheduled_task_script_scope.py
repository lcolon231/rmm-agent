# SPDX-License-Identifier: AGPL-3.0-only
"""Scheduled tasks enforce the script scope at create and at fire (issue #384).

A schedule is a deferred dispatch, so it must clear the same explicit
script-execution scope an interactive run does: once when it is created
(the creating operator's scope) and again each time it fires (the creating
operator's *current* role and scope), so a revoked or demoted operator's
schedules stop.
"""
from __future__ import annotations

import os

os.environ.setdefault(
    "DATABASE_URL", "sqlite+aiosqlite:///./test_scheduled_task_script_scope.db"
)
os.environ.setdefault("DEBUG", "false")
os.environ.setdefault("SECRET_KEY", "test-secret")
os.environ.setdefault("COMMAND_SIGNING_KEY_PATH", "command_signing_key.pem")
_PW = os.environ.setdefault("NODELINK_TEST_SCOPE_OP_PW", "scope-op-pw")

from contextlib import asynccontextmanager  # noqa: E402
from datetime import datetime, timedelta, timezone  # noqa: E402
from uuid import uuid4  # noqa: E402

import httpx  # noqa: E402
import pytest  # noqa: E402
import pytest_asyncio  # noqa: E402
from sqlalchemy import select  # noqa: E402

from app.core.database import AsyncSessionLocal, Base, engine  # noqa: E402
from app.core.scheduler import dispatch_scheduled_tasks_once  # noqa: E402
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
    ScriptExecutionScope,
    Site,
)


@pytest_asyncio.fixture
async def world():
    """One client with two sites, one agent in each, and one operator."""
    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.drop_all)
        await connection.run_sync(Base.metadata.create_all)

    async with AsyncSessionLocal() as db:
        operator = Operator(
            email="scope-op@nodelink.test",
            password_hash=hash_password(_PW),
            role=OperatorRole.operator,
        )
        org = RMMClient(name="Scope Org")
        db.add_all([operator, org])
        await db.flush()
        site_a = Site(client_id=org.id, name="Site A")
        site_b = Site(client_id=org.id, name="Site B")
        db.add_all([site_a, site_b])
        await db.flush()
        agent_a = Agent(
            site_id=site_a.id, token_hash=str(uuid4()), hostname="a-1",
            os="windows", trust_state=AgentTrustState.active,
        )
        agent_b = Agent(
            site_id=site_b.id, token_hash=str(uuid4()), hostname="b-1",
            os="windows", trust_state=AgentTrustState.active,
        )
        db.add_all([agent_a, agent_b])
        db.add(
            OperatorClientMembership(
                operator_id=operator.id,
                client_id=org.id,
                role=ClientRole.client_operator,
            )
        )
        await db.commit()
        ids = {
            "operator": operator.id,
            "site_a": site_a.id,
            "site_b": site_b.id,
            "agent_a": agent_a.id,
            "agent_b": agent_b.id,
        }
    yield ids


async def _grant(operator_id: str, scope, scope_id=None, *, role=None) -> None:
    async with AsyncSessionLocal() as db:
        operator = await db.get(Operator, operator_id)
        operator.script_execution_scope = scope
        operator.script_execution_scope_id = scope_id
        if role is not None:
            operator.role = role
        await db.commit()


@asynccontextmanager
async def _client():
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test/api/v1"
    ) as c:
        login = await c.post(
            "/auth/login", json={"email": "scope-op@nodelink.test", "password": _PW}
        )
        c.headers["Authorization"] = f"Bearer {login.json()['access_token']}"
        yield c


def _body(target_type: str, target_id: str, kind: str = "powershell") -> dict:
    return {
        "name": "Nightly script",
        "target_type": target_type,
        "target_id": target_id,
        "cron_expression": "0 * * * *",
        "timezone": "UTC",
        "kind": kind,
        "payload": {"script": "Get-Process"} if kind == "powershell" else {},
    }


async def _actions(action: str) -> list[AuditEvent]:
    async with AsyncSessionLocal() as db:
        return (
            await db.execute(
                select(AuditEvent)
                .where(AuditEvent.action == action)
                .order_by(AuditEvent.seq)
            )
        ).scalars().all()


async def _task_count() -> int:
    async with AsyncSessionLocal() as db:
        return len((await db.execute(select(ScheduledTask))).scalars().all())


# --------------------------------------------------------------------------- #
# Create
# --------------------------------------------------------------------------- #
@pytest.mark.asyncio
async def test_create_without_script_scope_is_refused_and_audited(world):
    async with _client() as c:
        resp = await c.post(
            "/scheduled-tasks", json=_body("agent", world["agent_a"])
        )
    assert resp.status_code == 403
    assert resp.json()["detail"]["code"] == "script_execution_not_authorized"
    assert await _task_count() == 0

    denied = await _actions("command.authorization_denied")
    assert len(denied) == 1
    assert denied[0].detail["reason"] == "script_permission_missing"
    assert denied[0].detail["policy"] == "script_permission"
    assert denied[0].agent_id == world["agent_a"]


@pytest.mark.asyncio
async def test_site_scope_against_another_site_is_refused(world):
    await _grant(world["operator"], ScriptExecutionScope.site, world["site_a"])
    async with _client() as c:
        other_site = await c.post(
            "/scheduled-tasks", json=_body("site", world["site_b"])
        )
        other_agent = await c.post(
            "/scheduled-tasks", json=_body("agent", world["agent_b"])
        )
        own_site = await c.post(
            "/scheduled-tasks", json=_body("site", world["site_a"])
        )
        own_agent = await c.post(
            "/scheduled-tasks", json=_body("agent", world["agent_a"])
        )
    for refused in (other_site, other_agent):
        assert refused.status_code == 403
        assert refused.json()["detail"]["code"] == "script_execution_not_authorized"
    assert own_site.status_code == 201
    assert own_agent.status_code == 201

    denied = await _actions("command.authorization_denied")
    assert [e.detail["reason"] for e in denied] == [
        "script_permission_scope_mismatch",
        "script_permission_scope_mismatch",
    ]
    assert denied[0].detail["site_id"] == world["site_b"]


@pytest.mark.asyncio
async def test_agent_scope_covers_only_that_agent_never_its_site(world):
    await _grant(world["operator"], ScriptExecutionScope.agent, world["agent_a"])
    async with _client() as c:
        site = await c.post("/scheduled-tasks", json=_body("site", world["site_a"]))
        agent = await c.post(
            "/scheduled-tasks", json=_body("agent", world["agent_a"])
        )
    assert site.status_code == 403
    assert agent.status_code == 201


@pytest.mark.asyncio
async def test_global_scope_covers_any_target(world):
    await _grant(world["operator"], ScriptExecutionScope.global_)
    async with _client() as c:
        site = await c.post("/scheduled-tasks", json=_body("site", world["site_b"]))
        agent = await c.post(
            "/scheduled-tasks", json=_body("agent", world["agent_a"])
        )
    assert site.status_code == 201
    assert agent.status_code == 201


@pytest.mark.asyncio
async def test_typed_kind_keeps_its_role_rule_at_create(world):
    async with _client() as c:
        typed = await c.post(
            "/scheduled-tasks", json=_body("agent", world["agent_a"], "scan_updates")
        )
        admin_only = await c.post(
            "/scheduled-tasks",
            json=_body("agent", world["agent_a"], "control_service"),
        )
    assert typed.status_code == 201
    assert admin_only.status_code == 403
    assert admin_only.json()["detail"]["code"] == "service_process_not_authorized"


# --------------------------------------------------------------------------- #
# Fire
# --------------------------------------------------------------------------- #
async def _seed_due_task(
    *,
    creator_id: str | None,
    target_type: ScheduleTargetType,
    target_id: str,
    kind: CommandKind = CommandKind.powershell,
) -> str:
    now = datetime.now(timezone.utc)
    async with AsyncSessionLocal() as db:
        task = ScheduledTask(
            name="Due task",
            target_type=target_type,
            target_id=target_id,
            cron_expression="0 * * * *",
            timezone="UTC",
            kind=kind,
            payload={"script": "Get-Process"} if kind == CommandKind.powershell else {},
            next_run_at=now - timedelta(minutes=5),
            created_by_operator_id=creator_id,
            created_by_email="scope-op@nodelink.test" if creator_id else None,
            created_at=now,
            updated_at=now,
        )
        db.add(task)
        await db.commit()
        return task.id


async def _fire(task_id: str) -> tuple[dict, ScheduledTask, list[Command]]:
    async with AsyncSessionLocal() as db:
        result = await dispatch_scheduled_tasks_once(db, task_id=task_id)
    async with AsyncSessionLocal() as db:
        task = await db.get(ScheduledTask, task_id)
        commands = (await db.execute(select(Command))).scalars().all()
    return result, task, commands


@pytest.mark.asyncio
async def test_revoking_scope_after_creation_stops_the_next_fire(world):
    await _grant(world["operator"], ScriptExecutionScope.site, world["site_a"])
    async with _client() as c:
        created = await c.post(
            "/scheduled-tasks", json=_body("site", world["site_a"])
        )
    assert created.status_code == 201
    task_id = created.json()["id"]

    await _grant(world["operator"], None)
    async with AsyncSessionLocal() as db:
        task = await db.get(ScheduledTask, task_id)
        task.next_run_at = datetime.now(timezone.utc) - timedelta(minutes=1)
        await db.commit()

    result, task, commands = await _fire(task_id)
    assert result["dispatched"] == 0
    assert commands == []
    assert task.last_status == "authorization_refused"

    refused = await _actions("scheduled_task.authorization_refused")
    assert len(refused) == 1
    assert refused[0].detail == {
        "scheduled_task_id": task_id,
        "agent_id": world["agent_a"],
        "kind": "powershell",
        "policy": "script_permission",
        "reason": "script_permission_missing",
    }
    assert refused[0].agent_id == world["agent_a"]


@pytest.mark.asyncio
async def test_fire_with_current_scope_dispatches_and_attributes_the_creator(world):
    await _grant(world["operator"], ScriptExecutionScope.site, world["site_a"])
    task_id = await _seed_due_task(
        creator_id=world["operator"],
        target_type=ScheduleTargetType.site,
        target_id=world["site_a"],
    )
    result, task, commands = await _fire(task_id)
    assert result["dispatched"] == 1
    assert task.last_status == "dispatched"
    assert [c.actor_operator_id for c in commands] == [world["operator"]]


@pytest.mark.asyncio
async def test_task_without_a_creator_is_refused(world):
    task_id = await _seed_due_task(
        creator_id=None,
        target_type=ScheduleTargetType.agent,
        target_id=world["agent_a"],
        kind=CommandKind.scan_updates,
    )
    result, task, commands = await _fire(task_id)
    assert result["dispatched"] == 0
    assert commands == []
    assert task.last_status == "authorization_refused"
    refused = await _actions("scheduled_task.authorization_refused")
    assert [(e.detail["policy"], e.detail["reason"]) for e in refused] == [
        ("scheduled_task_creator", "creator_missing")
    ]


@pytest.mark.asyncio
async def test_deleted_creator_is_refused(world):
    await _grant(world["operator"], ScriptExecutionScope.global_)
    task_id = await _seed_due_task(
        creator_id=world["operator"],
        target_type=ScheduleTargetType.agent,
        target_id=world["agent_a"],
    )
    async with AsyncSessionLocal() as db:
        # The FK is ON DELETE SET NULL in Postgres; SQLite in tests does not
        # enforce it, so the dangling id stands in for the deleted creator.
        operator = await db.get(Operator, world["operator"])
        for membership in (
            await db.execute(
                select(OperatorClientMembership).where(
                    OperatorClientMembership.operator_id == operator.id
                )
            )
        ).scalars():
            await db.delete(membership)
        await db.delete(operator)
        await db.commit()

    result, task, commands = await _fire(task_id)
    assert result["dispatched"] == 0
    assert task.last_status == "authorization_refused"
    refused = await _actions("scheduled_task.authorization_refused")
    assert refused[0].detail["reason"] == "creator_missing"


@pytest.mark.asyncio
async def test_disabled_creator_is_refused(world):
    await _grant(world["operator"], ScriptExecutionScope.global_)
    task_id = await _seed_due_task(
        creator_id=world["operator"],
        target_type=ScheduleTargetType.agent,
        target_id=world["agent_a"],
    )
    async with AsyncSessionLocal() as db:
        (await db.get(Operator, world["operator"])).disabled = True
        await db.commit()

    result, task, _ = await _fire(task_id)
    assert result["dispatched"] == 0
    assert task.last_status == "authorization_refused"
    refused = await _actions("scheduled_task.authorization_refused")
    assert refused[0].detail["reason"] == "creator_disabled"


@pytest.mark.asyncio
async def test_admin_only_kind_is_refused_once_the_creator_is_demoted(world):
    await _grant(world["operator"], None, role=OperatorRole.admin)
    task_id = await _seed_due_task(
        creator_id=world["operator"],
        target_type=ScheduleTargetType.agent,
        target_id=world["agent_a"],
        kind=CommandKind.control_service,
    )
    await _grant(world["operator"], None, role=OperatorRole.operator)

    result, task, commands = await _fire(task_id)
    assert result["dispatched"] == 0
    assert commands == []
    assert task.last_status == "authorization_refused"
    refused = await _actions("scheduled_task.authorization_refused")
    assert refused[0].detail["reason"] == "administrator_role_required"
    assert refused[0].detail["policy"] == "service_process"


@pytest.mark.asyncio
async def test_site_task_refuses_only_the_agents_outside_the_current_scope(world):
    # The creator's grant covers one agent of site A, which has a second
    # agent: a site task runs on the covered agent and refuses the other.
    await _grant(world["operator"], ScriptExecutionScope.agent, world["agent_a"])
    async with AsyncSessionLocal() as db:
        extra = Agent(
            site_id=world["site_a"], token_hash=str(uuid4()), hostname="a-2",
            os="windows", trust_state=AgentTrustState.active,
        )
        db.add(extra)
        await db.commit()
        extra_id = extra.id
    task_id = await _seed_due_task(
        creator_id=world["operator"],
        target_type=ScheduleTargetType.site,
        target_id=world["site_a"],
    )
    result, task, commands = await _fire(task_id)
    assert result["dispatched"] == 1
    assert [c.agent_id for c in commands] == [world["agent_a"]]
    assert task.last_status == "dispatched"
    refused = await _actions("scheduled_task.authorization_refused")
    assert [e.detail["agent_id"] for e in refused] == [extra_id]


# --------------------------------------------------------------------------- #
# Update
# --------------------------------------------------------------------------- #
@pytest.mark.asyncio
async def test_payload_edit_needs_the_editors_own_scope(world):
    # Created by an operator in scope; an editor without a grant must not be
    # able to swap the script that will then run under the creator's name.
    await _grant(world["operator"], ScriptExecutionScope.global_)
    task_id = await _seed_due_task(
        creator_id=world["operator"],
        target_type=ScheduleTargetType.site,
        target_id=world["site_a"],
    )
    await _grant(world["operator"], ScriptExecutionScope.site, world["site_b"])
    async with _client() as c:
        swap = await c.put(
            f"/scheduled-tasks/{task_id}",
            json={"payload": {"script": "Invoke-Anything"}},
        )
        rename = await c.put(f"/scheduled-tasks/{task_id}", json={"name": "Renamed"})
    assert swap.status_code == 403
    assert swap.json()["detail"]["code"] == "script_execution_not_authorized"
    # Edits that leave the payload alone are not a new dispatch decision.
    assert rename.status_code == 200

    async with AsyncSessionLocal() as db:
        task = await db.get(ScheduledTask, task_id)
    assert task.payload == {"script": "Get-Process"}
    denied = await _actions("command.authorization_denied")
    assert [e.detail["site_id"] for e in denied] == [world["site_a"]]
