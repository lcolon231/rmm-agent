# SPDX-License-Identifier: AGPL-3.0-only
"""Scheduled scripts honour the creator's script scope (issue #384).

A schedule is refused at create when the operator's script scope does not
cover its target, and each fire re-checks the creator's *current* role and
scope, so revoking a scope or demoting an operator stops their schedules.
"""
from __future__ import annotations

import os

os.environ.setdefault(
    "DATABASE_URL", "sqlite+aiosqlite:///./test_scheduled_task_script_scope.db"
)
os.environ.setdefault("DEBUG", "false")
os.environ.setdefault("SECRET_KEY", "test-secret")
os.environ.setdefault("COMMAND_SIGNING_KEY_PATH", "command_signing_key.pem")
_OP_PW = os.environ.setdefault("NODELINK_TEST_SCOPE_OP_PW", "scope-op-pw")

from datetime import datetime, timedelta, timezone  # noqa: E402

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
    Operator,
    OperatorClientMembership,
    OperatorRole,
    ScheduledTask,
    ScriptExecutionScope,
    Site,
)

_OP_EMAIL = "sched-scope-op@nodelink.test"


@pytest_asyncio.fixture
async def world():
    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.drop_all)
        await connection.run_sync(Base.metadata.create_all)

    async with AsyncSessionLocal() as db:
        op = Operator(
            email=_OP_EMAIL,
            password_hash=hash_password(_OP_PW),
            role=OperatorRole.operator,
        )
        org = RMMClient(name="Scope Clinic")
        db.add_all([op, org])
        await db.flush()
        site_a = Site(client_id=org.id, name="A")
        site_b = Site(client_id=org.id, name="B")
        db.add_all([site_a, site_b])
        await db.flush()
        agent_a = Agent(
            site_id=site_a.id, token_hash="scope-a", hostname="A-1",
            os="windows", trust_state=AgentTrustState.active,
        )
        agent_a2 = Agent(
            site_id=site_a.id, token_hash="scope-a2", hostname="A-2",
            os="windows", trust_state=AgentTrustState.active,
        )
        agent_b = Agent(
            site_id=site_b.id, token_hash="scope-b", hostname="B-1",
            os="windows", trust_state=AgentTrustState.active,
        )
        db.add_all([agent_a, agent_a2, agent_b])
        db.add(
            OperatorClientMembership(
                operator_id=op.id, client_id=org.id,
                role=ClientRole.client_operator, granted_by="seed", reason="seed",
            )
        )
        await db.commit()
        ids = {
            "op": op.id,
            "site_a": site_a.id,
            "site_b": site_b.id,
            "agent_a": agent_a.id,
            "agent_a2": agent_a2.id,
            "agent_b": agent_b.id,
        }

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://t/api/v1") as client:
        resp = await client.post(
            "/auth/login", json={"email": _OP_EMAIL, "password": _OP_PW}
        )
        assert resp.status_code == 200, resp.text
        client.headers["Authorization"] = f"Bearer {resp.json()['access_token']}"
        yield client, ids


async def _set_operator(
    operator_id: str,
    scope: ScriptExecutionScope | None,
    scope_id: str | None = None,
    role: OperatorRole | None = None,
) -> None:
    async with AsyncSessionLocal() as db:
        op = await db.get(Operator, operator_id)
        op.script_execution_scope = scope
        op.script_execution_scope_id = scope_id
        if role is not None:
            op.role = role
        await db.commit()


def _body(target_type: str, target_id: str, kind: str = "powershell") -> dict:
    return {
        "name": "nightly",
        "target_type": target_type,
        "target_id": target_id,
        "cron_expression": "0 * * * *",
        "kind": kind,
        "payload": {"script": "Get-Date"} if kind == "powershell" else {},
    }


async def _audits(action: str) -> list[AuditEvent]:
    async with AsyncSessionLocal() as db:
        return list(
            (
                await db.execute(select(AuditEvent).where(AuditEvent.action == action))
            ).scalars().all()
        )


async def _task_count() -> int:
    async with AsyncSessionLocal() as db:
        return len((await db.execute(select(ScheduledTask))).scalars().all())


@pytest.mark.asyncio
async def test_create_without_script_scope_is_refused_and_audited(world):
    client, ids = world

    resp = await client.post("/scheduled-tasks", json=_body("agent", ids["agent_a"]))

    assert resp.status_code == 403, resp.text
    assert resp.json()["detail"]["code"] == "script_execution_not_authorized"
    assert await _task_count() == 0
    [denied] = await _audits("command.authorization_denied")
    assert denied.agent_id == ids["agent_a"]
    assert denied.detail["reason"] == "script_permission_missing"
    assert denied.detail["kind"] == "powershell"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("scope", "scope_key", "target_type", "target_key", "allowed"),
    [
        # global covers any target.
        (ScriptExecutionScope.global_, None, "site", "site_b", True),
        # site covers that site, or an agent in it ...
        (ScriptExecutionScope.site, "site_a", "site", "site_a", True),
        (ScriptExecutionScope.site, "site_a", "agent", "agent_a", True),
        # ... and nothing in another site.
        (ScriptExecutionScope.site, "site_a", "site", "site_b", False),
        (ScriptExecutionScope.site, "site_a", "agent", "agent_b", False),
        # agent covers only that agent as a target, never its whole site.
        (ScriptExecutionScope.agent, "agent_a", "agent", "agent_a", True),
        (ScriptExecutionScope.agent, "agent_a", "agent", "agent_a2", False),
        (ScriptExecutionScope.agent, "agent_a", "site", "site_a", False),
    ],
)
async def test_create_requires_scope_covering_target(
    world, scope, scope_key, target_type, target_key, allowed
):
    client, ids = world
    await _set_operator(ids["op"], scope, ids[scope_key] if scope_key else None)

    resp = await client.post(
        "/scheduled-tasks", json=_body(target_type, ids[target_key])
    )

    if allowed:
        assert resp.status_code == 201, resp.text
        assert await _audits("command.authorization_denied") == []
    else:
        assert resp.status_code == 403, resp.text
        assert resp.json()["detail"]["code"] == "script_execution_not_authorized"
        assert await _task_count() == 0
        [denied] = await _audits("command.authorization_denied")
        assert denied.detail["reason"] == "script_permission_scope_mismatch"


@pytest.mark.asyncio
async def test_create_keeps_role_rule_for_admin_only_typed_kind(world):
    client, ids = world
    # A script scope is not a substitute for the administrator role.
    await _set_operator(ids["op"], ScriptExecutionScope.global_)

    resp = await client.post(
        "/scheduled-tasks", json=_body("agent", ids["agent_a"], kind="install_packages")
    )

    assert resp.status_code == 403, resp.text
    # The same code an interactive dispatch of the kind would get.
    assert resp.json()["detail"]["code"] == "package_management_not_authorized"
    [denied] = await _audits("command.authorization_denied")
    assert denied.detail["reason"] == "administrator_role_required"


@pytest.mark.asyncio
async def test_payload_update_requires_the_updaters_scope(world):
    client, ids = world
    await _set_operator(ids["op"], ScriptExecutionScope.site, ids["site_a"])
    resp = await client.post("/scheduled-tasks", json=_body("site", ids["site_a"]))
    task_id = resp.json()["id"]
    # Without a scope, a new script would still run signed as the creator.
    await _set_operator(ids["op"], None)

    resp = await client.put(
        f"/scheduled-tasks/{task_id}", json={"payload": {"script": "Remove-Item C:\\"}}
    )

    assert resp.status_code == 403, resp.text
    assert resp.json()["detail"]["code"] == "script_execution_not_authorized"
    async with AsyncSessionLocal() as db:
        assert (await db.get(ScheduledTask, task_id)).payload == {"script": "Get-Date"}
    [denied] = await _audits("command.authorization_denied")
    assert denied.detail["site_id"] == ids["site_a"]
    # Changes that leave the script alone stay open to the operator.
    resp = await client.put(f"/scheduled-tasks/{task_id}", json={"name": "renamed"})
    assert resp.status_code == 200, resp.text


@pytest.mark.asyncio
async def test_run_now_requires_the_callers_scope(world):
    client, ids = world
    await _set_operator(ids["op"], ScriptExecutionScope.global_)
    resp = await client.post("/scheduled-tasks", json=_body("agent", ids["agent_a"]))
    task_id = resp.json()["id"]
    await _set_operator(ids["op"], ScriptExecutionScope.agent, ids["agent_b"])

    resp = await client.post(f"/scheduled-tasks/{task_id}/run-now")

    assert resp.status_code == 403, resp.text
    assert resp.json()["detail"]["code"] == "script_execution_not_authorized"
    assert await _commands() == []


async def _create_due(client, target_type: str, target_id: str, kind: str = "powershell") -> str:
    """Create a schedule through the API, then make it due now."""
    resp = await client.post("/scheduled-tasks", json=_body(target_type, target_id, kind))
    assert resp.status_code == 201, resp.text
    task_id = resp.json()["id"]
    async with AsyncSessionLocal() as db:
        task = await db.get(ScheduledTask, task_id)
        task.next_run_at = datetime.now(timezone.utc) - timedelta(minutes=1)
        await db.commit()
    return task_id


async def _fire() -> dict[str, int]:
    async with AsyncSessionLocal() as db:
        return await dispatch_scheduled_tasks_once(db)


async def _commands() -> list[Command]:
    async with AsyncSessionLocal() as db:
        return list((await db.execute(select(Command))).scalars().all())


async def _last_status(task_id: str) -> str | None:
    async with AsyncSessionLocal() as db:
        return (await db.get(ScheduledTask, task_id)).last_status


@pytest.mark.asyncio
async def test_fire_after_scope_revoked_dispatches_nothing_and_audits(world):
    client, ids = world
    await _set_operator(ids["op"], ScriptExecutionScope.site, ids["site_a"])
    task_id = await _create_due(client, "site", ids["site_a"])
    await _set_operator(ids["op"], None)

    result = await _fire()

    assert result["dispatched"] == 0
    assert await _commands() == []
    assert await _last_status(task_id) == "authorization_refused"
    refusals = await _audits("scheduled_task.authorization_refused")
    assert sorted(r.agent_id for r in refusals) == sorted([ids["agent_a"], ids["agent_a2"]])
    assert refusals[0].detail == {
        "scheduled_task_id": task_id,
        "agent_id": refusals[0].agent_id,
        "kind": "powershell",
        "policy": "script_permission",
        "reason": "script_permission_missing",
    }


@pytest.mark.asyncio
async def test_fire_dispatches_only_where_current_scope_still_covers(world):
    client, ids = world
    await _set_operator(ids["op"], ScriptExecutionScope.site, ids["site_a"])
    task_id = await _create_due(client, "site", ids["site_a"])
    # Narrowed to one agent in the site: only that agent still runs.
    await _set_operator(ids["op"], ScriptExecutionScope.agent, ids["agent_a"])

    result = await _fire()

    assert result["dispatched"] == 1
    [cmd] = await _commands()
    assert cmd.agent_id == ids["agent_a"]
    assert cmd.actor_operator_id == ids["op"]
    assert await _last_status(task_id) == "dispatched"
    [refusal] = await _audits("scheduled_task.authorization_refused")
    assert refusal.agent_id == ids["agent_a2"]
    assert refusal.detail["reason"] == "script_permission_scope_mismatch"


@pytest.mark.asyncio
async def test_fire_refuses_task_whose_creator_no_longer_exists(world):
    client, ids = world
    await _set_operator(ids["op"], ScriptExecutionScope.global_)
    task_id = await _create_due(client, "agent", ids["agent_a"])
    async with AsyncSessionLocal() as db:
        # Deleting an operator leaves their schedules behind with a dangling
        # (or nulled) creator id.
        task = await db.get(ScheduledTask, task_id)
        task.created_by_operator_id = "deleted-operator"
        await db.commit()

    await _fire()

    assert await _commands() == []
    assert await _last_status(task_id) == "authorization_refused"
    [refusal] = await _audits("scheduled_task.authorization_refused")
    assert refusal.detail["policy"] == "schedule_creator"
    assert refusal.detail["reason"] == "creator_missing"


@pytest.mark.asyncio
async def test_fire_refuses_admin_only_kind_after_creator_demoted(world):
    client, ids = world
    await _set_operator(ids["op"], None, role=OperatorRole.admin)
    task_id = await _create_due(client, "agent", ids["agent_a"], kind="install_packages")
    await _set_operator(ids["op"], None, role=OperatorRole.operator)

    await _fire()

    assert await _commands() == []
    assert await _last_status(task_id) == "authorization_refused"
    [refusal] = await _audits("scheduled_task.authorization_refused")
    assert refusal.detail["reason"] == "administrator_role_required"
