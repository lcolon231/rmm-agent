# SPDX-License-Identifier: AGPL-3.0-only
"""Comprehensive automated tests for recurring task scheduling (issue #49)."""
from __future__ import annotations

import hashlib
import os
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest
import pytest_asyncio

os.environ.setdefault("DATABASE_URL", "sqlite+aiosqlite:///./test_scheduled_tasks.db")
os.environ.setdefault("DEBUG", "false")
os.environ.setdefault("SECRET_KEY", "test-secret")
os.environ.setdefault("COMMAND_SIGNING_KEY_PATH", "command_signing_key.pem")

import httpx  # noqa: E402
from sqlalchemy import select  # noqa: E402

from app.core.scheduler import (  # noqa: E402
    compute_next_run,
    dispatch_scheduled_tasks_once,
    validate_cron_expression,
)
from app.core.database import Base, engine, AsyncSessionLocal  # noqa: E402
from app.core.security import hash_password  # noqa: E402
from app.main import app  # noqa: E402
from app.models.models import (  # noqa: E402
    Agent,
    AgentTrustState,
    AuditEvent,
    Client,
    Command,
    CommandKind,
    CommandStatus,
    Operator,
    OperatorRole,
    ScheduleConcurrencyPolicy,
    ScheduleMisfirePolicy,
    ScheduleTargetType,
    ScheduledTask,
    ScriptExecutionScope,
    ScriptLanguage,
    ScriptLibraryItem,
    ScriptReviewState,
    ScriptVersion,
    ScriptVersionReview,
    Site,
)


@pytest_asyncio.fixture
async def client():
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
        await conn.run_sync(Base.metadata.create_all)

    async with AsyncSessionLocal() as db:
        db.add(
            Operator(
                email="sched-admin@nodelink.test",
                password_hash=hash_password("admin-password"),
                role=OperatorRole.admin,
                is_platform_admin=True,
                # Scheduling a script needs the explicit grant (issue #384).
                script_execution_scope=ScriptExecutionScope.global_,
            )
        )
        db.add(
            Operator(
                email="sched-readonly@nodelink.test",
                password_hash=hash_password("readonly-password"),
                role=OperatorRole.readonly,
            )
        )
        await db.commit()

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test/api/v1") as c:
        login = await c.post(
            "/auth/login",
            json={"email": "sched-admin@nodelink.test", "password": "admin-password"},
        )
        token = login.json()["access_token"]
        c.headers["Authorization"] = f"Bearer {token}"
        yield c


def test_cron_expression_validation():
    assert validate_cron_expression("0 * * * *") is True
    assert validate_cron_expression("*/15 9-17 * * 1-5") is True
    assert validate_cron_expression("0 0 1,15 * *") is True
    assert validate_cron_expression("invalid cron") is False
    assert validate_cron_expression("60 * * * *") is False
    assert validate_cron_expression("0 24 * * *") is False


def test_cron_next_run_computation():
    base = datetime(2026, 8, 8, 12, 0, 0, tzinfo=timezone.utc)
    # Every hour at top of hour -> next should be 13:00 UTC
    next_run = compute_next_run("0 * * * *", "UTC", base)
    assert next_run == datetime(2026, 8, 8, 13, 0, 0, tzinfo=timezone.utc)

    # Every day at 09:00 UTC
    next_daily = compute_next_run("0 9 * * *", "UTC", base)
    assert next_daily == datetime(2026, 8, 9, 9, 0, 0, tzinfo=timezone.utc)


def test_cron_next_run_is_after_base_in_the_repeated_dst_hour():
    # 2026-11-01 01:00-01:59 happens twice in New York. 06:20 UTC is
    # 01:20 EST, the second pass; 05:30 UTC (01:30 EDT) is already past.
    base = datetime(2026, 11, 1, 6, 20, 0, tzinfo=timezone.utc)
    next_run = compute_next_run("*/15 * * * *", "America/New_York", base)
    assert next_run == datetime(2026, 11, 1, 6, 30, 0, tzinfo=timezone.utc)

    # A fixed-time job that already ran at 01:45 EDT (05:45 UTC) waits for
    # the next day instead of running again at 01:45 EST.
    after_first = datetime(2026, 11, 1, 5, 45, 0, tzinfo=timezone.utc)
    next_daily = compute_next_run("45 1 * * *", "America/New_York", after_first)
    assert next_daily == datetime(2026, 11, 2, 6, 45, 0, tzinfo=timezone.utc)


@pytest.mark.asyncio
async def test_scheduled_task_crud_and_auth(client):
    async with AsyncSessionLocal() as db:
        org = Client(id=str(uuid4()), name="Test Org")
        site = Site(id=str(uuid4()), client_id=org.id, name="Test Site")
        agent = Agent(
            id=str(uuid4()),
            site_id=site.id,
            hostname="test-host",
            token_hash=str(uuid4()),
            os="Windows 11 Pro",
            trust_state=AgentTrustState.active,
        )
        db.add_all([org, site, agent])
        await db.commit()
        agent_id = agent.id

    # 1. Create schedule
    create_payload = {
        "name": "Hourly Health Check",
        "description": "Runs hourly checks",
        "enabled": True,
        "target_type": "agent",
        "target_id": agent_id,
        "cron_expression": "0 * * * *",
        "timezone": "UTC",
        "kind": "powershell",
        "payload": {"script": "Get-Process"},
        "concurrency_policy": "skip",
        "misfire_policy": "run_once",
    }
    create_resp = await client.post("/scheduled-tasks", json=create_payload)
    assert create_resp.status_code == 201
    task_data = create_resp.json()
    assert task_data["name"] == "Hourly Health Check"
    task_id = task_data["id"]

    # 2. Get schedule
    get_resp = await client.get(f"/scheduled-tasks/{task_id}")
    assert get_resp.status_code == 200
    assert get_resp.json()["id"] == task_id

    # 3. List schedules
    list_resp = await client.get("/scheduled-tasks")
    assert list_resp.status_code == 200
    assert list_resp.json()["total"] >= 1

    # 4. Update schedule
    update_resp = await client.put(
        f"/scheduled-tasks/{task_id}",
        json={"name": "Updated Health Check", "cron_expression": "*/30 * * * *"},
    )
    assert update_resp.status_code == 200
    assert update_resp.json()["name"] == "Updated Health Check"
    assert update_resp.json()["cron_expression"] == "*/30 * * * *"

    # 5. Toggle schedule
    toggle_resp = await client.post(f"/scheduled-tasks/{task_id}/toggle")
    assert toggle_resp.status_code == 200
    assert toggle_resp.json()["enabled"] is False

    toggle_resp2 = await client.post(f"/scheduled-tasks/{task_id}/toggle")
    assert toggle_resp2.status_code == 200
    assert toggle_resp2.json()["enabled"] is True

    # 6. Run now
    run_resp = await client.post(f"/scheduled-tasks/{task_id}/run-now")
    assert run_resp.status_code == 200
    assert run_resp.json()["dispatched"] == 1

    # 7. Delete schedule
    del_resp = await client.delete(f"/scheduled-tasks/{task_id}")
    assert del_resp.status_code == 204

    get_after_del = await client.get(f"/scheduled-tasks/{task_id}")
    assert get_after_del.status_code == 404


@pytest.mark.asyncio
async def test_scheduler_engine_site_target_and_concurrency(client):
    async with AsyncSessionLocal() as db:
        org = Client(id=str(uuid4()), name="Site Org")
        site = Site(id=str(uuid4()), client_id=org.id, name="Site 1")
        agent1 = Agent(id=str(uuid4()), site_id=site.id, token_hash=str(uuid4()), hostname="host-1", os="Win11", trust_state=AgentTrustState.active)
        agent2 = Agent(id=str(uuid4()), site_id=site.id, token_hash=str(uuid4()), hostname="host-2", os="Win11", trust_state=AgentTrustState.active)
        db.add_all([org, site, agent1, agent2])
        await db.commit()
        creator_id = (
            await db.execute(
                select(Operator.id).where(Operator.email == "sched-admin@nodelink.test")
            )
        ).scalar_one()

        now = datetime.now(timezone.utc)
        due_task = ScheduledTask(
            created_by_operator_id=creator_id,
            id=str(uuid4()),
            name="Site Scheduled Task",
            enabled=True,
            target_type=ScheduleTargetType.site,
            target_id=site.id,
            cron_expression="0 * * * *",
            timezone="UTC",
            kind=CommandKind.shell,
            payload={"command": "dir"},
            concurrency_policy=ScheduleConcurrencyPolicy.skip,
            misfire_policy=ScheduleMisfirePolicy.run_once,
            next_run_at=now - timedelta(minutes=5),  # Due
        )
        db.add(due_task)
        await db.commit()

        # Run scheduler tick
        res = await dispatch_scheduled_tasks_once(db, now=now)
        assert res["dispatched"] == 2  # Dispatched to both active agents in site

        # Verify Command objects created and signed
        cmds_res = await db.execute(select(Command).where(Command.kind == CommandKind.shell))
        cmds = cmds_res.scalars().all()
        assert len(cmds) == 2
        for cmd in cmds:
            assert cmd.status == CommandStatus.queued
            assert cmd.signature is not None

        # Verify task updated next_run_at > now
        await db.refresh(due_task)
        task_next = due_task.next_run_at if due_task.next_run_at.tzinfo is not None else due_task.next_run_at.replace(tzinfo=timezone.utc)
        assert task_next > now
        assert due_task.last_status == "dispatched"

        # Verify audit events
        audit_res = await db.execute(select(AuditEvent).where(AuditEvent.action == "scheduled_task.dispatched"))
        events = audit_res.scalars().all()
        assert len(events) == 2


async def _seed_library_version(*, review: ScriptReviewState | None, deprecated: bool = False) -> str:
    """One library script version with the given review state; returns its id."""
    content = "Get-Process"
    async with AsyncSessionLocal() as db:
        item = ScriptLibraryItem(
            name="Health",
            normalized_name=f"health-{uuid4().hex}",
            created_by="sched-admin@nodelink.test",
            deprecated_at=datetime.now(timezone.utc) if deprecated else None,
            deprecated_by="sched-admin@nodelink.test" if deprecated else None,
        )
        db.add(item)
        await db.flush()
        version = ScriptVersion(
            script_id=item.id,
            version=1,
            language=ScriptLanguage.powershell,
            content=content,
            content_sha256=hashlib.sha256(content.encode()).hexdigest(),
            content_bytes=len(content.encode()),
            supported_platforms=["windows"],
            created_by="sched-admin@nodelink.test",
        )
        db.add(version)
        await db.flush()
        if review is not None:
            db.add(
                ScriptVersionReview(
                    script_version_id=version.id,
                    state=review,
                    reviewed_by="sched-admin@nodelink.test",
                    reason_sha256="r" * 64,
                    reason_bytes=6,
                )
            )
        await db.commit()
        return version.id


@pytest.mark.asyncio
async def test_schedule_creation_requires_an_approved_live_script_version(client):
    async with AsyncSessionLocal() as db:
        org = Client(id=str(uuid4()), name="Approval Org")
        site = Site(id=str(uuid4()), client_id=org.id, name="Approval Site")
        db.add_all([org, site])
        await db.commit()
        site_id = site.id

    def body(version_id: str) -> dict:
        return {
            "name": "Library health check",
            "enabled": True,
            "target_type": "site",
            "target_id": site_id,
            "cron_expression": "0 * * * *",
            "timezone": "UTC",
            "kind": "powershell",
            "script_version_id": version_id,
            "payload": {"script": "Get-Process"},
            "concurrency_policy": "skip",
            "misfire_policy": "run_once",
        }

    unreviewed = await _seed_library_version(review=None)
    rejected = await _seed_library_version(review=ScriptReviewState.rejected)
    deprecated = await _seed_library_version(review=ScriptReviewState.approved, deprecated=True)
    for version_id in (unreviewed, rejected, deprecated):
        refused = await client.post("/scheduled-tasks", json=body(version_id))
        assert refused.status_code == 409
        assert refused.json()["detail"]["code"] == "script_version_not_approved"

    approved = await _seed_library_version(review=ScriptReviewState.approved)
    created = await client.post("/scheduled-tasks", json=body(approved))
    assert created.status_code == 201
    assert created.json()["script_version_id"] == approved


async def _seed_site() -> str:
    async with AsyncSessionLocal() as db:
        org = Client(id=str(uuid4()), name="Binding Org")
        site = Site(id=str(uuid4()), client_id=org.id, name="Binding Site")
        db.add_all([org, site])
        await db.commit()
        return site.id


def _library_schedule(site_id: str, version_id: str, script: str) -> dict:
    return {
        "name": "Library health check",
        "enabled": True,
        "target_type": "site",
        "target_id": site_id,
        "cron_expression": "0 * * * *",
        "timezone": "UTC",
        "kind": "powershell",
        "script_version_id": version_id,
        "payload": {"script": script},
        "concurrency_policy": "skip",
        "misfire_policy": "run_once",
    }


@pytest.mark.asyncio
async def test_schedule_creation_refuses_a_script_that_differs_from_the_cited_version(client):
    site_id = await _seed_site()
    approved = await _seed_library_version(review=ScriptReviewState.approved)

    # A trailing newline is a different script: the binding is byte-exact.
    for script in ("Remove-Item C:\\ -Recurse", "Get-Process\n"):
        refused = await client.post(
            "/scheduled-tasks", json=_library_schedule(site_id, approved, script)
        )
        assert refused.status_code == 409
        assert refused.json()["detail"]["code"] == "script_content_mismatch"

    listed = await client.get("/scheduled-tasks")
    assert listed.json()["total"] == 0


@pytest.mark.asyncio
async def test_schedule_update_refuses_a_payload_that_differs_from_the_cited_version(client):
    site_id = await _seed_site()
    approved = await _seed_library_version(review=ScriptReviewState.approved)
    created = await client.post(
        "/scheduled-tasks", json=_library_schedule(site_id, approved, "Get-Process")
    )
    assert created.status_code == 201
    task_id = created.json()["id"]

    refused = await client.put(
        f"/scheduled-tasks/{task_id}",
        json={"name": "Renamed", "payload": {"script": "Invoke-Anything"}},
    )
    assert refused.status_code == 409
    assert refused.json()["detail"]["code"] == "script_content_mismatch"

    stored = (await client.get(f"/scheduled-tasks/{task_id}")).json()
    assert stored["payload"] == {"script": "Get-Process"}
    assert stored["name"] == "Library health check"

    accepted = await client.put(
        f"/scheduled-tasks/{task_id}",
        json={"payload": {"script": "Get-Process", "timeout_seconds": 60}},
    )
    assert accepted.status_code == 200
    assert accepted.json()["payload"] == {"script": "Get-Process", "timeout_seconds": 60}


@pytest.mark.asyncio
async def test_schedule_payload_update_rechecks_the_version_is_still_runnable(client):
    site_id = await _seed_site()
    approved = await _seed_library_version(review=ScriptReviewState.approved)
    created = await client.post(
        "/scheduled-tasks", json=_library_schedule(site_id, approved, "Get-Process")
    )
    task_id = created.json()["id"]

    async with AsyncSessionLocal() as db:
        version = await db.get(ScriptVersion, approved)
        item = await db.get(ScriptLibraryItem, version.script_id)
        item.deprecated_at = datetime.now(timezone.utc)
        item.deprecated_by = "sched-admin@nodelink.test"
        await db.commit()

    refused = await client.put(
        f"/scheduled-tasks/{task_id}",
        json={"payload": {"script": "Get-Process", "timeout_seconds": 60}},
    )
    assert refused.status_code == 409
    assert refused.json()["detail"]["code"] == "script_version_not_approved"

    # Edits that leave the payload alone are not blocked by the payload checks.
    renamed = await client.put(f"/scheduled-tasks/{task_id}", json={"name": "Renamed"})
    assert renamed.status_code == 200


@pytest.mark.asyncio
async def test_schedule_update_audits_payload_digests_and_never_the_script(client):
    site_id = await _seed_site()
    approved = await _seed_library_version(review=ScriptReviewState.approved)
    created = await client.post(
        "/scheduled-tasks", json=_library_schedule(site_id, approved, "Get-Process")
    )
    task_id = created.json()["id"]

    await client.put(f"/scheduled-tasks/{task_id}", json={"name": "Renamed"})
    await client.put(
        f"/scheduled-tasks/{task_id}",
        json={"payload": {"timeout_seconds": 60, "script": "Get-Process"}},
    )

    async with AsyncSessionLocal() as db:
        events = (
            await db.execute(
                select(AuditEvent)
                .where(AuditEvent.action == "scheduled_task.updated")
                .order_by(AuditEvent.seq)
            )
        ).scalars().all()
    rename, payload_swap = (event.detail for event in events)

    # Digests over canonical JSON: sorted keys, no insignificant whitespace.
    before = hashlib.sha256(b'{"script":"Get-Process"}').hexdigest()
    after = hashlib.sha256(b'{"script":"Get-Process","timeout_seconds":60}').hexdigest()
    assert rename["payload_changed"] is False
    assert rename["previous_payload_sha256"] == rename["payload_sha256"] == before
    assert payload_swap["payload_changed"] is True
    assert payload_swap["previous_payload_sha256"] == before
    assert payload_swap["payload_sha256"] == after
    for detail in (rename, payload_swap):
        assert "Get-Process" not in str(detail)
