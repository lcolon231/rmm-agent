# SPDX-License-Identifier: AGPL-3.0-only
"""FastAPI endpoints for recurring task scheduling (issue #49)."""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import and_, func, or_, select, true
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import require_role
from app.api.tenant_access import TenantAccess, tenant_access
from app.core import audit
from app.core import community_packages as community_trust
from app.core.clientip import client_ip
from app.core.database import get_db
from app.core.scheduler import compute_next_run, dispatch_scheduled_tasks_once
from app.core.script_authorization import (
    authorize_command,
    authorize_site_command,
    decision_audit_detail,
    not_authorized_code,
)
from app.core.tenant_scope import (
    agent_client_filter,
    assert_agent_visible,
    assert_client_action,
    client_id_filter,
)
from app.models.models import (
    Agent,
    ClientRole,
    CommandKind,
    Operator,
    OperatorRole,
    ScheduleTargetType,
    ScheduledTask,
    ScriptLibraryItem,
    ScriptReviewState,
    ScriptVersion,
    ScriptVersionReview,
    Site,
)
from app.schemas.scheduled_tasks import (
    ScheduledTaskCreate,
    ScheduledTaskListOut,
    ScheduledTaskOut,
    ScheduledTaskUpdate,
)


router = APIRouter(
    prefix="/scheduled-tasks",
    tags=["scheduled-tasks"],
    dependencies=[Depends(require_role(OperatorRole.readonly))],
)


def _now() -> datetime:
    return datetime.now(timezone.utc)


# By-id routes resolve their task through ``TenantAccess.scheduled_task``, so a
# task in a client the operator cannot see is the same 404 as a missing one.
def _not_found(task_id: str) -> str:
    """The one 404 detail for a missing or invisible task."""
    return f"Scheduled task {task_id} not found"


_read_task = tenant_access(OperatorRole.readonly)
_manage_task = tenant_access(OperatorRole.operator, ClientRole.client_operator)


def _visible_task_filter(operator: Operator):
    """Client-boundary condition for listing: a task is in its target's client.

    A platform admin sees every task, including one whose target is gone, so
    it can be found and removed.
    """
    if operator.is_platform_admin:
        return true()
    return or_(
        and_(
            ScheduledTask.target_type == ScheduleTargetType.agent,
            ScheduledTask.target_id.in_(
                select(Agent.id).where(agent_client_filter(operator))
            ),
        ),
        and_(
            ScheduledTask.target_type == ScheduleTargetType.site,
            ScheduledTask.target_id.in_(
                select(Site.id).where(client_id_filter(operator, Site.client_id))
            ),
        ),
    )


def _request_evidence(request: Request, operator: Operator) -> dict[str, Any]:
    return {
        "actor": operator.email,
        "actor_user_id": operator.id,
        "source_ip": client_ip(request),
        "user_agent": request.headers.get("user-agent", "")[:500] or None,
    }


def _payload_digest(payload: dict[str, Any]) -> str:
    """SHA-256 of the payload's canonical JSON, so the audit log can show a
    payload changed without ever holding the script itself."""
    blob = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()


async def _require_schedulable_script(
    db: AsyncSession,
    script_version_id: str,
    *,
    kind: CommandKind,
    payload: dict[str, Any],
) -> None:
    """Refuse a schedule whose cited library version may not run unattended."""
    script_version = await db.get(ScriptVersion, script_version_id)
    if script_version is None:
        raise HTTPException(
            status_code=400, detail={"code": "script_version_not_found"}
        )
    try:
        await community_trust.check_run_definition(
            db, script_version, kind=kind, payload=payload
        )
    except community_trust.CommunityRefusal as refusal:
        raise HTTPException(
            status_code=409, detail={"code": refusal.code}
        ) from refusal
    # Unattended runs execute only reviewed code: the pinned version must
    # carry an approval and its script must not be retired (issue #358).
    review = (
        await db.execute(
            select(ScriptVersionReview).where(
                ScriptVersionReview.script_version_id == script_version.id
            )
        )
    ).scalar_one_or_none()
    item = await db.get(ScriptLibraryItem, script_version.script_id)
    if (
        review is None
        or review.state != ScriptReviewState.approved
        or item is None
        or item.deprecated_at is not None
    ):
        raise HTTPException(
            status_code=409, detail={"code": "script_version_not_approved"}
        )
    # The approval covers the version's bytes, so the schedule must carry
    # exactly those bytes (issue #383). Interim until the server supplies a
    # library run's content itself (issue #382, Phase 1).
    if payload.get("script") != script_version.content:
        raise HTTPException(
            status_code=409, detail={"code": "script_content_mismatch"}
        )


async def _require_target_authorized(
    db: AsyncSession,
    operator: Operator,
    *,
    kind: CommandKind,
    agent: Agent | None,
    site: Site | None,
) -> None:
    """Refuse (403, audited) a schedule the operator could not dispatch now.

    A schedule is a deferred dispatch, so it clears the same role and explicit
    script-scope policy an interactive run does (issue #384). Pass the agent
    for an agent target or the site for a site target. The scheduler re-checks
    the creator's *current* grant every time the task fires.
    """
    if agent is not None:
        decision = authorize_command(operator, agent, kind)
        detail = decision_audit_detail(
            decision, operator=operator, agent=agent, kind=kind
        )
    elif site is not None:
        decision = authorize_site_command(operator, site.id, kind)
        detail = decision_audit_detail(
            decision, operator=operator, site_id=site.id, kind=kind
        )
    else:
        # The target is gone: nothing can be dispatched to it, so there is no
        # decision to make (the scheduler resolves no agents for it either).
        return
    if decision.allowed:
        return
    # The denial audit is the only mutation; commit it before the 403 so the
    # request rollback does not discard it.
    await audit.record(
        db,
        action="command.authorization_denied",
        actor=operator.email,
        actor_user_id=operator.id,
        agent_id=agent.id if agent is not None else None,
        detail=detail,
    )
    await db.commit()
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail={"code": not_authorized_code(kind)},
    )


@router.get("", response_model=ScheduledTaskListOut)
async def list_scheduled_tasks(
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=100),
    target_type: ScheduleTargetType | None = Query(None),
    target_id: str | None = Query(None),
    enabled: bool | None = Query(None),
    operator: Operator = Depends(require_role(OperatorRole.readonly)),
    db: AsyncSession = Depends(get_db),
):
    """List the recurring task schedules in clients the operator can see."""
    filters = [_visible_task_filter(operator)]
    if target_type is not None:
        filters.append(ScheduledTask.target_type == target_type)
    if target_id is not None:
        filters.append(ScheduledTask.target_id == target_id)
    if enabled is not None:
        filters.append(ScheduledTask.enabled == enabled)

    total = (
        await db.execute(select(func.count()).select_from(ScheduledTask).where(*filters))
    ).scalar_one()

    result = await db.execute(
        select(ScheduledTask)
        .where(*filters)
        .order_by(ScheduledTask.created_at.desc(), ScheduledTask.id.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
    )
    items = result.scalars().all()
    return ScheduledTaskListOut(
        items=[ScheduledTaskOut.model_validate(item) for item in items],
        total=total,
        page=page,
        page_size=page_size,
    )


@router.post(
    "",
    response_model=ScheduledTaskOut,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(require_role(OperatorRole.operator))],
)
async def create_scheduled_task(
    body: ScheduledTaskCreate,
    request: Request,
    operator: Operator = Depends(require_role(OperatorRole.operator)),
    db: AsyncSession = Depends(get_db),
):
    """Create a new recurring task schedule."""
    # Verify target existence and tenant membership. A cross-tenant target is
    # indistinguishable from a missing one (404), so an operator cannot schedule
    # a task against another tenant's agent or site.
    agent: Agent | None = None
    site: Site | None = None
    if body.target_type == ScheduleTargetType.agent:
        agent = (
            await db.execute(select(Agent).where(Agent.id == body.target_id))
        ).scalar_one_or_none()
        if agent is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Target agent {body.target_id} not found",
            )
        await assert_agent_visible(
            operator, agent, db,
            minimum=ClientRole.client_operator,
            detail=f"Target agent {body.target_id} not found",
        )
    elif body.target_type == ScheduleTargetType.site:
        site = (
            await db.execute(select(Site).where(Site.id == body.target_id))
        ).scalar_one_or_none()
        if site is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Target site {body.target_id} not found",
            )
        await assert_client_action(
            operator, site.client_id, db,
            minimum=ClientRole.client_operator,
            detail=f"Target site {body.target_id} not found",
        )

    await _require_target_authorized(
        db,
        operator,
        kind=body.kind,
        agent=agent,
        site=site,
    )

    if body.script_version_id is not None:
        await _require_schedulable_script(
            db, body.script_version_id, kind=body.kind, payload=body.payload
        )

    now = _now()
    try:
        next_run = compute_next_run(body.cron_expression, body.timezone, now)
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Failed to calculate next run time: {exc}",
        )

    task = ScheduledTask(
        name=body.name,
        description=body.description,
        enabled=body.enabled,
        target_type=body.target_type,
        target_id=body.target_id,
        cron_expression=body.cron_expression,
        timezone=body.timezone,
        kind=body.kind,
        script_version_id=body.script_version_id,
        payload=body.payload,
        concurrency_policy=body.concurrency_policy,
        misfire_policy=body.misfire_policy,
        next_run_at=next_run,
        created_by_operator_id=operator.id,
        created_by_email=operator.email,
        created_at=now,
        updated_at=now,
    )
    db.add(task)
    await db.flush()

    evidence = _request_evidence(request, operator)
    evidence.update({
        "scheduled_task_id": task.id,
        "name": task.name,
        "target_type": task.target_type.value,
        "target_id": task.target_id,
        "cron_expression": task.cron_expression,
        "timezone": task.timezone,
        "next_run_at": next_run.isoformat(),
    })
    await audit.record(
        db,
        action="scheduled_task.created",
        actor=operator.email,
        detail=evidence,
    )
    await db.commit()
    await db.refresh(task)
    return ScheduledTaskOut.model_validate(task)


@router.get("/{task_id}", response_model=ScheduledTaskOut)
async def get_scheduled_task(
    task_id: str,
    access: TenantAccess = Depends(_read_task),
):
    """Fetch details for a specific scheduled task."""
    task = await access.scheduled_task(task_id, not_found=_not_found(task_id))
    return ScheduledTaskOut.model_validate(task)


@router.put("/{task_id}", response_model=ScheduledTaskOut)
async def update_scheduled_task(
    task_id: str,
    body: ScheduledTaskUpdate,
    request: Request,
    access: TenantAccess = Depends(_manage_task),
    db: AsyncSession = Depends(get_db),
):
    """Update a scheduled task configuration."""
    task = await access.scheduled_task(task_id, not_found=_not_found(task_id))
    operator = access.operator

    # Checked before any field changes, so a refused update leaves the task as
    # it was. A new payload must clear the same gate a new schedule does.
    payload_changed = False
    if body.payload is not None and body.payload != task.payload:
        payload_changed = True
        # A new payload is a new dispatch decision. Without this an operator
        # with no grant could swap the script of a task that then runs under
        # its creator's scope and name (issue #384).
        await _require_target_authorized(
            db,
            operator,
            kind=task.kind,
            agent=(
                await db.get(Agent, task.target_id)
                if task.target_type == ScheduleTargetType.agent
                else None
            ),
            site=(
                await db.get(Site, task.target_id)
                if task.target_type == ScheduleTargetType.site
                else None
            ),
        )
        if task.script_version_id is not None:
            await _require_schedulable_script(
                db, task.script_version_id, kind=task.kind, payload=body.payload
            )

    previous_payload_sha256 = _payload_digest(task.payload)
    now = _now()
    if body.name is not None:
        task.name = body.name
    if body.description is not None:
        task.description = body.description
    if body.enabled is not None:
        task.enabled = body.enabled
    if body.payload is not None:
        task.payload = body.payload
    if body.concurrency_policy is not None:
        task.concurrency_policy = body.concurrency_policy
    if body.misfire_policy is not None:
        task.misfire_policy = body.misfire_policy

    cron_changed = body.cron_expression is not None and body.cron_expression != task.cron_expression
    tz_changed = body.timezone is not None and body.timezone != task.timezone

    if cron_changed or tz_changed:
        if body.cron_expression is not None:
            task.cron_expression = body.cron_expression
        if body.timezone is not None:
            task.timezone = body.timezone
        try:
            task.next_run_at = compute_next_run(task.cron_expression, task.timezone, now)
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Failed to calculate next run time: {exc}",
            )

    task.updated_at = now

    evidence = _request_evidence(request, operator)
    evidence.update({
        "scheduled_task_id": task.id,
        "name": task.name,
        "enabled": task.enabled,
        "next_run_at": task.next_run_at.isoformat(),
        "payload_changed": payload_changed,
        "previous_payload_sha256": previous_payload_sha256,
        "payload_sha256": _payload_digest(task.payload),
    })
    await audit.record(
        db,
        action="scheduled_task.updated",
        actor=operator.email,
        organization_id=access.client_id,
        detail=evidence,
    )
    await db.commit()
    await db.refresh(task)
    return ScheduledTaskOut.model_validate(task)


@router.delete("/{task_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_scheduled_task(
    task_id: str,
    request: Request,
    access: TenantAccess = Depends(_manage_task),
    db: AsyncSession = Depends(get_db),
):
    """Delete a scheduled task."""
    task = await access.scheduled_task(task_id, not_found=_not_found(task_id))
    operator = access.operator

    evidence = _request_evidence(request, operator)
    evidence.update({
        "scheduled_task_id": task.id,
        "name": task.name,
        "target_type": task.target_type.value,
        "target_id": task.target_id,
    })
    await audit.record(
        db,
        action="scheduled_task.deleted",
        actor=operator.email,
        organization_id=access.client_id,
        detail=evidence,
    )
    await db.delete(task)
    await db.commit()


@router.post("/{task_id}/toggle", response_model=ScheduledTaskOut)
async def toggle_scheduled_task(
    task_id: str,
    request: Request,
    access: TenantAccess = Depends(_manage_task),
    db: AsyncSession = Depends(get_db),
):
    """Toggle a scheduled task enabled/disabled state."""
    task = await access.scheduled_task(task_id, not_found=_not_found(task_id))
    operator = access.operator

    now = _now()
    task.enabled = not task.enabled
    if task.enabled:
        task.next_run_at = compute_next_run(task.cron_expression, task.timezone, now)
    task.updated_at = now

    evidence = _request_evidence(request, operator)
    evidence.update({
        "scheduled_task_id": task.id,
        "name": task.name,
        "enabled": task.enabled,
    })
    await audit.record(
        db,
        action="scheduled_task.toggled",
        actor=operator.email,
        organization_id=access.client_id,
        detail=evidence,
    )
    await db.commit()
    await db.refresh(task)
    return ScheduledTaskOut.model_validate(task)


@router.post("/{task_id}/run-now")
async def run_scheduled_task_now(
    task_id: str,
    request: Request,
    access: TenantAccess = Depends(_manage_task),
    db: AsyncSession = Depends(get_db),
):
    """Manually trigger immediate execution of a scheduled task."""
    task = await access.scheduled_task(task_id, not_found=_not_found(task_id))
    operator = access.operator

    now = _now()
    # Make the task due now and sweep only it: every other due task is left
    # to the scheduler, so run-now cannot fire schedules it did not name.
    task.next_run_at = now
    await db.flush()
    res = await dispatch_scheduled_tasks_once(db, now=now, task_id=task.id)

    evidence = _request_evidence(request, operator)
    evidence.update({
        "scheduled_task_id": task.id,
        "name": task.name,
        "dispatched_count": res["dispatched"],
    })
    await audit.record(
        db,
        action="scheduled_task.manually_triggered",
        actor=operator.email,
        organization_id=access.client_id,
        detail=evidence,
    )
    await db.commit()
    return {"status": "triggered", "dispatched": res["dispatched"]}
