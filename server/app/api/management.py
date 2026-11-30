# SPDX-License-Identifier: AGPL-3.0-only
"""Operator-facing endpoints: manage clients, sites, enrollment tokens, view
agents, and dispatch commands.

Authorization model:
  - The whole router requires a valid operator token (readonly or higher). This
    is set as a router-level dependency, so no route is reachable anonymously.
  - Mutating provisioning routes require `operator` or higher.
  - Command dispatch applies an explicit policy in the handler so both role
    denials and the separate arbitrary-script permission are auditable.
"""
from __future__ import annotations

import csv
import dataclasses
import hashlib
import hmac
import io
import json
import uuid
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, Response, status
from sqlalchemy import func, or_, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.api.deps import require_role
from app.api.tenant_access import TenantAccess, tenant_access
from app.core import idempotency, tenant_scope
from app.core import wake as wake_core
from app.core.tenant_scope import (
    agent_client_filter,
    assert_agent_visible,
    assert_client_action,
    assert_client_visible,
    client_id_filter,
)
from app.core import (
    anchor,
    anchor_publish,
    approvals as approvals_core,
    audit,
    emergency_overrides as overrides_core,
    email_notifications,
    inventory,
    inventory_diff,
    metrics,
    monitoring as monitoring_core,
    patch_compliance as compliance_core,
    patch_policies as patch_core,
    retention,
    webhook_notifications,
)
from app.core.clientip import client_ip
from app.core.command_envelope import (
    ACTIVE_COMMAND_ENVELOPE_VERSION,
    COMMAND_ENVELOPE_V3,
    COMMAND_SCHEMA_VERSION,
    canonical_command_bytes,
    format_command_time,
    select_command_envelope_version,
)
from app.core.config import settings
from app.core.database import get_db
from app.core.security import generate_token, hash_token, sign_command
from app.core.keyring import active_signing_key, load_keyring
from app.core.redaction import AUDIT_DETAIL_SCHEMAS, scrub_text
from app.core import community_packages as community_trust
from app.core import meshcentral as meshcentral_provider
from app.core import meshcentral_mapping
from app.schemas.meshcentral import (
    MeshMappingCreate,
    MeshMappingOut,
    MeshProviderStatusOut,
)
from app.schemas.inventory import (
    InventoryDiffOut,
    InventoryHistoryOut,
    InventoryOut,
    InventorySection,
    InventorySectionOut,
)
from app.schemas.patch_policies import (
    EffectivePatchPolicyOut,
    PatchApprovalPolicyCreate,
    PatchApprovalPolicyDetailOut,
    PatchApprovalPolicyOut,
    PatchApprovalPolicyRevisionOut,
    PatchApprovalPolicyUpdate,
    PatchUpdateDecisionOut,
)
from app.schemas.patch_compliance import (
    ComplianceEndpointDetailOut,
    ComplianceEndpointOut,
    ComplianceHistoryOut,
    ComplianceHistoryPointOut,
    ComplianceListOut,
    ComplianceSummaryOut,
    ComplianceUpdateDecisionOut,
)
from app.core.script_authorization import (
    authorize_command,
    decision_audit_detail,
)
from app.core.script_identity import resolve_script_identities
from app.models.models import (
    Agent,
    AgentMeshMapping,
    ApprovalRequest,
    ApprovalRequestStatus,
    EmergencyOverride,
    EmergencyOverrideStatus,
    MeshMappingOrigin,
    MeshMappingState,
    Alert,
    AlertEmailAttempt,
    AlertEmailDelivery,
    AlertWebhookAttempt,
    AlertWebhookDelivery,
    AlertEvent,
    AlertEventType,
    AlertObservation,
    AlertState,
    AgentStatus,
    AgentTrustState,
    AgentInventorySnapshot,
    AnchorPublication,
    AuditEvent,
    AuditAnchor,
    Client,
    ClientRole,
    Command,
    CommandKind,
    CommandStatus,
    CheckResult,
    CheckResultStatus,
    CheckType,
    EnrollmentToken,
    EnrollmentTokenStatus,
    InstallerDownload,
    EmailDeliveryStatus,
    Heartbeat,
    MaintenanceWindow,
    MonitoringPolicy,
    MonitoringPolicyRevision,
    PatchApprovalPolicy,
    PatchApprovalPolicyRevision,
    MonitoringScope,
    Operator,
    OperatorClientMembership,
    OperatorRole,
    ScriptParameterValueSet,
    ScriptVersion,
    Site,
    WebhookDeliveryStatus,
    WebhookEndpoint,
    WebhookSecretVersion,
    WakeRequest,
    WakeStatus,
)
from app.schemas.wake import WakeCreate, WakeOut, WakeStatusOut
from app.schemas.schemas import (
    AgentOut,
    AuditEventListOut,
    AuditEventOut,
    AnchorOut,
    AnchorVerifyOut,
    ClientCreate,
    ClientOut,
    CommandCreate,
    CommandDetailOut,
    CommandHistoryItemOut,
    CommandHistoryOut,
    CommandOut,
    EnrollmentTokenCreate,
    EnrollmentTokenListOut,
    EnrollmentTokenMetadataOut,
    EnrollmentTokenOut,
    EnrollmentDashboardOut,
    EndpointDetailOut,
    EndpointListItemOut,
    EndpointListOut,
    EndpointTelemetrySampleOut,
    event_log_channel_tier,
    NavigationClientListOut,
    NavigationClientOut,
    NavigationSiteOut,
    SiteCreate,
    SiteOut,
    TaskRunHistoryOut,
    TaskRunItemOut,
    TrustStateChange,
)


from app.schemas.monitoring import (
    AlertDetailOut,
    AlertAcknowledge,
    AlertAssign,
    AlertAssigneeOut,
    AlertComment,
    AlertEmailAttemptOut,
    AlertEmailDeliveryListOut,
    AlertEmailDeliveryOut,
    AlertEmailRetry,
    AlertEmailStatusOut,
    AlertWebhookAttemptOut,
    AlertWebhookDeliveryListOut,
    AlertWebhookDeliveryOut,
    AlertWebhookRetry,
    AlertListOut,
    AlertOut,
    AlertResolve,
    CheckResultListOut,
    EffectiveCheckOut,
    EffectivePolicyOut,
    MaintenanceWindowCreate,
    MaintenanceWindowOut,
    MonitoringPolicyCreate,
    MonitoringPolicyDetailOut,
    MonitoringPolicyOut,
    MonitoringPolicyRevisionOut,
    MonitoringPolicyUpdate,
    WebhookDestinationValidationOut,
    WebhookEndpointCreate,
    WebhookEndpointOut,
    WebhookEndpointSecretOut,
    WebhookEndpointUpdate,
    WebhookSecretRotate,
    WebhookStatusOut,
)


_COMMAND_CAPABILITIES: dict[CommandKind, tuple[str, ...]] = {
    CommandKind.reboot: ("power-operations-v1",),
    CommandKind.shutdown: ("power-operations-v1",),
    CommandKind.cancel_power_action: ("power-operations-v1",),
    CommandKind.file_upload: ("file-transfer-v1",),
    CommandKind.file_download: ("file-transfer-v1",),
    CommandKind.registry_read: ("registry-operations-v1",),
    CommandKind.registry_write: ("registry-operations-v1",),
    CommandKind.registry_delete: ("registry-operations-v1",),
    # A rollback journal may describe either resource class. Agents advertising
    # issue #59 support always advertise both, which keeps mixed-version
    # behavior fail closed and unambiguous.
    CommandKind.remediation_rollback: (
        "file-transfer-v1", "registry-operations-v1"
    ),
    CommandKind.query_event_log: ("event-log-query-v1",),
    # Package operations (issue #55) require the base package-management
    # capability. The additional chocolatey-provider capability is required only
    # when a command selects the chocolatey provider; that conditional check is
    # applied after payload parsing in _apply_package_install_policy.
    CommandKind.scan_packages: ("package-management-v1",),
    CommandKind.install_packages: ("package-management-v1",),
    # Software deployment (issue #56) requires the deployment capability; dispatch
    # to an agent that has not advertised it fails closed.
    CommandKind.deploy_software: ("software-deployment-v1",),
    CommandKind.list_services: ("service-process-v1",),
    CommandKind.control_service: ("service-process-v1",),
    CommandKind.list_processes: ("service-process-v1",),
    CommandKind.terminate_process: ("service-process-v1",),
    # Signed, staged agent self-update (issue #63). Only Windows builds advertise
    # this capability, so dispatch to anything else fails closed here.
    CommandKind.agent_self_update: ("agent-self-update-v1",),
    CommandKind.agent_update_rollback: ("agent-self-update-v1",),
    # Wake proxies (issue #369). The wake endpoint only ever picks proxies that
    # advertise this; the generic dispatcher refuses the kind outright.
    CommandKind.wake_on_lan: (wake_core.CAPABILITY,),
}

_POWER_ACTION_KINDS = frozenset({CommandKind.reboot, CommandKind.shutdown})


async def _apply_power_operation_policy(
    db: AsyncSession,
    agent: Agent,
    kind: CommandKind,
    payload: dict,
    now: datetime,
) -> tuple[dict, datetime | None]:
    """Validate live power policy and return the signed, evidence-rich payload.

    Cancellation is deliberately permitted without a maintenance window: it
    only removes a pending disruptive action. Reboot and shutdown fail closed
    unless a matching window is active and the consent attestation agrees with
    the latest endpoint user-session evidence.
    """
    if kind not in _POWER_ACTION_KINDS:
        return payload, None

    windows = await monitoring_core.active_maintenance_windows(db, agent, at=now)
    if not windows:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={"code": "power_operation_maintenance_window_required"},
        )
    # Use the earliest-ending matching window so the signed authorization never
    # outlives any window relied upon at dispatch. Include the id as evidence.
    def as_utc(value: datetime) -> datetime:
        return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)

    window = min(windows, key=lambda item: (as_utc(item.ends_at), item.id))
    window_ends_at = as_utc(window.ends_at)
    delay_seconds = payload["delay_seconds"]
    if now + timedelta(seconds=delay_seconds) > window_ends_at:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={"code": "power_operation_delay_exceeds_maintenance_window"},
        )

    heartbeat = (
        await db.execute(
            select(Heartbeat)
            .where(Heartbeat.agent_id == agent.id)
            .order_by(Heartbeat.ts.desc(), Heartbeat.id.desc())
            .limit(1)
        )
    ).scalar_one_or_none()
    user_present = bool(
        heartbeat is None or (heartbeat.logged_in_user or "").strip()
    )
    if payload["user_consent"] == "no_user_session" and user_present:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={"code": "power_operation_user_consent_required"},
        )

    return {
        **payload,
        "maintenance_window_id": window.id,
        "maintenance_window_ends_at": format_command_time(window_ends_at),
        "user_present_at_dispatch": user_present,
    }, window_ends_at

# Router-level dependency: every route here needs at least a readonly operator.
router = APIRouter(
    tags=["management"],
    dependencies=[Depends(require_role(OperatorRole.readonly))],
)


def _now() -> datetime:
    return datetime.now(timezone.utc)


async def _apply_approval_policy(
    db: AsyncSession,
    operator: Operator,
    agent: Agent,
    kind: CommandKind,
    payload: dict,
    approval_request_id: str | None,
    now: datetime,
    emergency_override_id: str | None = None,
) -> tuple[str | None, str | None]:
    """Two-person authorization gate for a dispatch (issues #64 and #65).

    Returns ``(approval_request_id, emergency_override_id)``: the id of the
    approval this dispatch spent, or the id of the justified emergency override
    standing in for it, or ``(None, None)`` when no policy requires either.
    Raises a fail-closed ``409`` in every other case. At most one of the two
    is ever non-``None``: citing both is refused, because the run must carry a
    single unambiguous authorization record.

    Ordering matters and is deliberate. The gate runs *before* any payload
    transform (power-operation windows, patch narrowing, package gating), so the
    digest it verifies is the payload the approvers actually reviewed rather
    than a server-rewritten one. It runs *after* ordinary command authorization,
    so an unauthorized operator is refused for the right reason and cannot use
    a missing-approval response to probe what a policy covers.

    Validating and *spending* are deliberately separate. This function only
    decides; :func:`_spend_approval` marks the approval consumed immediately
    before the command row is created. A later gate refusing the dispatch (a
    closed maintenance window, a denied patch selection) therefore leaves the
    approval intact and re-usable, instead of burning two people's review on a
    command that never ran.
    """
    policy = await approvals_core.resolve_policy(db, agent, kind)
    if policy is None:
        if approval_request_id is not None:
            # An approval was offered for a dispatch no policy governs. Refuse
            # rather than ignore: silently accepting would let a stale approval
            # be marked spent against an unrelated run.
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail={"code": "approval_not_required"},
            )
        if emergency_override_id is not None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail={"code": "emergency_override_not_required"},
            )
        return None, None

    base_detail = {
        "kind": kind.value,
        "agent_id": agent.id,
        "policy_id": policy.id,
        "required_approvals": policy.required_approvals,
        "approval_request_id": approval_request_id,
        "emergency_override_id": emergency_override_id,
    }

    async def refuse(code: str, http_status: int = status.HTTP_409_CONFLICT):
        await audit.record(
            db,
            action="approval_gate.denied",
            actor=operator.email,
            actor_user_id=operator.id,
            agent_id=agent.id,
            detail={**base_detail, "reason": code},
        )
        await db.commit()
        return HTTPException(
            status_code=http_status,
            detail={
                "code": code,
                "policy_id": policy.id,
                "required_approvals": policy.required_approvals,
            },
        )

    if approval_request_id is not None and emergency_override_id is not None:
        raise await refuse("approval_and_override_both_cited")

    if emergency_override_id is not None:
        # Justified emergency override (issue #65): one authorized person
        # stands in for the approvers, for this exact command, once.
        override = await db.get(EmergencyOverride, emergency_override_id)
        if override is None or override.client_id != await tenant_scope.agent_client_id(
            agent, db
        ):
            raise await refuse("emergency_override_not_found", status.HTTP_404_NOT_FOUND)
        if overrides_core.expire_if_due(override, now):
            await audit.record(
                db,
                action="emergency_override.expired",
                actor="system",
                agent_id=override.agent_id,
                organization_id=override.client_id,
                detail=overrides_core.audit_detail(override),
            )
        verdict = await overrides_core.consumption_refusal(
            db,
            override,
            operator=operator,
            agent=agent,
            kind=kind,
            payload=payload,
            now=now,
        )
        if not verdict.allowed:
            raise await refuse(verdict.reason)
        await audit.record(
            db,
            action="approval_gate.allowed",
            actor=operator.email,
            actor_user_id=operator.id,
            agent_id=agent.id,
            organization_id=override.client_id,
            detail={
                **base_detail,
                "reason": verdict.reason,
                "payload_sha256": override.payload_sha256,
                "approver_operator_ids": [],
            },
        )
        return None, override.id

    if approval_request_id is None:
        raise await refuse("approval_required")

    approval = (
        await db.execute(
            select(ApprovalRequest)
            .where(ApprovalRequest.id == approval_request_id)
            .options(selectinload(ApprovalRequest.decisions))
        )
    ).scalar_one_or_none()
    if approval is None or approval.client_id != await tenant_scope.agent_client_id(
        agent, db
    ):
        # Unknown, or belonging to another tenant: indistinguishable, so a
        # foreign approval id is never an existence oracle.
        raise await refuse("approval_request_not_found", status.HTTP_404_NOT_FOUND)

    if approvals_core.expire_if_due(approval, now):
        await audit.record(
            db,
            action="approval_request.expired",
            actor="system",
            agent_id=approval.agent_id,
            detail=approvals_core.request_audit_detail(approval),
        )

    check = await approvals_core.consumption_refusal(
        db,
        approval,
        list(approval.decisions),
        operator=operator,
        agent=agent,
        kind=kind,
        payload=payload,
        now=now,
    )
    if not check.allowed:
        raise await refuse(check.reason)

    await audit.record(
        db,
        action="approval_gate.allowed",
        actor=operator.email,
        actor_user_id=operator.id,
        agent_id=agent.id,
        organization_id=approval.client_id,
        detail={
            **base_detail,
            "reason": check.reason,
            "payload_sha256": approval.payload_sha256,
            "approver_operator_ids": list(check.approver_ids),
        },
    )
    return approval.id, None


async def _spend_emergency_override(
    db: AsyncSession, override_id: str, now: datetime
) -> None:
    """Mark a validated override consumed, exactly once (issue #65).

    Same conditional-UPDATE shape as :func:`_spend_approval`, for the same
    reason: under concurrency two dispatches citing one override serialize on
    the row and the loser matches zero rows. Runs in the dispatch transaction.
    """
    spent = await db.execute(
        update(EmergencyOverride)
        .where(
            EmergencyOverride.id == override_id,
            EmergencyOverride.status == EmergencyOverrideStatus.active,
        )
        .values(status=EmergencyOverrideStatus.consumed, consumed_at=now)
    )
    if spent.rowcount != 1:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={"code": "emergency_override_already_consumed"},
        )


async def _spend_approval(
    db: AsyncSession, approval_request_id: str, now: datetime
) -> None:
    """Mark a validated approval consumed, exactly once (issue #64).

    The transition is a conditional UPDATE against the ``approved`` status
    rather than an ORM assignment, because that is what makes a single approval
    spendable once under concurrency: two simultaneous dispatches serialize on
    the row and the loser matches zero rows. It runs in the dispatch
    transaction, so the approval is spent if and only if the command it
    authorized is created.
    """
    spent = await db.execute(
        update(ApprovalRequest)
        .where(
            ApprovalRequest.id == approval_request_id,
            ApprovalRequest.status == ApprovalRequestStatus.approved,
        )
        .values(status=ApprovalRequestStatus.consumed, consumed_at=now)
    )
    if spent.rowcount != 1:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={"code": "approval_request_already_consumed"},
        )


async def _apply_patch_approval_policy(
    db: AsyncSession,
    agent: Agent,
    kind: CommandKind,
    payload: dict,
    now: datetime,
) -> dict:
    """Endpoint install gate: evaluate the policy, audit, and fail closed on a block.

    On a block the audit is committed before the HTTP error so the decision is
    durable. Reused non-raising evaluation lives in ``_evaluate_patch_install`` so
    the scheduler applies the same gate.
    """
    if kind != CommandKind.install_updates:
        return payload
    decision = await patch_core.evaluate_patch_install(db, agent, payload, now)
    if decision is None:
        return payload
    await audit.record(
        db,
        action="patch_install.gated",
        actor=agent.id,
        agent_id=agent.id,
        detail=decision["gated_detail"],
    )
    if decision["reboot_detail"] is not None:
        await audit.record(
            db,
            action="patch_install.reboot_authorized",
            actor=agent.id,
            agent_id=agent.id,
            detail=decision["reboot_detail"],
        )
    if decision["outcome"] != "allowed":
        await db.commit()
        detail: dict = {"code": decision["code"], "policy_id": decision["policy_id"]}
        if decision["outcome"] == "denied":
            detail["blocked"] = decision["blocked"][:100]
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=detail)
    return decision["payload"]


_CHOCOLATEY_PROVIDER_CAPABILITY = "chocolatey-provider-v1"


async def _require_chocolatey_capability(
    db: AsyncSession, operator: Operator, agent: Agent, kind: CommandKind
) -> None:
    """Fail closed unless the endpoint opted into the chocolatey provider.

    The base package-management capability is checked generically; this adds the
    per-provider opt-in so a chocolatey command can never reach an endpoint that
    has not enabled it. Audits the denial before raising so it is durable.
    """
    if _CHOCOLATEY_PROVIDER_CAPABILITY in (agent.supported_capabilities or []):
        return
    await audit.record(
        db,
        action="command.authorization_denied",
        actor=operator.email,
        agent_id=agent.id,
        detail={
            "operator_id": operator.id,
            "operator_role": operator.role.value,
            "kind": kind.value,
            "site_id": agent.site_id,
            "policy": "agent_capability",
            "reason": "required_capability_missing",
            "permission_scope": None,
            "permission_scope_id": None,
        },
    )
    await db.commit()
    raise HTTPException(
        status_code=status.HTTP_409_CONFLICT,
        detail={
            "code": "agent_capability_unsupported",
            "required": [_CHOCOLATEY_PROVIDER_CAPABILITY],
            "missing": [_CHOCOLATEY_PROVIDER_CAPABILITY],
            "agent_supported": agent.supported_capabilities or [],
        },
    )


async def _apply_package_install_policy(
    db: AsyncSession,
    operator: Operator,
    agent: Agent,
    kind: CommandKind,
    payload: dict,
) -> dict:
    """Package command gate (issue #55): opt-in provider check + audit evidence.

    Winget needs no configuration. Chocolatey additionally requires the endpoint
    to have advertised the opt-in provider capability, and the signed source /
    digest / signer evidence the payload validator already enforced. Records the
    operator-visible gating evidence; package ids and source URLs never enter the
    audit trail — only counts and the accountable source digest do.
    """
    if kind == CommandKind.scan_packages:
        provider = payload.get("provider") or "winget"
        if provider == "chocolatey":
            await _require_chocolatey_capability(db, operator, agent, kind)
        await audit.record(
            db,
            action="package_scan.dispatched",
            actor=operator.email,
            agent_id=agent.id,
            detail={"provider": provider},
        )
        return payload
    if kind != CommandKind.install_packages:
        return payload

    provider = payload["provider"]
    if provider == "chocolatey":
        await _require_chocolatey_capability(db, operator, agent, kind)
    await audit.record(
        db,
        action="package_install.gated",
        actor=operator.email,
        agent_id=agent.id,
        detail={
            "provider": provider,
            "operation": payload["operation"],
            "requested": len(payload["package_ids"]),
            "source_present": bool(payload.get("source")),
            "source_digest": payload.get("source_digest", ""),
            "signer_present": bool(payload.get("signer")),
        },
    )
    return payload


MAX_NAVIGATION_CLIENTS = 200


async def _require_monitoring_scope_target(
    db: AsyncSession,
    operator: Operator,
    scope: MonitoringScope,
    scope_id: str | None,
) -> None:
    """Verify the polymorphic scope target exists *and* is in the operator's
    tenant before persisting a monitoring or patch policy against it.

    A global-scoped policy is deployment-wide config gated by the operator's
    global role (unchanged). A client/site/agent scope resolves to a client and
    must pass the tenant action gate: a cross-tenant target is a 404 with the
    same code as a missing one (anti-oracle); a visible target the operator's
    per-client role may not manage is a 403.
    """
    if scope == MonitoringScope.global_:
        return
    model = {
        MonitoringScope.client: Client,
        MonitoringScope.site: Site,
        MonitoringScope.agent: Agent,
    }[scope]
    target = await db.get(model, scope_id) if scope_id is not None else None
    if target is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": "monitoring_scope_target_not_found"},
        )
    if scope == MonitoringScope.client:
        resolved_client_id = target.id
    elif scope == MonitoringScope.site:
        resolved_client_id = target.client_id
    else:  # agent
        resolved_client_id = await tenant_scope.agent_client_id(target, db)
    await assert_client_action(
        operator, resolved_client_id, db,
        minimum=ClientRole.client_operator,
        detail={"code": "monitoring_scope_target_not_found"},
    )


def _require_monitoring_check_bounds(checks) -> None:
    if len(checks) > settings.monitoring_max_checks_per_policy:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail={"code": "monitoring_policy_check_limit_exceeded"},
        )
    if any(
        check.schedule.interval_seconds
        < settings.monitoring_check_interval_min_seconds
        or check.schedule.interval_seconds
        > settings.monitoring_check_interval_max_seconds
        for check in checks
    ):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail={"code": "monitoring_check_interval_out_of_bounds"},
        )


async def _policy_revisions(
    db: AsyncSession, policy_id: str
) -> list[MonitoringPolicyRevision]:
    result = await db.execute(
        select(MonitoringPolicyRevision)
        .where(MonitoringPolicyRevision.policy_id == policy_id)
        .order_by(
            MonitoringPolicyRevision.version.desc(),
            MonitoringPolicyRevision.created_at.desc(),
        )
    )
    return list(result.scalars().all())


async def _policy_out(
    db: AsyncSession, policy: MonitoringPolicy
) -> MonitoringPolicyOut:
    revision = await monitoring_core.current_revision(db, policy.id)
    checks = revision.checks if revision is not None else []
    return MonitoringPolicyOut(
        id=policy.id,
        name=policy.name,
        scope=policy.scope,
        scope_id=policy.scope_id,
        enabled=policy.enabled,
        created_at=policy.created_at,
        current_version=revision.version if revision is not None else 0,
        check_count=len(checks or []),
    )


async def _policy_detail(
    db: AsyncSession, policy: MonitoringPolicy
) -> MonitoringPolicyDetailOut:
    revisions = await _policy_revisions(db, policy.id)
    current = revisions[0] if revisions else None
    summary = await _policy_out(db, policy)
    return MonitoringPolicyDetailOut(
        **summary.model_dump(),
        checks=current.checks if current is not None else [],
        revisions=[
            MonitoringPolicyRevisionOut.model_validate(revision)
            for revision in revisions
        ],
    )


async def _navigation_client(
    db: AsyncSession, client: Client, site_counts: dict[str, int] | None = None
) -> NavigationClientOut:
    if site_counts is None:
        site_counts = dict(
            (
                await db.execute(
                    select(Agent.site_id, func.count(Agent.id))
                    .where(Agent.site_id.in_([site.id for site in client.sites]))
                    .group_by(Agent.site_id)
                )
            ).all()
        ) if client.sites else {}
    return NavigationClientOut(
        id=client.id,
        name=client.name,
        sites=[
            NavigationSiteOut(
                id=site.id,
                client_id=site.client_id,
                name=site.name,
                endpoint_count=site_counts.get(site.id, 0),
            )
            for site in client.sites
        ],
    )


# --------------------------------------------------------------------------- #
# Clients & sites
# --------------------------------------------------------------------------- #
@router.post("/clients", response_model=ClientOut, status_code=status.HTTP_201_CREATED)
async def create_client(
    body: ClientCreate,
    request: Request,
    operator: Operator = Depends(require_role(OperatorRole.operator)),
    db: AsyncSession = Depends(get_db),
):
    duplicate = await db.scalar(
        select(Client.id).where(
            func.lower(func.trim(Client.name)) == body.name.casefold()
        )
    )
    if duplicate is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={"code": "client_name_exists"},
        )
    client = Client(name=body.name)
    db.add(client)
    try:
        await db.flush()
    except IntegrityError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={"code": "client_name_exists"},
        ) from exc
    # The creator becomes the new tenant's admin (issue #66). Without this an
    # operator could create a client under default-deny and then be unable to
    # see or provision it. A platform admin already crosses every tenant, so it
    # needs no membership row. Memberships are read per-request, so the grant is
    # effective immediately for this same token — no generation bump needed.
    if not operator.is_platform_admin:
        db.add(
            OperatorClientMembership(
                operator_id=operator.id,
                client_id=client.id,
                role=ClientRole.client_admin,
                granted_by=operator.email,
                reason="client creator",
            )
        )
    await audit.record(
        db,
        action="client.created",
        actor=operator.email,
        actor_user_id=operator.id,
        organization_id=client.id,
        source_ip=client_ip(request),
        user_agent=request.headers.get("user-agent", "")[:500] or None,
        detail={"client_id": client.id, "name": client.name},
    )
    return client


@router.get("/clients", response_model=list[ClientOut])
async def list_clients(
    operator: Operator = Depends(require_role(OperatorRole.readonly)),
    db: AsyncSession = Depends(get_db),
):
    # Default-deny tenant boundary: a non-platform-admin sees only clients it
    # holds a membership for. The filter is the always-true clause for a
    # platform admin.
    result = await db.execute(
        select(Client)
        .where(client_id_filter(operator, Client.id))
        .order_by(Client.created_at)
    )
    return list(result.scalars().all())


@router.get("/clients/navigation", response_model=NavigationClientListOut)
async def list_client_navigation(
    operator: Operator = Depends(require_role(OperatorRole.readonly)),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(Client)
        .where(client_id_filter(operator, Client.id))
        .options(selectinload(Client.sites))
        .order_by(Client.created_at, Client.id)
        .limit(MAX_NAVIGATION_CLIENTS + 1)
    )
    clients = list(result.scalars().unique().all())
    truncated = len(clients) > MAX_NAVIGATION_CLIENTS
    visible_clients = clients[:MAX_NAVIGATION_CLIENTS]
    site_ids = [site.id for client in visible_clients for site in client.sites]
    site_counts = dict(
        (
            await db.execute(
                select(Agent.site_id, func.count(Agent.id))
                .where(Agent.site_id.in_(site_ids))
                .group_by(Agent.site_id)
            )
        ).all()
    ) if site_ids else {}
    items = [
        await _navigation_client(db, client, site_counts) for client in visible_clients
    ]
    await audit.record(
        db,
        action="client_navigation.list_viewed",
        actor=operator.email,
        detail={"client_count": len(items), "truncated": truncated},
    )
    return NavigationClientListOut(items=items, truncated=truncated)


@router.get("/clients/{client_id}", response_model=NavigationClientOut)
async def get_client_navigation(
    client_id: str,
    operator: Operator = Depends(require_role(OperatorRole.readonly)),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(Client).options(selectinload(Client.sites)).where(Client.id == client_id)
    )
    client = result.scalar_one_or_none()
    if client is None:
        raise HTTPException(status_code=404, detail="Client not found")
    # Cross-tenant client is indistinguishable from a missing one (404).
    await assert_client_visible(operator, client.id, db, detail="Client not found")
    await audit.record(
        db,
        action="client_navigation.client_viewed",
        actor=operator.email,
        detail={"client_id": client.id},
    )
    return await _navigation_client(db, client)


@router.post("/sites", response_model=SiteOut, status_code=status.HTTP_201_CREATED)
async def create_site(
    body: SiteCreate,
    request: Request,
    operator: Operator = Depends(require_role(OperatorRole.operator)),
    db: AsyncSession = Depends(get_db),
):
    if not await db.get(Client, body.client_id):
        raise HTTPException(status_code=404, detail="Client not found")
    # Provisioning under a client requires client_operator on that tenant; a
    # cross-tenant client id is a 404, not a 403.
    await assert_client_action(
        operator, body.client_id, db,
        minimum=ClientRole.client_operator, detail="Client not found",
    )
    duplicate = await db.scalar(
        select(Site.id).where(
            Site.client_id == body.client_id,
            func.lower(func.trim(Site.name)) == body.name.casefold(),
        )
    )
    if duplicate is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={"code": "site_name_exists"},
        )
    site = Site(client_id=body.client_id, name=body.name)
    db.add(site)
    try:
        await db.flush()
    except IntegrityError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={"code": "site_name_exists"},
        ) from exc
    await audit.record(
        db,
        action="site.created",
        actor=operator.email,
        actor_user_id=operator.id,
        organization_id=body.client_id,
        source_ip=client_ip(request),
        user_agent=request.headers.get("user-agent", "")[:500] or None,
        detail={
            "site_id": site.id,
            "client_id": site.client_id,
            "name": site.name,
        },
    )
    return site


@router.get("/sites/{site_id}", response_model=NavigationSiteOut)
async def get_site_navigation(
    site_id: str,
    operator: Operator = Depends(require_role(OperatorRole.readonly)),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(Site, func.count(Agent.id))
        .outerjoin(Agent, Agent.site_id == Site.id)
        .where(Site.id == site_id)
        .group_by(Site.id)
    )
    row = result.one_or_none()
    if row is None:
        raise HTTPException(status_code=404, detail="Site not found")
    site, endpoint_count = row
    await assert_client_visible(operator, site.client_id, db, detail="Site not found")
    await audit.record(
        db,
        action="client_navigation.site_viewed",
        actor=operator.email,
        detail={"site_id": site.id, "client_id": site.client_id},
    )
    return NavigationSiteOut(
        id=site.id,
        client_id=site.client_id,
        name=site.name,
        endpoint_count=endpoint_count,
    )


# --------------------------------------------------------------------------- #
# Enrollment tokens
# --------------------------------------------------------------------------- #
async def _enrollment_token_metadata(
    db: AsyncSession, token: EnrollmentToken
) -> EnrollmentTokenMetadataOut:
    site = await db.get(Site, token.site_id)
    if site is None:
        raise HTTPException(status_code=500, detail="Enrollment token assignment is invalid")
    organization = await db.get(Client, site.client_id)
    if organization is None:
        raise HTTPException(status_code=500, detail="Enrollment token assignment is invalid")
    assigned = await db.get(Operator, token.assigned_user_id) if token.assigned_user_id else None
    created_by = await db.get(Operator, token.created_by_id) if token.created_by_id else None
    revoked_by = await db.get(Operator, token.revoked_by_id) if token.revoked_by_id else None
    return EnrollmentTokenMetadataOut(
        id=token.id,
        site_id=site.id,
        organization_id=organization.id,
        organization_name=organization.name,
        site_name=site.name,
        masked_token=f"{token.token_prefix or 'nlenr'}••••••••",
        name=token.name,
        description=token.description,
        label=token.label,
        assigned_user_id=token.assigned_user_id,
        assigned_user_email=assigned.email if assigned else None,
        environment=token.environment,
        hostname_restriction=token.hostname_restriction,
        agent_name_restriction=token.agent_name_restriction,
        labels=list(token.labels or []),
        max_uses=token.max_uses,
        use_count=token.uses,
        expires_at=token.expires_at,
        created_at=token.created_at,
        created_by_id=token.created_by_id,
        created_by_email=created_by.email if created_by else None,
        last_used_at=token.last_used_at,
        revoked_at=token.revoked_at,
        revoked_by_id=token.revoked_by_id,
        revoked_by_email=revoked_by.email if revoked_by else None,
        status=token.status,
        notes=token.notes,
    )


def _sortable_time(value: datetime | None) -> float:
    if value is None:
        return float("-inf")
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.timestamp()


@router.post("/enrollment-tokens", response_model=EnrollmentTokenOut)
async def create_enrollment_token(
    body: EnrollmentTokenCreate,
    request: Request,
    operator: Operator = Depends(require_role(OperatorRole.operator)),
    db: AsyncSession = Depends(get_db),
):
    site = await db.get(Site, body.site_id)
    if site is None:
        raise HTTPException(status_code=404, detail="Site not found")
    # Minting enrollment credentials for a site is provisioning: requires
    # client_operator on the site's tenant (cross-tenant -> 404).
    await assert_client_action(
        operator, site.client_id, db,
        minimum=ClientRole.client_operator, detail="Site not found",
    )
    if body.assigned_user_id and not await db.get(Operator, body.assigned_user_id):
        raise HTTPException(status_code=404, detail="Assigned user not found")

    now = _now()
    expires_at = body.expires_at or (
        now + timedelta(hours=settings.enrollment_token_default_expiry_hours)
    )
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)
    if expires_at <= now:
        raise HTTPException(status_code=422, detail="Token expiration must be in the future")
    if expires_at > now + timedelta(days=settings.enrollment_token_max_expiry_days):
        raise HTTPException(
            status_code=422,
            detail=f"Token expiration cannot exceed {settings.enrollment_token_max_expiry_days} days",
        )
    if body.max_uses > settings.enrollment_token_max_uses:
        raise HTTPException(status_code=422, detail="Maximum uses exceeds deployment policy")

    plaintext = f"nlenr_{generate_token()}"
    etoken = EnrollmentToken(
        site_id=body.site_id,
        token_hash=hash_token(plaintext),
        token_prefix=plaintext[:12],
        name=body.name if body.name != "Enrollment token" or not body.label else body.label,
        description=body.description,
        label=body.label,
        assigned_user_id=body.assigned_user_id,
        environment=body.environment,
        hostname_restriction=body.hostname_restriction,
        agent_name_restriction=body.agent_name_restriction,
        labels=body.labels,
        max_uses=body.max_uses,
        expires_at=expires_at,
        created_by_id=operator.id,
        notes=body.notes,
    )
    db.add(etoken)
    await db.flush()

    await audit.record(
        db,
        action="enrollment_token.created",
        actor=operator.email,
        actor_user_id=operator.id,
        enrollment_token_id=etoken.id,
        organization_id=site.client_id,
        source_ip=client_ip(request),
        user_agent=request.headers.get("user-agent", "")[:500] or None,
        detail={
            "site_id": site.id,
            "name": etoken.name,
            "expires_at": expires_at.isoformat(),
            "max_uses": etoken.max_uses,
            "has_hostname_restriction": bool(etoken.hostname_restriction),
            "has_agent_name_restriction": bool(etoken.agent_name_restriction),
            "labels": etoken.labels,
        },
    )
    metrics.increment("enrollment_token_created_total")
    metadata = await _enrollment_token_metadata(db, etoken)
    return EnrollmentTokenOut(**metadata.model_dump(), token=plaintext)


# --------------------------------------------------------------------------- #
# Personalized agent installer downloads (issue #9)
# --------------------------------------------------------------------------- #
_INSTALLER_SIDECAR_NAME = "nodelink-enroll.token"


def _load_installer_artifact() -> tuple[bytes, str]:
    """Return the verified stock installer bytes and its SHA-256 (issue #9).

    Fails closed: the feature is disabled unless an artifact path is configured,
    a missing/unreadable file is unavailable, and a configured expected digest
    that does not match means a tampered stock installer is never distributed.
    """
    path = settings.installer_artifact_path
    if not path:
        raise HTTPException(
            status_code=503, detail={"code": "installer_downloads_disabled"}
        )
    try:
        data = Path(path).read_bytes()
    except OSError:
        raise HTTPException(
            status_code=503, detail={"code": "installer_artifact_unavailable"}
        )
    digest = hashlib.sha256(data).hexdigest()
    expected = settings.installer_artifact_sha256
    if expected and not hmac.compare_digest(digest, expected.lower()):
        raise HTTPException(
            status_code=503, detail={"code": "installer_artifact_integrity"}
        )
    return data, digest


def _build_installer_zip(installer: bytes, token: str, version: str) -> bytes:
    """Bundle the stock installer with a sidecar token file, in memory.

    The stock .exe is shipped byte-for-byte (never re-signed). The token rides
    only inside the archive as a sidecar the installer reads at run time, so it
    never appears in a URL, filename, header, or log.
    """
    buf = io.BytesIO()
    exe_name = f"NodeLinkAgentSetup-{version}.exe"
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(exe_name, installer)
        zf.writestr(_INSTALLER_SIDECAR_NAME, token + "\n")
    return buf.getvalue()


@router.post("/sites/{site_id}/installer-package")
async def create_installer_package(
    site_id: str,
    request: Request,
    operator: Operator = Depends(require_role(OperatorRole.operator)),
    db: AsyncSession = Depends(get_db),
):
    """Download a personalized, site-scoped agent installer (issue #9).

    Bundles the verified stock installer with a short-lived, single-use
    enrollment token so a technician can deploy without anyone typing a URL or
    token. The token is minted here, recorded (hashed) via the normal enrollment
    path, and never leaves the response body — it is not in the URL, filename,
    headers, or logs. Retry re-mints a fresh package; each token is single-use
    and expires quickly, and the existing enrollment path rejects an expired,
    revoked, or replayed token at enroll time. Authorization is site-scoped: an
    operator without access to the site cannot mint a package for it.
    """
    site = await db.get(Site, site_id)
    if site is None:
        raise HTTPException(status_code=404, detail="Site not found")
    # Site-scoped authorization: operator must hold client_operator on the
    # site's tenant. Cross-tenant site is indistinguishable from missing (404).
    await assert_client_action(
        operator, site.client_id, db,
        minimum=ClientRole.client_operator, detail="Site not found",
    )

    try:
        artifact, artifact_sha256 = _load_installer_artifact()
    except HTTPException as exc:
        # Record the fail-closed refusal (disabled/unavailable/tampered) so an
        # inability to ship a trusted artifact is itself audited evidence.
        await audit.record(
            db,
            action="installer_package.rejected",
            actor=operator.email,
            actor_user_id=operator.id,
            organization_id=site.client_id,
            source_ip=client_ip(request),
            user_agent=request.headers.get("user-agent", "")[:500] or None,
            detail={"site_id": site.id, "reason": exc.detail["code"]},
        )
        metrics.increment("installer_package_rejected_total")
        await db.commit()
        raise

    now = _now()
    expires_at = now + timedelta(seconds=settings.installer_token_ttl_seconds)
    plaintext = f"nlenr_{generate_token()}"
    etoken = EnrollmentToken(
        site_id=site.id,
        token_hash=hash_token(plaintext),
        token_prefix=plaintext[:12],
        name="Personalized installer",
        max_uses=1,
        expires_at=expires_at,
        created_by_id=operator.id,
    )
    db.add(etoken)
    await db.flush()

    download = InstallerDownload(
        site_id=site.id,
        enrollment_token_id=etoken.id,
        created_by_id=operator.id,
        created_by_email=operator.email,
        artifact_version=settings.installer_artifact_version,
        artifact_sha256=artifact_sha256,
        token_expires_at=expires_at,
    )
    db.add(download)
    await db.flush()

    await audit.record(
        db,
        action="installer_package.created",
        actor=operator.email,
        actor_user_id=operator.id,
        enrollment_token_id=etoken.id,
        organization_id=site.client_id,
        source_ip=client_ip(request),
        user_agent=request.headers.get("user-agent", "")[:500] or None,
        detail={
            "site_id": site.id,
            "download_id": download.id,
            "enrollment_token_id": etoken.id,
            "artifact_version": settings.installer_artifact_version,
            "artifact_sha256": artifact_sha256,
            "token_expires_at": expires_at.isoformat(),
        },
    )
    metrics.increment("installer_package_created_total")
    await db.commit()

    zip_bytes = _build_installer_zip(
        artifact, plaintext, settings.installer_artifact_version
    )
    # The site id is not a secret; the token lives only inside the archive.
    filename = f"NodeLinkAgentSetup-{settings.installer_artifact_version}-{site.id}.zip"
    return Response(
        content=zip_bytes,
        media_type="application/zip",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "Cache-Control": "no-store",
        },
    )


@router.get("/enrollment-tokens", response_model=EnrollmentTokenListOut)
async def list_enrollment_tokens(
    search: str | None = Query(default=None, max_length=100),
    token_status: EnrollmentTokenStatus | None = Query(default=None, alias="status"),
    organization_id: str | None = Query(default=None, max_length=36),
    site_id: str | None = Query(default=None, max_length=36),
    sort: str = Query(default="created_at", pattern="^(created_at|expires_at|name|status|use_count)$"),
    direction: str = Query(default="desc", pattern="^(asc|desc)$"),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    operator: Operator = Depends(require_role(OperatorRole.readonly)),
    db: AsyncSession = Depends(get_db),
):
    stmt = (
        select(EnrollmentToken)
        .join(Site)
        .join(Client)
        .where(client_id_filter(operator, Client.id))
    )
    if organization_id:
        stmt = stmt.where(Client.id == organization_id)
    if site_id:
        stmt = stmt.where(Site.id == site_id)
    if search:
        term = f"%{search.strip()}%"
        stmt = stmt.where(
            or_(
                EnrollmentToken.name.ilike(term),
                EnrollmentToken.description.ilike(term),
                EnrollmentToken.label.ilike(term),
            )
        )
    tokens = list((await db.execute(stmt)).scalars().all())
    if token_status:
        tokens = [token for token in tokens if token.status == token_status]
    key = {
        "created_at": lambda token: _sortable_time(token.created_at),
        "expires_at": lambda token: _sortable_time(token.expires_at),
        "name": lambda token: token.name.casefold(),
        "status": lambda token: token.status.value,
        "use_count": lambda token: token.uses,
    }[sort]
    tokens.sort(key=key, reverse=direction == "desc")
    total = len(tokens)
    page_tokens = tokens[(page - 1) * page_size : page * page_size]
    return EnrollmentTokenListOut(
        items=[await _enrollment_token_metadata(db, token) for token in page_tokens],
        page=page,
        page_size=page_size,
        total=total,
    )


@router.get("/enrollment-tokens/{token_id}", response_model=EnrollmentTokenMetadataOut)
async def get_enrollment_token(
    token_id: str,
    operator: Operator = Depends(require_role(OperatorRole.readonly)),
    db: AsyncSession = Depends(get_db),
):
    token = await db.get(EnrollmentToken, token_id)
    if token is None:
        raise HTTPException(status_code=404, detail="Enrollment token not found")
    site = await db.get(Site, token.site_id)
    await assert_client_visible(
        operator, site.client_id if site else None, db,
        detail="Enrollment token not found",
    )
    return await _enrollment_token_metadata(db, token)


@router.post("/enrollment-tokens/{token_id}/revoke", response_model=EnrollmentTokenMetadataOut)
async def revoke_enrollment_token(
    token_id: str,
    body: TrustStateChange,
    request: Request,
    operator: Operator = Depends(require_role(OperatorRole.operator)),
    db: AsyncSession = Depends(get_db),
):
    token = await db.get(EnrollmentToken, token_id)
    if token is None:
        raise HTTPException(status_code=404, detail="Enrollment token not found")
    revoke_site = await db.get(Site, token.site_id)
    await assert_client_action(
        operator, revoke_site.client_id if revoke_site else None, db,
        minimum=ClientRole.client_operator, detail="Enrollment token not found",
    )
    if not token.revoked:
        now = _now()
        token.revoked = True
        token.revoked_at = now
        token.revoked_by_id = operator.id
        site = await db.get(Site, token.site_id)
        await audit.record(
            db,
            action="enrollment_token.revoked",
            actor=operator.email,
            actor_user_id=operator.id,
            enrollment_token_id=token.id,
            organization_id=site.client_id if site else None,
            source_ip=client_ip(request),
            user_agent=request.headers.get("user-agent", "")[:500] or None,
            detail={"site_id": token.site_id, "reason": body.reason},
        )
        metrics.increment("enrollment_token_revoked_total")
    return await _enrollment_token_metadata(db, token)


# --------------------------------------------------------------------------- #
# Agents
# --------------------------------------------------------------------------- #
@router.get("/agents", response_model=list[AgentOut])
async def list_agents(
    operator: Operator = Depends(require_role(OperatorRole.readonly)),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(Agent)
        .where(agent_client_filter(operator))
        .order_by(Agent.enrolled_at)
    )
    return list(result.scalars().all())


@router.get("/endpoints", response_model=EndpointListOut)
async def list_endpoints(
    operator: Operator = Depends(require_role(OperatorRole.readonly)),
    client_id: str | None = Query(default=None, min_length=1, max_length=36),
    site_id: str | None = Query(default=None, min_length=1, max_length=36),
    status: AgentStatus | None = None,
    search: str | None = Query(default=None, min_length=1, max_length=100),
    sort: str = Query(default="last_seen", pattern="^(last_seen|hostname|status)$"),
    direction: str = Query(default="desc", pattern="^(asc|desc)$"),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    db: AsyncSession = Depends(get_db),
):
    latest_heartbeat_id = (
        select(Heartbeat.id)
        .where(Heartbeat.agent_id == Agent.id)
        .correlate(Agent)
        .order_by(Heartbeat.ts.desc(), Heartbeat.id.desc())
        .limit(1)
        .scalar_subquery()
    )
    filters = [
        Agent.trust_state != AgentTrustState.revoked,
        agent_client_filter(operator),
    ]

    if client_id:
        filters.append(Client.id == client_id)
    if site_id:
        filters.append(Site.id == site_id)
    if status:
        filters.append(Agent.status == status)
    if search:
        filters.append(Agent.hostname.ilike(f"%{search.strip()}%"))
    base = select(Agent).join(Site).join(Client).where(*filters)
    total = await db.scalar(select(func.count()).select_from(base.subquery())) or 0
    sort_column = {
        "hostname": Agent.hostname,
        "status": Agent.status,
        "last_seen": Agent.last_seen_at,
    }[sort]
    ordering = sort_column.asc() if direction == "asc" else sort_column.desc()
    result = await db.execute(
        select(Agent, Client, Site, Heartbeat)
        .join(Site, Agent.site_id == Site.id)
        .join(Client, Site.client_id == Client.id)
        .outerjoin(Heartbeat, Heartbeat.id == latest_heartbeat_id)
        .where(*filters)
        .order_by(ordering, Agent.id.asc())
        .offset((page - 1) * page_size)
        .limit(page_size)
    )
    items = [
        EndpointListItemOut(
            id=agent.id,
            hostname=agent.hostname,
            os=agent.os,
            os_version=agent.os_version,
            agent_version=agent.agent_version,
            status=agent.status,
            last_seen_at=agent.last_seen_at,
            client_id=client.id,
            client_name=client.name,
            site_id=site.id,
            site_name=site.name,
            cpu_percent=heartbeat.cpu_percent if heartbeat else None,
            mem_percent=heartbeat.mem_percent if heartbeat else None,
            disk_percent=heartbeat.disk_percent if heartbeat else None,
            logged_in_user=heartbeat.logged_in_user if heartbeat else None,
        )
        for agent, client, site, heartbeat in result.all()
    ]
    await audit.record(
        db,
        action="endpoint_list.viewed",
        actor=operator.email,
        detail={
            "client_id": client_id,
            "site_id": site_id,
            "status": status.value if status else None,
            "search": bool(search),
            "sort": sort,
            "direction": direction,
            "page": page,
            "page_size": page_size,
            "result_count": len(items),
        },
    )
    return EndpointListOut(items=items, page=page, page_size=page_size, total=total)


@router.get("/endpoints/{endpoint_id}", response_model=EndpointDetailOut)
async def get_endpoint_detail(
    endpoint_id: str,
    access: TenantAccess = Depends(tenant_access(OperatorRole.readonly)),
    history_hours: int = Query(default=24, ge=1, le=168),
    history_limit: int = Query(default=144, ge=10, le=500),
    db: AsyncSession = Depends(get_db),
):
    endpoint_result = await db.execute(
        select(Agent, Client, Site)
        .join(Site, Agent.site_id == Site.id)
        .join(Client, Site.client_id == Client.id)
        .where(Agent.id == endpoint_id)
    )
    endpoint_row = endpoint_result.one_or_none()
    if endpoint_row is None:
        raise HTTPException(status_code=404, detail="Endpoint not found")

    agent, client, site = endpoint_row
    await access.authorize_client(client.id, not_found="Endpoint not found")
    operator = access.operator
    latest_heartbeat = await db.scalar(
        select(Heartbeat)
        .where(Heartbeat.agent_id == agent.id)
        .order_by(Heartbeat.ts.desc(), Heartbeat.id.desc())
        .limit(1)
    )
    cutoff = _now() - timedelta(hours=history_hours)
    heartbeat_result = await db.execute(
        select(Heartbeat)
        .where(Heartbeat.agent_id == agent.id, Heartbeat.ts >= cutoff)
        .order_by(Heartbeat.ts.desc(), Heartbeat.id.desc())
        .limit(history_limit + 1)
    )
    descending_heartbeats = list(heartbeat_result.scalars().all())
    history_truncated = len(descending_heartbeats) > history_limit
    history = list(reversed(descending_heartbeats[:history_limit]))
    script_execution_allowed = authorize_command(
        operator, agent, CommandKind.powershell
    ).allowed

    def telemetry_sample(heartbeat: Heartbeat) -> EndpointTelemetrySampleOut:
        return EndpointTelemetrySampleOut(
            ts=heartbeat.ts,
            cpu_percent=heartbeat.cpu_percent,
            mem_percent=heartbeat.mem_percent,
            disk_percent=heartbeat.disk_percent,
            uptime_seconds=heartbeat.uptime_seconds,
            logged_in_user=heartbeat.logged_in_user,
        )

    stale_after_seconds = max(settings.heartbeat_interval_seconds * 3, 300)
    if latest_heartbeat is None:
        telemetry_freshness = "unavailable"
    else:
        latest_ts = latest_heartbeat.ts
        if latest_ts.tzinfo is None:
            latest_ts = latest_ts.replace(tzinfo=timezone.utc)
        telemetry_freshness = (
            "stale"
            if _now() - latest_ts > timedelta(seconds=stale_after_seconds)
            else "current"
        )

    await access.record(
        "endpoint_detail.viewed",
        agent_id=agent.id,
        detail={
            "history_hours": history_hours,
            "history_limit": history_limit,
            "history_count": len(history),
            "history_truncated": history_truncated,
            "script_execution_allowed": script_execution_allowed,
        },
    )
    return EndpointDetailOut(
        id=agent.id,
        hostname=agent.hostname,
        os=agent.os,
        os_version=agent.os_version,
        agent_version=agent.agent_version,
        command_envelope_versions=agent.command_envelope_versions,
        supported_capabilities=agent.supported_capabilities or [],
        status=agent.status,
        trust_state=agent.trust_state,
        last_seen_at=agent.last_seen_at,
        enrolled_at=agent.enrolled_at,
        client_id=client.id,
        client_name=client.name,
        site_id=site.id,
        site_name=site.name,
        script_execution_allowed=script_execution_allowed,
        current_telemetry=telemetry_sample(latest_heartbeat) if latest_heartbeat else None,
        telemetry=[telemetry_sample(heartbeat) for heartbeat in history],
        telemetry_freshness=telemetry_freshness,
        stale_after_seconds=stale_after_seconds,
        history_hours=history_hours,
        history_limit=history_limit,
        history_truncated=history_truncated,
    )


async def _wake_target(access: TenantAccess, endpoint_id: str) -> Agent:
    return await access.agent(endpoint_id, not_found="Endpoint not found")


def _wake_refusal(code: str, wake: WakeRequest | None = None) -> HTTPException:
    detail: dict = {"code": code}
    if wake is not None:
        detail["wake"] = WakeOut.model_validate(wake).model_dump(mode="json")
    return HTTPException(status_code=status.HTTP_409_CONFLICT, detail=detail)


@router.get("/endpoints/{endpoint_id}/wake", response_model=WakeStatusOut)
async def get_endpoint_wake(
    endpoint_id: str,
    access: TenantAccess = Depends(tenant_access(OperatorRole.readonly)),
    db: AsyncSession = Depends(get_db),
):
    """Whether Wake is possible now (with the refusal code if not) and the
    latest wake and its outcome (issue #369)."""
    target = await _wake_target(access, endpoint_id)
    now = wake_core.utcnow()
    assessment = await wake_core.assess(db, target, now)
    reason = assessment.reason
    if reason is None or reason == "wake_already_pending":
        # Role is checked after the endpoint rules, so a readonly viewer still
        # learns *why* a wake is impossible; it only hides "you could".
        operator = access.operator
        allowed = authorize_command(operator, target, CommandKind.wake_on_lan).allowed
        if allowed and not operator.is_platform_admin:
            membership = await tenant_scope.resolve_membership(operator, access.client_id, db)
            allowed = membership is not None and tenant_scope.client_role_permits(
                membership.role, ClientRole.client_operator
            )
        if not allowed and reason is None:
            reason = "wake_not_authorized"
    latest = await wake_core.latest_wake(db, target.id)
    await db.commit()
    return WakeStatusOut(
        available=reason is None,
        reason=reason,
        latest=WakeOut.model_validate(latest) if latest is not None else None,
    )


@router.post(
    "/endpoints/{endpoint_id}/wake",
    response_model=WakeOut,
    status_code=status.HTTP_201_CREATED,
)
async def wake_endpoint(
    endpoint_id: str,
    body: WakeCreate,
    request: Request,
    idempotency_key: str | None = Header(
        default=None,
        alias=idempotency.HEADER,
        description=(
            "Optional client retry key (issue #72). A retry with the same key "
            "and body replays the original response instead of a second wake."
        ),
    ),
    access: TenantAccess = Depends(
        tenant_access(OperatorRole.readonly, ClientRole.client_operator)
    ),
    db: AsyncSession = Depends(get_db),
):
    """Wake an offline endpoint via Wake-on-LAN from same-site wake proxies.

    Admission, in order: not visible -> 404; client role below
    ``client_operator`` or global role below ``operator`` -> 403; then the
    endpoint rules in :func:`app.core.wake.assess`, each with its own code. The
    chosen proxies each get one ordinary signed ``wake_on_lan`` command. No
    maintenance window or end-user consent applies: waking is not a power
    operation on the proxy and powers on a machine nobody is using.
    """
    operator = access.operator
    idem = idempotency.for_request(
        request, operator, idempotency_key, body.model_dump(mode="json")
    )
    replay = await idem.replay(db)
    if replay is not None:
        return replay
    target = await _wake_target(access, endpoint_id)
    decision = authorize_command(operator, target, CommandKind.wake_on_lan)
    if not decision.allowed:
        await audit.record(
            db,
            action="command.authorization_denied",
            actor=operator.email,
            agent_id=target.id,
            detail=decision_audit_detail(
                decision, operator=operator, agent=target, kind=CommandKind.wake_on_lan
            ),
        )
        await db.commit()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={"code": "wake_not_authorized"},
        )

    # Serialize wakes for one target: two concurrent clicks must not both see
    # "nothing pending" and fan out twice. The row lock holds until commit.
    await db.execute(select(Agent.id).where(Agent.id == target.id).with_for_update())
    now = wake_core.utcnow()
    assessment = await wake_core.assess(db, target, now)
    if assessment.reason is not None:
        # Commit any outcome assess() just settled before refusing.
        await db.commit()
        raise _wake_refusal(
            assessment.reason,
            assessment.pending if assessment.reason == "wake_already_pending" else None,
        )

    # Two-person authorization (issue #64), resolved against the target: the
    # policy is about which endpoints may be woken, not which ones broadcast.
    approval_request_id, emergency_override_id = await _apply_approval_policy(
        db,
        operator,
        target,
        CommandKind.wake_on_lan,
        {},
        body.approval_request_id,
        now,
        emergency_override_id=body.emergency_override_id,
    )
    if approval_request_id is not None:
        await _spend_approval(db, approval_request_id, now)
    if emergency_override_id is not None:
        await _spend_emergency_override(db, emergency_override_id, now)
    await idem.reserve(db)

    # A proxy only needs to fire once, promptly; an envelope that outlives
    # the no-response window would report on a wake already given up on.
    expires_at = now + timedelta(seconds=max(60, settings.wake_no_response_seconds))
    payload = {"mac_addresses": assessment.macs}
    proxies = []
    for proxy in assessment.proxies:
        cmd = await _queue_signed_command(
            db,
            operator=operator,
            agent=proxy,
            kind=CommandKind.wake_on_lan,
            payload=payload,
            envelope_version=select_command_envelope_version(
                proxy.command_envelope_versions or []
            ),
            now=now,
            expires_at=expires_at,
            approval_request_id=approval_request_id,
            emergency_override_id=emergency_override_id,
        )
        proxies.append(
            {"agent_id": proxy.id, "hostname": proxy.hostname, "command_id": cmd.id}
        )

    wake = WakeRequest(
        id=str(uuid.uuid4()),
        target_agent_id=target.id,
        requested_by_operator_id=operator.id,
        requested_by_email=operator.email,
        status=WakeStatus.pending.value,
        proxies=proxies,
        mac_count=len(assessment.macs),
        created_at=now,
    )
    db.add(wake)
    await db.flush()
    await access.record(
        "wake.requested",
        agent_id=target.id,
        detail={
            "wake_id": wake.id,
            "target_agent_id": target.id,
            "proxy_agent_ids": [item["agent_id"] for item in proxies],
            "command_ids": [item["command_id"] for item in proxies],
            "mac_count": wake.mac_count,
        },
    )
    if idem.enabled:
        await idem.complete(db, 201, WakeOut.model_validate(wake).model_dump_json())
    return wake


@router.get("/agents/{agent_id}", response_model=AgentOut)
async def get_agent(
    agent_id: str,
    access: TenantAccess = Depends(tenant_access(OperatorRole.readonly)),
):
    return await access.agent(agent_id)


# --------------------------------------------------------------------------- #
# Agent trust state
# --------------------------------------------------------------------------- #
def _trust_conflict(agent: Agent, wanted: str) -> HTTPException:
    return HTTPException(
        status_code=409,
        detail={
            "code": "agent_trust_state_conflict",
            "current": agent.trust_state.value,
            "requested": wanted,
        },
    )


async def _apply_trust_change(
    access: TenantAccess,
    agent: Agent,
    new_state: AgentTrustState,
    reason: str,
    action: str,
) -> Agent:
    previous = agent.trust_state
    agent.trust_state = new_state
    agent.trust_state_reason = reason
    agent.trust_state_changed_at = _now()
    agent.trust_state_changed_by = access.operator.email
    await access.record(
        action,
        {
            "previous_trust_state": previous.value,
            "trust_state": new_state.value,
            "reason": reason,
        },
        agent_id=agent.id,
    )
    return agent


@router.post("/agents/{agent_id}/quarantine", response_model=AgentOut)
async def quarantine_agent(
    agent_id: str,
    body: TrustStateChange,
    access: TenantAccess = Depends(
        tenant_access(OperatorRole.operator, ClientRole.client_operator)
    ),
):
    """Suspend trust in an agent without destroying its identity.

    A quarantined agent still authenticates and checks in (so the operator can
    see it is alive), but receives no commands, may not submit results, and has
    no telemetry or inventory recorded. Reversible via restore.
    """
    agent = await access.agent(agent_id)
    if agent.trust_state != AgentTrustState.active:
        raise _trust_conflict(agent, AgentTrustState.quarantined.value)
    return await _apply_trust_change(
        access, agent, AgentTrustState.quarantined, body.reason, "agent.quarantined"
    )


@router.post("/agents/{agent_id}/restore", response_model=AgentOut)
async def restore_agent(
    agent_id: str,
    body: TrustStateChange,
    access: TenantAccess = Depends(
        tenant_access(OperatorRole.operator, ClientRole.client_operator)
    ),
):
    """Return a quarantined agent to active. Revoked agents cannot be restored —
    revocation is terminal and the endpoint must re-enroll as a new identity."""
    agent = await access.agent(agent_id)
    if agent.trust_state != AgentTrustState.quarantined:
        raise _trust_conflict(agent, AgentTrustState.active.value)
    return await _apply_trust_change(
        access, agent, AgentTrustState.active, body.reason, "agent.restored"
    )


@router.post("/agents/{agent_id}/revoke", response_model=AgentOut)
async def revoke_agent(
    agent_id: str,
    body: TrustStateChange,
    access: TenantAccess = Depends(
        tenant_access(OperatorRole.admin, ClientRole.client_admin)
    ),
    db: AsyncSession = Depends(get_db),
):
    """Permanently revoke an agent's credentials (admin only — irreversible).

    The agent's bearer token stops authenticating entirely, and any still-queued
    or dispatched-but-unreported commands are expired so nothing issued under
    the old trust can be delivered or complete later.
    """
    agent = await access.agent(agent_id)
    if agent.trust_state == AgentTrustState.revoked:
        raise _trust_conflict(agent, AgentTrustState.revoked.value)

    result = await db.execute(
        select(Command).where(
            Command.agent_id == agent.id,
            Command.status.in_(
                [
                    CommandStatus.queued,
                    CommandStatus.dispatched,
                    CommandStatus.running,
                    CommandStatus.result_pending,
                ]
            ),
        )
    )
    expired_ids = []
    for cmd in result.scalars().all():
        cmd.status = CommandStatus.expired
        expired_ids.append(cmd.id)

    agent = await _apply_trust_change(
        access, agent, AgentTrustState.revoked, body.reason, "agent.revoked"
    )
    agent.revoked_at = _now()
    metrics.increment("agent_revoked_total")
    if expired_ids:
        await access.record(
            "agent.commands_expired_on_revoke",
            {"command_ids": sorted(expired_ids)},
            agent_id=agent.id,
        )
    return agent


# --------------------------------------------------------------------------- #
# Commands
# --------------------------------------------------------------------------- #
@router.get("/signing-keys")
async def list_signing_keys(db: AsyncSession = Depends(get_db)):
    """Expose redacted key lifecycle state for operator verification."""
    active_id, keys = load_keyring()
    return {
        "active_key_id": active_id,
        "keys": [
            {"key_id": key_id, "status": key.status, "active": key_id == active_id}
            for key_id, key in sorted(keys.items())
        ],
    }


async def _enforce_community_trust(
    db: AsyncSession,
    script_version: ScriptVersion,
    *,
    kind: CommandKind,
    agent: Agent,
    payload: dict,
    operator: Operator | None,
) -> None:
    """Refuse (and audit) a run whose community package is no longer trusted.

    Revocation of a publisher, key, or version takes effect on the next run,
    not just the next install (issue #74).
    """
    try:
        await community_trust.check_dispatch(
            db, script_version, kind=kind, agent_os=agent.os, payload=payload
        )
    except community_trust.CommunityRefusal as refusal:
        await audit.record(
            db,
            action="community.dispatch_refused",
            actor=operator.email if operator else "system",
            actor_user_id=operator.id if operator else None,
            agent_id=agent.id,
            detail={
                "source": "dispatch",
                "code": refusal.code,
                "kind": kind.value,
                "script_version_id": script_version.id,
                "package_version_id": script_version.community_package_version_id,
                "agent_id": agent.id,
            },
        )
        await db.commit()
        raise HTTPException(
            status_code=409, detail={"code": refusal.code}
        ) from refusal


async def _resolve_script_provenance(
    db: AsyncSession,
    script_version_id: str | None,
    value_set_id: str | None,
    *,
    kind: CommandKind | None = None,
    agent: Agent | None = None,
    payload: dict | None = None,
    operator: Operator | None = None,
) -> None:
    """Fail closed unless the optional script provenance is coherent (issue #50).

    A parameter value set must name the version it belongs to; a value set
    without a version, an unknown version/value set, or a value set that points
    at a different version are all rejected so a run can never claim a
    provenance that does not exist.
    """
    if value_set_id is not None and script_version_id is None:
        raise HTTPException(
            status_code=400,
            detail={"code": "script_parameter_value_set_requires_version"},
        )
    if script_version_id is not None:
        script_version = await db.get(ScriptVersion, script_version_id)
        if script_version is None:
            raise HTTPException(
                status_code=400, detail={"code": "script_version_not_found"}
            )
        if agent is not None:
            await _enforce_community_trust(
                db, script_version, kind=kind, agent=agent, payload=payload,
                operator=operator,
            )
    if value_set_id is not None:
        value_set = await db.get(ScriptParameterValueSet, value_set_id)
        if value_set is None:
            raise HTTPException(
                status_code=400,
                detail={"code": "script_parameter_value_set_not_found"},
            )
        if value_set.script_version_id != script_version_id:
            raise HTTPException(
                status_code=400,
                detail={"code": "script_parameter_value_set_mismatch"},
            )


async def _queue_signed_command(
    db: AsyncSession,
    *,
    operator: Operator,
    agent: Agent,
    kind: CommandKind,
    payload: dict,
    envelope_version: str,
    now: datetime,
    expires_at: datetime,
    script_version_id: str | None = None,
    script_parameter_value_set_id: str | None = None,
    approval_request_id: str | None = None,
    emergency_override_id: str | None = None,
) -> Command:
    """Create, sign and audit one queued command whose gates have all passed.

    Shared by the generic dispatcher and the wake endpoint (issue #369), so a
    wake proxy's command is the same signed, nonce'd, expiring envelope with
    the same ``command.dispatched`` audit as any other run.
    """
    key_id = active_signing_key().key_id if envelope_version == COMMAND_ENVELOPE_V3 else None
    cmd = Command(
        id=str(uuid.uuid4()),
        agent_id=agent.id,
        kind=kind,
        payload=payload,
        envelope_version=envelope_version,
        schema_version=COMMAND_SCHEMA_VERSION,
        issued_at=now,
        nonce=generate_token(24),
        signing_key_id=key_id,
        status=CommandStatus.queued,
        created_at=now,
        expires_at=expires_at,
        # Run provenance (issue #50): who dispatched and the script-library
        # origin, recorded on the run row itself.
        actor_email=operator.email,
        actor_operator_id=operator.id,
        script_version_id=script_version_id,
        script_parameter_value_set_id=script_parameter_value_set_id,
        # Execution binding (issue #64): the run carries the approval it spent.
        approval_request_id=approval_request_id,
        # Execution binding (issue #65): the run carries the override it spent.
        emergency_override_id=emergency_override_id,
    )
    db.add(cmd)
    await db.flush()  # persist before signing

    cmd.signature = sign_command(
        envelope_version=cmd.envelope_version,
        schema_version=cmd.schema_version,
        command_id=cmd.id,
        agent_id=agent.id,
        kind=kind.value,
        payload=payload,
        issued_at=format_command_time(cmd.issued_at),
        expires_at=format_command_time(cmd.expires_at),
        nonce=cmd.nonce,
        signing_key_id=cmd.signing_key_id,
    )
    envelope_sha256 = hashlib.sha256(
        canonical_command_bytes(
            cmd.envelope_version,
            cmd.schema_version,
            cmd.id,
            agent.id,
            kind.value,
            payload,
            format_command_time(cmd.issued_at),
            format_command_time(cmd.expires_at),
            cmd.nonce,
            cmd.signing_key_id,
        )
    ).hexdigest()

    dispatch_event = await audit.record(
        db,
        action="command.dispatched",
        actor=operator.email,
        agent_id=agent.id,
        detail={
            "command_id": cmd.id,
            "kind": kind.value,
            "payload_keys": sorted(payload),
            "envelope_version": cmd.envelope_version,
            "schema_version": cmd.schema_version,
            "issued_at": format_command_time(cmd.issued_at),
            "expires_at": format_command_time(cmd.expires_at),
            "nonce": cmd.nonce,
            "signing_key_id": cmd.signing_key_id,
            "envelope_sha256": envelope_sha256,
            "script_version_id": cmd.script_version_id,
            "script_parameter_value_set_id": cmd.script_parameter_value_set_id,
        },
    )
    # Link the run to its place in the audit hash chain, then flush so the
    # audit-event insert precedes the command update the FK depends on.
    cmd.dispatch_audit_event_id = dispatch_event.id
    await db.flush()
    return cmd


@router.post("/agents/{agent_id}/commands", response_model=CommandOut)
async def dispatch_command(
    agent_id: str,
    body: CommandCreate,
    request: Request,
    idempotency_key: str | None = Header(
        default=None,
        alias=idempotency.HEADER,
        description=(
            "Optional client retry key (issue #72). A retry with the same key "
            "and body replays the original response instead of queueing a "
            "second command."
        ),
    ),
    operator: Operator = Depends(require_role(OperatorRole.readonly)),
    db: AsyncSession = Depends(get_db),
):
    """Queue a command for an agent, signed so the agent can verify authenticity.

    The acting operator is recorded in the audit event, so the tamper-evident
    log answers not just *what* ran but *who* ordered it.
    """
    idem = idempotency.for_request(
        request, operator, idempotency_key, body.model_dump(mode="json")
    )
    replay = await idem.replay(db)
    if replay is not None:
        return replay
    agent = await db.get(Agent, agent_id)
    if agent is None:
        raise HTTPException(status_code=404, detail="Agent not found")
    # Outer tenant gate: the agent's client must be visible to this operator.
    # Command-*kind* authorization (role + arbitrary-script scope) is applied
    # separately below; this only decides reachability. A cross-tenant agent is
    # a 404 (anti-oracle) and the attempt is audited as an abuse signal.
    agent_client = await tenant_scope.agent_client_id(agent, db)
    if not await tenant_scope.is_client_visible(operator, agent_client, db):
        await audit.record(
            db,
            action="tenant.access_denied",
            actor=operator.email,
            actor_user_id=operator.id,
            agent_id=agent_id,
            detail={
                "operator_id": operator.id,
                "resource": "command",
                "resource_id": agent_id,
                "agent_id": agent_id,
                "client_id": agent_client,
            },
        )
        await db.commit()
        raise HTTPException(status_code=404, detail="Agent not found")
    if body.kind == CommandKind.agent_self_update:
        # An update must be attributable to a published, signed release and
        # countable by that release's canary halt rule. A hand-rolled update
        # dispatched here would satisfy neither, so it is refused outright and
        # the operator is pointed at the rollout API (issue #63). The rollback
        # kind stays dispatchable: recovery must work even for a halted release.
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={
                "code": "agent_self_update_requires_release",
                "hint": "POST /api/v1/agent-updates/releases/{release_id}/rollout",
            },
        )
    if body.kind == CommandKind.wake_on_lan:
        # A wake is addressed to the sleeping target and NodeLink chooses the
        # proxies, records the wake and settles its outcome (issue #369). A raw
        # wake_on_lan here would be an untracked broadcast for arbitrary MACs.
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={
                "code": "wake_on_lan_requires_wake_request",
                "hint": "POST /api/v1/endpoints/{endpoint_id}/wake",
            },
        )
    decision = authorize_command(operator, agent, body.kind)
    decision_detail = decision_audit_detail(
        decision,
        operator=operator,
        agent=agent,
        kind=body.kind,
    )
    if not decision.allowed:
        # HTTPException would normally roll the request transaction back. This
        # denial audit is the only mutation so commit it explicitly before the
        # fail-closed response; no command has been signed or queued.
        await audit.record(
            db,
            action="command.authorization_denied",
            actor=operator.email,
            agent_id=agent.id,
            detail=decision_detail,
        )
        await db.commit()
        raise HTTPException(
            status_code=403,
            detail={
                "code": (
                    "script_execution_not_authorized"
                    if body.kind in (CommandKind.powershell, CommandKind.shell)
                    else (
                        "power_operation_not_authorized"
                        if body.kind in {
                            CommandKind.reboot,
                            CommandKind.shutdown,
                            CommandKind.cancel_power_action,
                        }
                        else (
                            "event_log_query_not_authorized"
                            if body.kind == CommandKind.query_event_log
                            else (
                                "package_management_not_authorized"
                                if body.kind in {
                                    CommandKind.scan_packages,
                                    CommandKind.install_packages,
                                }
                                else (
                                    "software_deployment_not_authorized"
                                    if body.kind == CommandKind.deploy_software
                                    else (
                                        "service_process_not_authorized"
                                        if body.kind in {
                                            CommandKind.list_services,
                                            CommandKind.control_service,
                                            CommandKind.list_processes,
                                            CommandKind.terminate_process,
                                        }
                                        else (
                                            "agent_self_update_not_authorized"
                                            if body.kind in {
                                                CommandKind.agent_self_update,
                                                CommandKind.agent_update_rollback,
                                            }
                                            else (
                                                "privileged_remediation_not_authorized"
                                                if body.kind in _COMMAND_CAPABILITIES
                                                else "command_role_not_authorized"
                                            )
                                        )
                                    )
                                )
                            )
                        )
                    )
                )
            },
        )
    # Trust gate before capability negotiation: no new work may even be queued
    # for an agent the server no longer fully trusts.
    if agent.trust_state != AgentTrustState.active:
        raise HTTPException(
            status_code=409,
            detail={
                "code": "agent_not_trusted",
                "trust_state": agent.trust_state.value,
            },
        )
    # Admission control: cap the outstanding (non-terminal) work per agent so a
    # runaway operator or client cannot pile unbounded commands on one
    # endpoint. Terminal commands (succeeded/failed/expired) do not count.
    outstanding = (
        await db.execute(
            select(func.count())
            .select_from(Command)
            .where(
                Command.agent_id == agent_id,
                Command.status.in_(
                    [
                        CommandStatus.queued,
                        CommandStatus.dispatched,
                        CommandStatus.running,
                        CommandStatus.result_pending,
                    ]
                ),
            )
        )
    ).scalar_one()
    if outstanding >= settings.max_outstanding_commands_per_agent:
        raise HTTPException(
            status_code=429,
            detail={
                "code": "agent_command_queue_full",
                "outstanding": outstanding,
                "limit": settings.max_outstanding_commands_per_agent,
            },
        )
    envelope_version = select_command_envelope_version(
        agent.command_envelope_versions or []
    )
    if envelope_version is None:
        raise HTTPException(
            status_code=409,
            detail={
                "code": "agent_command_envelope_version_unsupported",
                "required": ACTIVE_COMMAND_ENVELOPE_VERSION,
                "agent_supported": agent.command_envelope_versions or [],
            },
        )

    required_capabilities = _COMMAND_CAPABILITIES.get(body.kind, ())
    missing_capabilities = sorted(
        set(required_capabilities) - set(agent.supported_capabilities or [])
    )
    if missing_capabilities:
        await audit.record(
            db,
            action="command.authorization_denied",
            actor=operator.email,
            agent_id=agent.id,
            detail={
                "operator_id": operator.id,
                "operator_role": operator.role.value,
                "kind": body.kind.value,
                "site_id": agent.site_id,
                "policy": "agent_capability",
                "reason": "required_capability_missing",
                "permission_scope": None,
                "permission_scope_id": None,
            },
        )
        await db.commit()
        raise HTTPException(
            status_code=409,
            detail={
                "code": "agent_capability_unsupported",
                "required": list(required_capabilities),
                "missing": missing_capabilities,
                "agent_supported": agent.supported_capabilities or [],
            },
        )

    await _resolve_script_provenance(
        db,
        body.script_version_id,
        body.script_parameter_value_set_id,
        kind=body.kind,
        agent=agent,
        payload=body.payload,
        operator=operator,
    )

    now = _now()
    # Two-person authorization (issue #64). Evaluated against the operator's
    # submitted payload, before any server-side transform rewrites it.
    approval_request_id, emergency_override_id = await _apply_approval_policy(
        db,
        operator,
        agent,
        body.kind,
        body.payload,
        body.approval_request_id,
        now,
        emergency_override_id=body.emergency_override_id,
    )
    power_window_end: datetime | None = None
    try:
        body.payload, power_window_end = await _apply_power_operation_policy(
            db, agent, body.kind, body.payload, now
        )
    except HTTPException as exc:
        detail = exc.detail if isinstance(exc.detail, dict) else {}
        await audit.record(
            db,
            action="command.authorization_denied",
            actor=operator.email,
            agent_id=agent.id,
            detail={
                **decision_detail,
                "policy": "power_operation",
                "reason": detail.get("code", "power_operation_policy_refused"),
            },
        )
        await db.commit()
        raise

    # Patch approval policy gate (issue #52): narrows install_all to the approved
    # subset or fails closed on a denied/deferred selection. Opt-in — a no-op when
    # no policy applies. Self-audits and commits its decision before any refusal.
    body.payload = await _apply_patch_approval_policy(db, agent, body.kind, body.payload, now)

    # Package provider gate (issue #55): opt-in chocolatey capability check plus
    # operator-visible gating evidence. A no-op for non-package kinds.
    body.payload = await _apply_package_install_policy(
        db, operator, agent, body.kind, body.payload
    )

    await audit.record(
        db,
        action="command.authorization_allowed",
        actor=operator.email,
        agent_id=agent.id,
        detail=decision_detail,
    )
    if body.kind == CommandKind.query_event_log:
        # Record what was queried (channel/tier/filters/bounds) so an auditor can
        # reconstruct the minimum-necessary scope of an event log read. Never the
        # results: v1 is metadata-only and the metadata still rides the audited,
        # admin-only command-detail view like every other typed result.
        await audit.record(
            db,
            action="event_log_query.dispatched",
            actor=operator.email,
            agent_id=agent.id,
            detail={
                "channel": body.payload["channel"],
                "tier": event_log_channel_tier(body.payload["channel"]),
                "time_window_seconds": body.payload["time_window_seconds"],
                "max_events": body.payload["max_events"],
                "provider_filter": "providers" in body.payload,
                "level_filter": "levels" in body.payload,
                "event_id_filter": "event_ids" in body.payload,
                "paginated": "cursor" in body.payload,
            },
        )
    if body.kind == CommandKind.deploy_software:
        # Record accountable deployment evidence: the artifact digest, installer
        # type, argument/timeout/reboot bounds, and whether a signer was pinned.
        # The source URL is prose, so only its SHA-256 rides the audit trail.
        reboot = body.payload.get("reboot") or {}
        await audit.record(
            db,
            action="software_deployment.dispatched",
            actor=operator.email,
            agent_id=agent.id,
            detail={
                "installer_type": body.payload["installer_type"],
                "sha256": body.payload["sha256"],
                "url_sha256": hashlib.sha256(body.payload["url"].encode("utf-8")).hexdigest(),
                "argument_count": len(body.payload.get("arguments", [])),
                "timeout_seconds": body.payload["timeout_seconds"],
                "signer_pinned": "signer_thumbprint" in body.payload,
                "success_code_override": "success_exit_codes" in body.payload,
                "reboot_policy": reboot.get("policy", "never"),
            },
        )
    elif body.kind == CommandKind.control_service:
        await audit.record(
            db,
            action="service_control.dispatched",
            actor=operator.email,
            agent_id=agent.id,
            detail={
                "action": body.payload["action"],
                "service": body.payload["name"],
                "reason": body.payload["reason"],
            },
        )
    elif body.kind == CommandKind.agent_update_rollback:
        # Restoring the previously retained agent build is a deliberate,
        # recorded decision. The reason is operator prose, so it is stored as a
        # digest by the audit policy rather than verbatim.
        await audit.record(
            db,
            action="agent_update.rollback_dispatched",
            actor=operator.email,
            agent_id=agent.id,
            detail={
                "reason": body.payload["reason"],
                "expected_current_version": body.payload.get(
                    "expected_current_version", ""
                ),
                "current_version": agent.agent_version or "",
            },
        )
    elif body.kind == CommandKind.terminate_process:
        await audit.record(
            db,
            action="process_terminate.dispatched",
            actor=operator.email,
            agent_id=agent.id,
            detail={
                "pid": body.payload["pid"],
                "expected_name_present": bool(body.payload.get("expected_name")),
                "reason": body.payload["reason"],
            },
        )
    if approval_request_id is not None:
        # Every other gate has passed; spend the approval in the same
        # transaction that creates the command it authorized.
        await _spend_approval(db, approval_request_id, now)
    if emergency_override_id is not None:
        await _spend_emergency_override(db, emergency_override_id, now)
    expires_at = now + timedelta(seconds=body.ttl_seconds)
    if power_window_end is not None:
        expires_at = min(expires_at, power_window_end)
    # Every gate has passed: claim the idempotency key in the same transaction
    # that creates the command, so a refusal or crash never strands it.
    await idem.reserve(db)
    cmd = await _queue_signed_command(
        db,
        operator=operator,
        agent=agent,
        kind=body.kind,
        payload=body.payload,
        envelope_version=envelope_version,
        now=now,
        expires_at=expires_at,
        script_version_id=body.script_version_id,
        script_parameter_value_set_id=body.script_parameter_value_set_id,
        approval_request_id=approval_request_id,
        emergency_override_id=emergency_override_id,
    )
    if idem.enabled:
        await idem.complete(db, 200, CommandOut.model_validate(cmd).model_dump_json())
    return cmd


def _effective_command_status(cmd: Command, now: datetime) -> CommandStatus:
    """Report queued/dispatched work past expires_at as expired.

    The stored row flips to expired at the next agent heartbeat sweep; until
    then the operator view must not present dead work as pending. The rare
    race where a dispatched command's result lands just after expiry keeps the
    agent-reported terminal status, which is the truthful record of what ran.
    """
    if cmd.status in (CommandStatus.queued, CommandStatus.dispatched):
        expires = cmd.expires_at
        if expires is not None:
            if expires.tzinfo is None:
                expires = expires.replace(tzinfo=timezone.utc)
            if expires < now:
                return CommandStatus.expired
    return cmd.status


@router.get("/agents/{agent_id}/commands", response_model=CommandHistoryOut)
async def list_commands(
    agent_id: str,
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=100),
    access: TenantAccess = Depends(tenant_access(OperatorRole.readonly)),
    db: AsyncSession = Depends(get_db),
):
    """Paginated command history for one endpoint, newest first."""
    await access.agent(agent_id)
    total = (
        await db.execute(
            select(func.count()).select_from(Command).where(Command.agent_id == agent_id)
        )
    ).scalar_one()
    outstanding = (
        await db.execute(
            select(func.count())
            .select_from(Command)
            .where(
                Command.agent_id == agent_id,
                Command.status.in_(
                    [
                        CommandStatus.queued,
                        CommandStatus.dispatched,
                        CommandStatus.running,
                        CommandStatus.result_pending,
                    ]
                ),
            )
        )
    ).scalar_one()
    result = await db.execute(
        select(Command)
        .where(Command.agent_id == agent_id)
        .order_by(Command.created_at.desc(), Command.id.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
    )
    now = _now()
    items = []
    for cmd in result.scalars().all():
        item = CommandHistoryItemOut.model_validate(cmd)
        item.status = _effective_command_status(cmd, now)
        items.append(item)
    return CommandHistoryOut(
        items=items,
        page=page,
        page_size=page_size,
        total=total,
        outstanding=outstanding,
        outstanding_limit=settings.max_outstanding_commands_per_agent,
    )


@router.get(
    "/agents/{agent_id}/commands/{command_id}", response_model=CommandDetailOut
)
async def get_command(
    agent_id: str,
    command_id: str,
    access: TenantAccess = Depends(tenant_access(OperatorRole.readonly)),
    db: AsyncSession = Depends(get_db),
):
    """One command's signed-envelope evidence and bounded result streams.

    Viewing is audited: the detail response includes captured stdout/stderr,
    which can contain sensitive endpoint data, so the record must show who
    read it.
    """
    await access.agent(agent_id, not_found="Command not found")
    operator = access.operator
    cmd = (
        await db.execute(
            select(Command).where(
                Command.id == command_id, Command.agent_id == agent_id
            )
        )
    ).scalar_one_or_none()
    if cmd is None:
        raise HTTPException(status_code=404, detail="Command not found")
    # scan_packages is capability-gated for dispatch but its captured output is a
    # non-sensitive summary and its dispatch is operator-level, so its detail view
    # follows the same operator/readonly visibility as scan_updates rather than the
    # admin-only rule for privileged typed operations.
    if (
        cmd.kind in _COMMAND_CAPABILITIES
        and cmd.kind != CommandKind.scan_packages
        and operator.role != OperatorRole.admin
    ):
        await access.record(
            "command_detail.access_denied",
            {
                "command_id": cmd.id,
                "kind": cmd.kind.value,
                "operator_role": operator.role.value,
                "reason": "administrator_role_required",
            },
            agent_id=agent_id,
        )
        await db.commit()
        raise HTTPException(
            status_code=403,
            detail={"code": "privileged_command_detail_not_authorized"},
        )
    detail = CommandDetailOut.model_validate(cmd)
    detail.status = _effective_command_status(cmd, _now())
    await access.record(
        "command_detail.viewed",
        {"command_id": cmd.id, "status": detail.status.value},
        agent_id=agent_id,
    )
    return detail


@router.get("/task-runs", response_model=TaskRunHistoryOut)
async def list_task_runs(
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=100),
    agent_id: str | None = Query(None),
    status: CommandStatus | None = Query(None),
    kind: CommandKind | None = Query(None),
    actor_operator_id: str | None = Query(None),
    script_version_id: str | None = Query(None),
    created_from: datetime | None = Query(None, alias="from"),
    created_to: datetime | None = Query(None, alias="to"),
    operator: Operator = Depends(require_role(OperatorRole.readonly)),
    db: AsyncSession = Depends(get_db),
):
    """Complete cross-endpoint task-run history, newest first (issue #50).

    Unlike the per-endpoint history this spans every agent and carries the run
    provenance (actor, script-library origin, audit link, lineage) plus the
    endpoint hostname. It is a metadata view only — captured output stays behind
    the audited command-detail read — so, like the per-endpoint list, the read
    itself is not audited.

    ``status`` filters on the stored value; a queued/dispatched row past its
    expiry still reports as expired in the response via
    :func:`_effective_command_status`, matching what operators see elsewhere.
    """
    # Tenant boundary: only task runs on agents in the operator's clients.
    # Expressed against Command.agent_id so the count query (no Agent join)
    # stays correct; the always-true clause for a platform admin is a no-op.
    filters = [
        Command.agent_id.in_(select(Agent.id).where(agent_client_filter(operator)))
    ]
    if agent_id is not None:
        filters.append(Command.agent_id == agent_id)
    if status is not None:
        filters.append(Command.status == status)
    if kind is not None:
        filters.append(Command.kind == kind)
    if actor_operator_id is not None:
        filters.append(Command.actor_operator_id == actor_operator_id)
    if script_version_id is not None:
        filters.append(Command.script_version_id == script_version_id)
    if created_from is not None:
        filters.append(Command.created_at >= created_from)
    if created_to is not None:
        filters.append(Command.created_at <= created_to)

    total = (
        await db.execute(select(func.count()).select_from(Command).where(*filters))
    ).scalar_one()
    result = await db.execute(
        select(Command, Agent.hostname)
        .join(Agent, Command.agent_id == Agent.id)
        .where(*filters)
        .order_by(Command.created_at.desc(), Command.id.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
    )
    rows = result.all()
    # Script names are library-wide and readonly-visible already, so this needs
    # no tenant filter of its own; one query covers the whole page.
    scripts = await resolve_script_identities(db, (cmd.script_version_id for cmd, _ in rows))
    now = _now()
    items = []
    for cmd, hostname in rows:
        item = TaskRunItemOut.model_validate(cmd)
        item.status = _effective_command_status(cmd, now)
        item.hostname = hostname
        script = scripts.get(cmd.script_version_id)
        if script is not None:
            item.script_id = script.script_id
            item.script_name = script.script_name
            item.script_version = script.script_version
        items.append(item)
    return TaskRunHistoryOut(
        items=items, page=page, page_size=page_size, total=total
    )


# --------------------------------------------------------------------------- #
# Monitoring policies, windows, and result views (issue #41)
# --------------------------------------------------------------------------- #
@router.post(
    "/monitoring/policies",
    response_model=MonitoringPolicyDetailOut,
    status_code=status.HTTP_201_CREATED,
)
async def create_monitoring_policy(
    body: MonitoringPolicyCreate,
    request: Request,
    operator: Operator = Depends(require_role(OperatorRole.operator)),
    db: AsyncSession = Depends(get_db),
):
    await _require_monitoring_scope_target(db, operator, body.scope, body.scope_id)
    policy_count = (
        await db.execute(select(func.count()).select_from(MonitoringPolicy))
    ).scalar_one()
    if policy_count >= settings.monitoring_max_policies:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={"code": "monitoring_policy_limit_reached"},
        )
    _require_monitoring_check_bounds(body.checks)
    duplicate = await db.scalar(
        select(MonitoringPolicy.id).where(
            MonitoringPolicy.scope == body.scope,
            MonitoringPolicy.scope_id == body.scope_id,
            func.lower(func.trim(MonitoringPolicy.name)) == body.name.casefold(),
        )
    )
    if duplicate is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={"code": "monitoring_policy_name_exists"},
        )

    policy = MonitoringPolicy(
        name=body.name,
        scope=body.scope,
        scope_id=body.scope_id,
        enabled=body.enabled,
    )
    db.add(policy)
    # The unique name index fires on this insert, not on the revision below.
    # The pre-check above can miss a duplicate (a concurrent create, or a name
    # where Python casefold() and SQL lower() disagree), so guard it here.
    try:
        await db.flush()
    except IntegrityError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={"code": "monitoring_policy_name_exists"},
        ) from exc
    revision = MonitoringPolicyRevision(
        policy_id=policy.id,
        version=1,
        checks=[check.model_dump(mode="json") for check in body.checks],
        change_note=body.change_note,
        created_by=operator.email,
    )
    db.add(revision)
    await db.flush()
    await audit.record(
        db,
        action="monitoring_policy.created",
        actor=operator.email,
        actor_user_id=operator.id,
        source_ip=client_ip(request),
        user_agent=request.headers.get("user-agent", "")[:500] or None,
        detail={
            "policy_id": policy.id,
            "scope": policy.scope.value,
            "scope_id": policy.scope_id,
            "enabled": policy.enabled,
            "check_count": len(body.checks),
            "name": policy.name,
            "change_note": body.change_note or "",
        },
    )
    return await _policy_detail(db, policy)


@router.get("/monitoring/policies", response_model=list[MonitoringPolicyOut])
async def list_monitoring_policies(db: AsyncSession = Depends(get_db)):
    policies = list(
        (
            await db.execute(
                select(MonitoringPolicy).order_by(
                    MonitoringPolicy.scope,
                    MonitoringPolicy.name,
                    MonitoringPolicy.id,
                )
            )
        ).scalars().all()
    )
    return [await _policy_out(db, policy) for policy in policies]


@router.get(
    "/monitoring/policies/{policy_id}", response_model=MonitoringPolicyDetailOut
)
async def get_monitoring_policy(
    policy_id: str,
    operator: Operator = Depends(require_role(OperatorRole.readonly)),
    db: AsyncSession = Depends(get_db),
):
    policy = await db.get(MonitoringPolicy, policy_id)
    if policy is None:
        raise HTTPException(status_code=404, detail="Monitoring policy not found")
    detail = await _policy_detail(db, policy)
    await audit.record(
        db,
        action="monitoring_policy.viewed",
        actor=operator.email,
        detail={
            "policy_id": policy.id,
            "version": detail.current_version,
            "check_count": detail.check_count,
            "revision_count": len(detail.revisions),
        },
    )
    return detail


@router.put(
    "/monitoring/policies/{policy_id}", response_model=MonitoringPolicyDetailOut
)
async def revise_monitoring_policy(
    policy_id: str,
    body: MonitoringPolicyUpdate,
    request: Request,
    operator: Operator = Depends(require_role(OperatorRole.operator)),
    db: AsyncSession = Depends(get_db),
):
    policy = await db.get(MonitoringPolicy, policy_id)
    if policy is None:
        raise HTTPException(status_code=404, detail="Monitoring policy not found")
    _require_monitoring_check_bounds(body.checks)
    latest_version = await db.scalar(
        select(func.max(MonitoringPolicyRevision.version)).where(
            MonitoringPolicyRevision.policy_id == policy.id
        )
    )
    revision = MonitoringPolicyRevision(
        policy_id=policy.id,
        version=(latest_version or 0) + 1,
        checks=[check.model_dump(mode="json") for check in body.checks],
        change_note=body.change_note,
        created_by=operator.email,
    )
    if body.enabled is not None:
        policy.enabled = body.enabled
    db.add(revision)
    try:
        await db.flush()
    except IntegrityError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={"code": "monitoring_policy_revision_conflict"},
        ) from exc
    active_check_keys = (
        {check.key for check in body.checks if check.enabled}
        if policy.enabled
        else set()
    )
    await monitoring_core.resolve_policy_alerts(
        db,
        policy.id,
        active_check_keys=active_check_keys,
        reason="policy_revised",
    )
    await audit.record(
        db,
        action="monitoring_policy.revised",
        actor=operator.email,
        actor_user_id=operator.id,
        source_ip=client_ip(request),
        user_agent=request.headers.get("user-agent", "")[:500] or None,
        detail={
            "policy_id": policy.id,
            "version": revision.version,
            "enabled": policy.enabled,
            "check_count": len(body.checks),
            "change_note": body.change_note or "",
        },
    )
    return await _policy_detail(db, policy)


@router.delete("/monitoring/policies/{policy_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_monitoring_policy(
    policy_id: str,
    request: Request,
    operator: Operator = Depends(require_role(OperatorRole.operator)),
    db: AsyncSession = Depends(get_db),
):
    policy = await db.get(MonitoringPolicy, policy_id)
    if policy is None:
        raise HTTPException(status_code=404, detail="Monitoring policy not found")
    await monitoring_core.resolve_policy_alerts(
        db, policy.id, reason="policy_deleted"
    )
    await audit.record(
        db,
        action="monitoring_policy.deleted",
        actor=operator.email,
        actor_user_id=operator.id,
        source_ip=client_ip(request),
        user_agent=request.headers.get("user-agent", "")[:500] or None,
        detail={
            "policy_id": policy.id,
            "scope": policy.scope.value,
            "scope_id": policy.scope_id,
            "name": policy.name,
        },
    )
    await db.delete(policy)
    return None


@router.get(
    "/monitoring/policies/{policy_id}/revisions",
    response_model=list[MonitoringPolicyRevisionOut],
)
async def list_monitoring_policy_revisions(
    policy_id: str, db: AsyncSession = Depends(get_db)
):
    if await db.get(MonitoringPolicy, policy_id) is None:
        raise HTTPException(status_code=404, detail="Monitoring policy not found")
    return [
        MonitoringPolicyRevisionOut.model_validate(revision)
        for revision in await _policy_revisions(db, policy_id)
    ]


@router.get(
    "/agents/{agent_id}/monitoring/effective-policy",
    response_model=EffectivePolicyOut,
)
async def get_agent_effective_monitoring_policy(
    agent_id: str,
    access: TenantAccess = Depends(tenant_access(OperatorRole.readonly)),
    db: AsyncSession = Depends(get_db),
):
    agent = await access.agent(agent_id)
    checks = await monitoring_core.resolve_effective_policy(db, agent)
    return EffectivePolicyOut(
        agent_id=agent.id,
        checks=[
            EffectiveCheckOut(
                definition=item.definition,
                source_scope=item.source_scope,
                source_policy_id=item.source_policy_id,
                source_revision_id=item.source_revision_id,
                source_policy_name=item.source_policy_name,
            )
            for item in checks
        ],
    )


@router.post(
    "/monitoring/maintenance-windows",
    response_model=MaintenanceWindowOut,
    status_code=status.HTTP_201_CREATED,
)
async def create_maintenance_window(
    body: MaintenanceWindowCreate,
    request: Request,
    operator: Operator = Depends(require_role(OperatorRole.operator)),
    db: AsyncSession = Depends(get_db),
):
    await _require_monitoring_scope_target(db, operator, body.scope, body.scope_id)
    window_count = (
        await db.execute(select(func.count()).select_from(MaintenanceWindow))
    ).scalar_one()
    if window_count >= settings.monitoring_max_maintenance_windows:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={"code": "maintenance_window_limit_reached"},
        )
    window = MaintenanceWindow(
        name=body.name,
        scope=body.scope,
        scope_id=body.scope_id,
        starts_at=body.starts_at,
        ends_at=body.ends_at,
        timezone=body.timezone,
        recurrence=body.recurrence.model_dump(mode="json") if body.recurrence else None,
        created_by=operator.email,
    )
    db.add(window)
    await db.flush()
    await audit.record(
        db,
        action="maintenance_window.created",
        actor=operator.email,
        actor_user_id=operator.id,
        source_ip=client_ip(request),
        user_agent=request.headers.get("user-agent", "")[:500] or None,
        detail={
            "maintenance_window_id": window.id,
            "scope": window.scope.value,
            "scope_id": window.scope_id,
            "starts_at": window.starts_at.isoformat(),
            "ends_at": window.ends_at.isoformat(),
            "name": window.name,
        },
    )
    return window


@router.get(
    "/monitoring/maintenance-windows", response_model=list[MaintenanceWindowOut]
)
async def list_maintenance_windows(db: AsyncSession = Depends(get_db)):
    result = await db.execute(
        select(MaintenanceWindow).order_by(
            MaintenanceWindow.starts_at, MaintenanceWindow.id
        )
    )
    return list(result.scalars().all())


@router.delete(
    "/monitoring/maintenance-windows/{window_id}",
    status_code=status.HTTP_204_NO_CONTENT,
)
async def delete_maintenance_window(
    window_id: str,
    request: Request,
    operator: Operator = Depends(require_role(OperatorRole.operator)),
    db: AsyncSession = Depends(get_db),
):
    window = await db.get(MaintenanceWindow, window_id)
    if window is None:
        raise HTTPException(status_code=404, detail="Maintenance window not found")
    await audit.record(
        db,
        action="maintenance_window.deleted",
        actor=operator.email,
        actor_user_id=operator.id,
        source_ip=client_ip(request),
        user_agent=request.headers.get("user-agent", "")[:500] or None,
        detail={
            "maintenance_window_id": window.id,
            "scope": window.scope.value,
            "scope_id": window.scope_id,
            "name": window.name,
        },
    )
    await db.delete(window)
    return None


# --------------------------------------------------------------------------- #
# Patch approval policies (issue #52)
# --------------------------------------------------------------------------- #
async def _patch_policy_revisions(
    db: AsyncSession, policy_id: str
) -> list[PatchApprovalPolicyRevision]:
    result = await db.execute(
        select(PatchApprovalPolicyRevision)
        .where(PatchApprovalPolicyRevision.policy_id == policy_id)
        .order_by(
            PatchApprovalPolicyRevision.version.desc(),
            PatchApprovalPolicyRevision.created_at.desc(),
        )
    )
    return list(result.scalars().all())


async def _patch_policy_out(
    db: AsyncSession, policy: PatchApprovalPolicy
) -> PatchApprovalPolicyOut:
    revision = await patch_core.current_revision(db, policy.id)
    return PatchApprovalPolicyOut(
        id=policy.id,
        name=policy.name,
        scope=policy.scope,
        scope_id=policy.scope_id,
        enabled=policy.enabled,
        created_at=policy.created_at,
        current_version=revision.version if revision is not None else 0,
        rule_count=len(revision.rules or []) if revision is not None else 0,
        default_action=revision.default_action if revision is not None else "deny",
        require_maintenance_window=(
            revision.require_maintenance_window if revision is not None else False
        ),
        reboot_policy=revision.reboot_policy if revision is not None else "never",
        reboot_delay_seconds=revision.reboot_delay_seconds if revision is not None else 300,
        reboot_requires_no_user=revision.reboot_requires_no_user if revision is not None else True,
        max_install_attempts=revision.max_install_attempts if revision is not None else 2,
    )


async def _patch_policy_detail(
    db: AsyncSession, policy: PatchApprovalPolicy
) -> PatchApprovalPolicyDetailOut:
    revisions = await _patch_policy_revisions(db, policy.id)
    current = revisions[0] if revisions else None
    summary = await _patch_policy_out(db, policy)
    return PatchApprovalPolicyDetailOut(
        **summary.model_dump(),
        rules=current.rules if current is not None else [],
        revisions=[
            PatchApprovalPolicyRevisionOut.model_validate(revision)
            for revision in revisions
        ],
    )


@router.post(
    "/patch-approval/policies",
    response_model=PatchApprovalPolicyDetailOut,
    status_code=status.HTTP_201_CREATED,
)
async def create_patch_policy(
    body: PatchApprovalPolicyCreate,
    request: Request,
    operator: Operator = Depends(require_role(OperatorRole.operator)),
    db: AsyncSession = Depends(get_db),
):
    await _require_monitoring_scope_target(db, operator, body.scope, body.scope_id)
    duplicate = await db.scalar(
        select(PatchApprovalPolicy.id).where(
            PatchApprovalPolicy.scope == body.scope,
            PatchApprovalPolicy.scope_id == body.scope_id,
            func.lower(func.trim(PatchApprovalPolicy.name)) == body.name.casefold(),
        )
    )
    if duplicate is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={"code": "patch_approval_policy_name_exists"},
        )
    policy = PatchApprovalPolicy(
        name=body.name,
        scope=body.scope,
        scope_id=body.scope_id,
        enabled=body.enabled,
    )
    db.add(policy)
    # The unique name index fires on this insert, not on the revision below.
    # The pre-check above can miss a duplicate (a concurrent create, or a name
    # where Python casefold() and SQL lower() disagree), so guard it here.
    try:
        await db.flush()
    except IntegrityError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={"code": "patch_approval_policy_name_exists"},
        ) from exc
    revision = PatchApprovalPolicyRevision(
        policy_id=policy.id,
        version=1,
        rules=[rule.model_dump(mode="json") for rule in body.rules],
        default_action=body.default_action.value,
        require_maintenance_window=body.require_maintenance_window,
        reboot_policy=body.reboot_policy.value,
        reboot_delay_seconds=body.reboot_delay_seconds,
        reboot_requires_no_user=body.reboot_requires_no_user,
        max_install_attempts=body.max_install_attempts,
        change_note=body.change_note,
        created_by=operator.email,
    )
    db.add(revision)
    await db.flush()
    await audit.record(
        db,
        action="patch_approval_policy.created",
        actor=operator.email,
        actor_user_id=operator.id,
        source_ip=client_ip(request),
        user_agent=request.headers.get("user-agent", "")[:500] or None,
        detail={
            "policy_id": policy.id,
            "scope": policy.scope.value,
            "scope_id": policy.scope_id,
            "enabled": policy.enabled,
            "rule_count": len(body.rules),
            "name": policy.name,
            "change_note": body.change_note or "",
        },
    )
    return await _patch_policy_detail(db, policy)


@router.get("/patch-approval/policies", response_model=list[PatchApprovalPolicyOut])
async def list_patch_policies(db: AsyncSession = Depends(get_db)):
    policies = list(
        (
            await db.execute(
                select(PatchApprovalPolicy).order_by(
                    PatchApprovalPolicy.scope,
                    PatchApprovalPolicy.name,
                    PatchApprovalPolicy.id,
                )
            )
        ).scalars().all()
    )
    return [await _patch_policy_out(db, policy) for policy in policies]


@router.get(
    "/patch-approval/policies/{policy_id}",
    response_model=PatchApprovalPolicyDetailOut,
)
async def get_patch_policy(
    policy_id: str,
    operator: Operator = Depends(require_role(OperatorRole.readonly)),
    db: AsyncSession = Depends(get_db),
):
    policy = await db.get(PatchApprovalPolicy, policy_id)
    if policy is None:
        raise HTTPException(status_code=404, detail="Patch approval policy not found")
    return await _patch_policy_detail(db, policy)


@router.put(
    "/patch-approval/policies/{policy_id}",
    response_model=PatchApprovalPolicyDetailOut,
)
async def revise_patch_policy(
    policy_id: str,
    body: PatchApprovalPolicyUpdate,
    request: Request,
    operator: Operator = Depends(require_role(OperatorRole.operator)),
    db: AsyncSession = Depends(get_db),
):
    policy = await db.get(PatchApprovalPolicy, policy_id)
    if policy is None:
        raise HTTPException(status_code=404, detail="Patch approval policy not found")
    latest_version = await db.scalar(
        select(func.max(PatchApprovalPolicyRevision.version)).where(
            PatchApprovalPolicyRevision.policy_id == policy.id
        )
    )
    revision = PatchApprovalPolicyRevision(
        policy_id=policy.id,
        version=(latest_version or 0) + 1,
        rules=[rule.model_dump(mode="json") for rule in body.rules],
        default_action=body.default_action.value,
        require_maintenance_window=body.require_maintenance_window,
        reboot_policy=body.reboot_policy.value,
        reboot_delay_seconds=body.reboot_delay_seconds,
        reboot_requires_no_user=body.reboot_requires_no_user,
        max_install_attempts=body.max_install_attempts,
        change_note=body.change_note,
        created_by=operator.email,
    )
    if body.enabled is not None:
        policy.enabled = body.enabled
    db.add(revision)
    await db.flush()
    await audit.record(
        db,
        action="patch_approval_policy.revised",
        actor=operator.email,
        actor_user_id=operator.id,
        source_ip=client_ip(request),
        user_agent=request.headers.get("user-agent", "")[:500] or None,
        detail={
            "policy_id": policy.id,
            "version": revision.version,
            "enabled": policy.enabled,
            "rule_count": len(body.rules),
            "change_note": body.change_note or "",
        },
    )
    return await _patch_policy_detail(db, policy)


@router.delete(
    "/patch-approval/policies/{policy_id}",
    status_code=status.HTTP_204_NO_CONTENT,
)
async def delete_patch_policy(
    policy_id: str,
    request: Request,
    operator: Operator = Depends(require_role(OperatorRole.operator)),
    db: AsyncSession = Depends(get_db),
):
    policy = await db.get(PatchApprovalPolicy, policy_id)
    if policy is None:
        raise HTTPException(status_code=404, detail="Patch approval policy not found")
    await audit.record(
        db,
        action="patch_approval_policy.deleted",
        actor=operator.email,
        actor_user_id=operator.id,
        source_ip=client_ip(request),
        user_agent=request.headers.get("user-agent", "")[:500] or None,
        detail={
            "policy_id": policy.id,
            "scope": policy.scope.value,
            "scope_id": policy.scope_id,
            "name": policy.name,
        },
    )
    await db.delete(policy)
    return None


@router.get(
    "/agents/{agent_id}/patch-approval/effective",
    response_model=EffectivePatchPolicyOut,
)
async def get_agent_effective_patch_policy(
    agent_id: str,
    access: TenantAccess = Depends(tenant_access(OperatorRole.readonly)),
    db: AsyncSession = Depends(get_db),
):
    agent = await access.agent(agent_id)
    effective = await patch_core.resolve_effective_patch_policy(db, agent)
    missing = await patch_core.latest_missing_updates(db, agent_id)
    if effective is None:
        # Opt-in gating: with no policy, every missing update is installable.
        return EffectivePatchPolicyOut(
            policy_id=None,
            policy_name=None,
            scope=None,
            default_action=None,
            require_maintenance_window=False,
            decisions=[
                PatchUpdateDecisionOut(
                    kb_id=item.get("kb_id"),
                    update_id=item.get("update_id"),
                    title=item.get("title") or "",
                    classification=item.get("classification"),
                    severity=item.get("severity"),
                    decision="approve",
                    reason="no_policy",
                )
                for item in missing
            ],
        )
    rules = patch_core.parse_rules(effective.revision.rules)
    now = _now()
    decisions = []
    for item in missing:
        verdict = patch_core.evaluate_update(
            rules, effective.revision.default_action, item, now
        )
        decisions.append(
            PatchUpdateDecisionOut(
                kb_id=item.get("kb_id"),
                update_id=item.get("update_id"),
                title=item.get("title") or "",
                classification=item.get("classification"),
                severity=item.get("severity"),
                decision=verdict.decision,
                reason=verdict.reason,
                matched_rule_key=verdict.matched_rule_key,
            )
        )
    return EffectivePatchPolicyOut(
        policy_id=effective.policy.id,
        policy_name=effective.policy.name,
        scope=effective.policy.scope,
        default_action=effective.revision.default_action,
        require_maintenance_window=effective.revision.require_maintenance_window,
        decisions=decisions,
    )


async def _compliance_agents(
    db: AsyncSession,
    operator: Operator,
    client_id: str | None,
    site_id: str | None,
) -> tuple[list[Agent], bool]:
    filters = [
        Agent.trust_state != AgentTrustState.revoked,
        agent_client_filter(operator),
    ]
    if client_id:
        filters.append(Client.id == client_id)
    if site_id:
        filters.append(Site.id == site_id)
    cap = settings.patch_compliance_max_endpoints
    rows = (
        await db.execute(
            select(Agent)
            .join(Site, Agent.site_id == Site.id)
            .join(Client, Site.client_id == Client.id)
            .where(*filters)
            .order_by(Agent.id)
            .limit(cap + 1)
        )
    ).scalars().all()
    return list(rows[:cap]), len(rows) > cap


async def _compliance_rows(
    db: AsyncSession,
    agents: list[Agent],
    now: datetime,
) -> list[compliance_core.EndpointCompliance]:
    stale_after = timedelta(hours=settings.patch_compliance_stale_after_hours)
    return [
        await compliance_core.endpoint_compliance(
            db,
            agent,
            now,
            stale_after=stale_after,
        )
        for agent in agents
    ]


def _validate_compliance_state(value: str | None) -> None:
    if value is not None and value not in compliance_core.COMPLIANCE_STATES:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail={"code": "invalid_patch_compliance_state"},
        )


@router.get("/patch-compliance/summary", response_model=ComplianceSummaryOut)
async def get_patch_compliance_summary(
    request: Request,
    operator: Operator = Depends(require_role(OperatorRole.readonly)),
    client_id: str | None = Query(default=None, max_length=36),
    site_id: str | None = Query(default=None, max_length=36),
    db: AsyncSession = Depends(get_db),
):
    agents, truncated = await _compliance_agents(db, operator, client_id, site_id)
    rows = await _compliance_rows(db, agents, _now())
    summary = compliance_core.summarize(rows, truncated=truncated)
    await audit.record(
        db,
        action="patch_compliance.viewed",
        actor=operator.email,
        actor_user_id=operator.id,
        organization_id=client_id,
        source_ip=client_ip(request),
        user_agent=request.headers.get("user-agent", "")[:500] or None,
        detail={
            "client_id": client_id,
            "site_id": site_id,
            "state": None,
            "view": "summary",
            "result_count": len(rows),
        },
    )
    return ComplianceSummaryOut.model_validate(summary)


@router.get("/patch-compliance", response_model=ComplianceListOut)
async def list_patch_compliance(
    request: Request,
    operator: Operator = Depends(require_role(OperatorRole.readonly)),
    client_id: str | None = Query(default=None, max_length=36),
    site_id: str | None = Query(default=None, max_length=36),
    state: str | None = Query(default=None),
    search: str | None = Query(default=None, max_length=100),
    sort: str = Query(
        default="hostname",
        pattern="^(hostname|state|approved_missing|scanned_at)$",
    ),
    direction: str = Query(default="asc", pattern="^(asc|desc)$"),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    db: AsyncSession = Depends(get_db),
):
    _validate_compliance_state(state)
    agents, truncated = await _compliance_agents(db, operator, client_id, site_id)
    rows = await _compliance_rows(db, agents, _now())
    if state is not None:
        rows = [row for row in rows if row.state == state]
    if search:
        term = search.strip().casefold()
        rows = [row for row in rows if term in row.hostname.casefold()]

    rows.sort(key=lambda row: row.agent_id)
    sort_keys = {
        "hostname": lambda row: row.hostname.casefold(),
        "state": lambda row: row.state,
        "approved_missing": lambda row: row.approved_missing,
        "scanned_at": lambda row: (
            row.scanned_at is None,
            row.scanned_at or datetime.min.replace(tzinfo=timezone.utc),
        ),
    }
    rows.sort(key=sort_keys[sort], reverse=direction == "desc")
    total = len(rows)
    start = (page - 1) * page_size
    page_rows = rows[start : start + page_size]
    await audit.record(
        db,
        action="patch_compliance.viewed",
        actor=operator.email,
        actor_user_id=operator.id,
        organization_id=client_id,
        source_ip=client_ip(request),
        user_agent=request.headers.get("user-agent", "")[:500] or None,
        detail={
            "client_id": client_id,
            "site_id": site_id,
            "state": state,
            "view": "list",
            "result_count": len(page_rows),
        },
    )
    return ComplianceListOut(
        items=[ComplianceEndpointOut.model_validate(row) for row in page_rows],
        page=page,
        page_size=page_size,
        total=total,
        truncated=truncated,
    )


@router.get(
    "/agents/{agent_id}/patch-compliance",
    response_model=ComplianceEndpointDetailOut,
)
async def get_agent_patch_compliance(
    agent_id: str,
    access: TenantAccess = Depends(tenant_access(OperatorRole.readonly)),
    db: AsyncSession = Depends(get_db),
):
    agent = await access.agent(agent_id)
    now = _now()
    compliance = await compliance_core.endpoint_compliance(
        db,
        agent,
        now,
        stale_after=timedelta(hours=settings.patch_compliance_stale_after_hours),
    )
    missing = await patch_core.latest_missing_updates(db, agent.id)
    effective = await patch_core.resolve_effective_patch_policy(db, agent)
    rules = patch_core.parse_rules(effective.revision.rules) if effective else []
    decisions: list[ComplianceUpdateDecisionOut] = []
    for item in missing:
        verdict = (
            patch_core.evaluate_update(
                rules,
                effective.revision.default_action,
                item,
                now,
            )
            if effective
            else None
        )
        decisions.append(
            ComplianceUpdateDecisionOut(
                kb_id=item.get("kb_id"),
                update_id=item.get("update_id"),
                title=item.get("title") or "",
                classification=item.get("classification"),
                severity=item.get("severity"),
                decision=verdict.decision if verdict else "approve",
                reason=verdict.reason if verdict else "no_policy",
                matched_rule_key=verdict.matched_rule_key if verdict else None,
            )
        )
    return ComplianceEndpointDetailOut(
        **dataclasses.asdict(compliance),
        decisions=decisions,
    )


@router.get(
    "/agents/{agent_id}/patch-compliance/history",
    response_model=ComplianceHistoryOut,
)
async def get_agent_patch_compliance_history(
    agent_id: str,
    access: TenantAccess = Depends(tenant_access(OperatorRole.readonly)),
    limit: int = Query(
        default=settings.patch_compliance_history_limit,
        ge=1,
        le=200,
    ),
    db: AsyncSession = Depends(get_db),
):
    agent = await access.agent(agent_id)
    points = await compliance_core.endpoint_history(db, agent, _now(), limit)
    effective = await patch_core.resolve_effective_patch_policy(db, agent)
    return ComplianceHistoryOut(
        agent_id=agent.id,
        policy_id=effective.policy.id if effective else None,
        evaluated_against="current_policy",
        points=[ComplianceHistoryPointOut.model_validate(point) for point in points],
    )


@router.get("/patch-compliance/export", response_class=Response)
async def export_patch_compliance(
    request: Request,
    operator: Operator = Depends(require_role(OperatorRole.readonly)),
    format: str = Query(default="csv", pattern="^(csv|json)$"),
    client_id: str | None = Query(default=None, max_length=36),
    site_id: str | None = Query(default=None, max_length=36),
    state: str | None = Query(default=None),
    db: AsyncSession = Depends(get_db),
):
    _validate_compliance_state(state)
    agents, truncated = await _compliance_agents(db, operator, client_id, site_id)
    now = _now()
    rows = await _compliance_rows(db, agents, now)
    if state is not None:
        rows = [row for row in rows if row.state == state]

    if format == "csv":
        stream = io.StringIO(newline="")
        writer = csv.writer(stream)
        writer.writerow(
            [
                "client_id",
                "client_name",
                "site_id",
                "site_name",
                "endpoint_id",
                "hostname",
                "state",
                "policy_id",
                "scanned_at",
                "total_missing",
                "approved_missing",
                "deferred_missing",
                "denied_missing",
            ]
        )
        for row in rows:
            writer.writerow(
                [
                    row.client_id,
                    row.client_name,
                    row.site_id,
                    row.site_name,
                    row.agent_id,
                    row.hostname,
                    row.state,
                    row.policy_id or "",
                    row.scanned_at.isoformat() if row.scanned_at else "",
                    row.total_missing,
                    row.approved_missing,
                    row.deferred_missing,
                    row.denied_missing,
                ]
            )
        content = stream.getvalue().encode("utf-8")
        media_type = "text/csv"
    else:
        content = json.dumps(
            {
                "generated_at": now.isoformat(),
                "truncated": truncated,
                "rows": [dataclasses.asdict(row) for row in rows],
            },
            default=str,
        ).encode("utf-8")
        media_type = "application/json"

    await audit.record(
        db,
        action="patch_compliance.exported",
        actor=operator.email,
        actor_user_id=operator.id,
        organization_id=client_id,
        source_ip=client_ip(request),
        user_agent=request.headers.get("user-agent", "")[:500] or None,
        detail={
            "client_id": client_id,
            "site_id": site_id,
            "state": state,
            "format": format,
            "row_count": len(rows),
        },
    )
    extension = "csv" if format == "csv" else "json"
    filename = f"patch-compliance-{now:%Y%m%dT%H%M%SZ}.{extension}"
    return Response(
        content=content,
        media_type=media_type,
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "Cache-Control": "no-store",
        },
    )


@router.get(
    "/agents/{agent_id}/monitoring/results", response_model=CheckResultListOut
)
async def list_agent_monitoring_results(
    agent_id: str,
    check_key: str | None = Query(default=None, max_length=64),
    limit: int = Query(default=100, ge=1, le=500),
    access: TenantAccess = Depends(tenant_access(OperatorRole.readonly)),
    db: AsyncSession = Depends(get_db),
):
    await access.agent(agent_id)
    conditions = [CheckResult.agent_id == agent_id]
    if check_key is not None:
        conditions.append(CheckResult.check_key == check_key)
    rows = list(
        (
            await db.execute(
                select(CheckResult)
                .where(*conditions)
                .order_by(CheckResult.received_at.desc(), CheckResult.id.desc())
                .limit(limit)
            )
        ).scalars().all()
    )
    return CheckResultListOut(agent_id=agent_id, items=rows)


@router.get("/monitoring/alerts", response_model=AlertListOut)
async def list_monitoring_alerts(
    agent_id: str | None = Query(default=None, max_length=36),
    policy_id: str | None = Query(default=None, max_length=36),
    check_key: str | None = Query(default=None, max_length=64),
    state: AlertState | None = Query(default=None),
    result_status: CheckResultStatus | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    operator: Operator = Depends(require_role(OperatorRole.readonly)),
    db: AsyncSession = Depends(get_db),
):
    # Tenant boundary: only alerts on agents in the operator's clients.
    conditions = [
        Alert.agent_id.in_(select(Agent.id).where(agent_client_filter(operator)))
    ]
    if agent_id is not None:
        conditions.append(Alert.agent_id == agent_id)
    if policy_id is not None:
        conditions.append(Alert.policy_id == policy_id)
    if check_key is not None:
        conditions.append(Alert.check_key == check_key)
    if state is not None:
        conditions.append(Alert.state == state)
    if result_status is not None:
        conditions.append(Alert.last_result_status == result_status)
    rows = list(
        (
            await db.execute(
                select(Alert)
                .where(*conditions)
                .order_by(Alert.last_observed_at.desc(), Alert.id.desc())
                .limit(limit)
            )
        ).scalars().all()
    )
    return AlertListOut(items=rows)


async def _assert_alert_visible(
    operator: Operator,
    alert: Alert,
    db: AsyncSession,
    *,
    minimum: ClientRole | None = None,
) -> None:
    """Tenant gate for an alert via its agent. 404 if the agent's client is not
    visible (anti-oracle for a guessed alert id)."""
    agent = await db.get(Agent, alert.agent_id)
    if agent is None:
        raise HTTPException(status_code=404, detail="Monitoring alert not found")
    await assert_agent_visible(
        operator, agent, db, minimum=minimum, detail="Monitoring alert not found"
    )


async def _alert_detail(db: AsyncSession, alert: Alert) -> AlertDetailOut:
    observations = list(
        (
            await db.execute(
                select(AlertObservation)
                .where(AlertObservation.alert_id == alert.id)
                .order_by(
                    AlertObservation.evaluated_at.desc(),
                    AlertObservation.check_result_id.desc(),
                )
                .limit(100)
            )
        ).scalars().all()
    )
    events = list(
        (
            await db.execute(
                select(AlertEvent)
                .where(AlertEvent.alert_id == alert.id)
                .order_by(AlertEvent.created_at.desc(), AlertEvent.id.desc())
                .limit(200)
            )
        ).scalars().all()
    )
    last_result_detail = None
    reboot_cause = None
    revision = await db.get(MonitoringPolicyRevision, alert.policy_revision_id)
    checks = revision.checks if revision is not None else None
    is_reboot_alert = isinstance(checks, list) and any(
        isinstance(check, dict)
        and check.get("key") == alert.check_key
        and check.get("type") == CheckType.reboot_pending.value
        for check in checks
    )
    if is_reboot_alert and alert.last_result_id is not None:
        result = await db.scalar(
            select(CheckResult).where(
                CheckResult.id == alert.last_result_id,
                CheckResult.agent_id == alert.agent_id,
                CheckResult.check_key == alert.check_key,
            )
        )
        if result is not None:
            last_result_detail = (
                result.detail if isinstance(result.detail, dict) else None
            )
            snapshot = await db.scalar(
                select(AgentInventorySnapshot)
                .where(
                    AgentInventorySnapshot.agent_id == alert.agent_id,
                    AgentInventorySnapshot.section
                    == InventorySection.windows_updates.value,
                )
                .order_by(
                    AgentInventorySnapshot.received_at.desc(),
                    AgentInventorySnapshot.id.desc(),
                )
                .limit(1)
            )
            opened_at = alert.first_opened_at or alert.opened_at or alert.created_at
            if opened_at.tzinfo is None:
                opened_at = opened_at.replace(tzinfo=timezone.utc)
            reboot_cause = monitoring_core.derive_reboot_cause(
                snapshot,
                last_result_detail,
                opened_at - monitoring_core.REBOOT_CAUSE_LOOKBACK,
            )
    return AlertDetailOut.model_validate(
        {
            **AlertOut.model_validate(alert).model_dump(),
            "last_result_detail": last_result_detail,
            "reboot_cause": reboot_cause,
            "observations": observations,
            "events": events,
        }
    )


@router.get("/monitoring/alerts/{alert_id}", response_model=AlertDetailOut)
async def get_monitoring_alert(
    alert_id: str,
    operator: Operator = Depends(require_role(OperatorRole.readonly)),
    db: AsyncSession = Depends(get_db),
):
    alert = await db.get(Alert, alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="Monitoring alert not found")
    await _assert_alert_visible(operator, alert, db)
    return await _alert_detail(db, alert)


@router.get("/monitoring/alert-assignees", response_model=list[AlertAssigneeOut])
async def list_monitoring_alert_assignees(
    _operator: Operator = Depends(require_role(OperatorRole.operator)),
    db: AsyncSession = Depends(get_db),
):
    return list(
        (
            await db.execute(
                select(Operator)
                .where(Operator.disabled.is_(False))
                .order_by(Operator.email, Operator.id)
            )
        ).scalars().all()
    )


async def _assert_delivery_retry_visible(
    operator: Operator, alert_id: str, db: AsyncSession, *, detail: str
) -> None:
    """Tenant gate for retrying a notification delivery (issue #72).

    The delivery belongs to its alert's client. A delivery whose alert or
    agent is gone -- or that sits in another tenant -- is indistinguishable
    from one that does not exist.
    """
    alert = await db.get(Alert, alert_id)
    agent = await db.get(Agent, alert.agent_id) if alert is not None else None
    if agent is None:
        raise HTTPException(status_code=404, detail=detail)
    await assert_agent_visible(
        operator, agent, db, minimum=ClientRole.client_operator, detail=detail
    )


async def _lock_alert_action(
    db: AsyncSession,
    alert_id: str,
    *,
    request_id: str,
    expected_version: int,
) -> tuple[Alert, bool]:
    alert = await db.scalar(
        select(Alert).where(Alert.id == alert_id).with_for_update()
    )
    if alert is None:
        raise HTTPException(status_code=404, detail="Monitoring alert not found")
    prior = await db.scalar(
        select(AlertEvent).where(
            AlertEvent.alert_id == alert_id,
            AlertEvent.request_id == request_id,
        )
    )
    if prior is not None:
        return alert, True
    if alert.version != expected_version:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={
                "code": "alert_version_conflict",
                "current_version": alert.version,
            },
        )
    return alert, False


def _safe_alert_comment(comment: str | None) -> tuple[str | None, bool]:
    if comment is None:
        return None, False
    safe = scrub_text(comment)
    return safe, safe != comment


async def _operator_alert_event(
    db: AsyncSession,
    alert: Alert,
    event_type: AlertEventType,
    operator: Operator,
    *,
    request_id: str,
    from_state: AlertState | None,
    to_state: AlertState | None,
    comment: str | None,
    assigned_to: Operator | None = None,
) -> tuple[str | None, bool]:
    safe_comment, comment_redacted = _safe_alert_comment(comment)
    event = AlertEvent(
        id=str(uuid.uuid4()),
        alert_id=alert.id,
        generation=alert.generation,
        event_type=event_type,
        from_state=from_state,
        to_state=to_state,
        actor=operator.email,
        actor_user_id=operator.id,
        comment=safe_comment,
        comment_redacted=comment_redacted,
        assigned_to_operator_id=assigned_to.id if assigned_to else None,
        assigned_to_email=assigned_to.email if assigned_to else None,
        request_id=request_id,
    )
    db.add(event)
    email_notifications.enqueue_alert_event(db, alert, event)
    await webhook_notifications.enqueue_alert_event(db, alert, event)
    return safe_comment, comment_redacted


def _alert_audit_context(request: Request, operator: Operator) -> dict:
    return {
        "actor": operator.email,
        "actor_user_id": operator.id,
        "source_ip": client_ip(request),
        "user_agent": request.headers.get("user-agent", "")[:500] or None,
    }


@router.post(
    "/monitoring/alerts/{alert_id}/acknowledge", response_model=AlertDetailOut
)
async def acknowledge_monitoring_alert(
    alert_id: str,
    body: AlertAcknowledge,
    request: Request,
    operator: Operator = Depends(require_role(OperatorRole.operator)),
    db: AsyncSession = Depends(get_db),
):
    alert, replay = await _lock_alert_action(
        db, alert_id, request_id=body.request_id,
        expected_version=body.expected_version,
    )
    # Tenant gate before any state change or replay response: a cross-tenant
    # alert id is a 404, indistinguishable from a missing one.
    await _assert_alert_visible(
        operator, alert, db, minimum=ClientRole.client_operator
    )
    if replay:
        return await _alert_detail(db, alert)
    if alert.state != AlertState.open:
        raise HTTPException(
            status_code=409,
            detail={"code": "alert_acknowledge_invalid_state", "state": alert.state.value},
        )
    previous = alert.state
    alert.state = AlertState.acknowledged
    alert.acknowledged_at = _now()
    alert.acknowledged_by = operator.email
    alert.version += 1
    alert.updated_at = _now()
    safe_comment, redacted = await _operator_alert_event(
        db, alert, AlertEventType.acknowledged, operator,
        request_id=body.request_id, from_state=previous,
        to_state=alert.state, comment=body.comment,
    )
    await audit.record(
        db, action="monitoring_alert.acknowledged",
        agent_id=alert.agent_id, **_alert_audit_context(request, operator),
        detail={
            "alert_id": alert.id, "generation": alert.generation,
            "request_id": body.request_id, "from_state": previous.value,
            "to_state": alert.state.value, "comment": safe_comment or "",
            "comment_redacted": redacted,
        },
    )
    metrics.increment("monitoring_alert_acknowledged_total")
    await db.flush()
    return await _alert_detail(db, alert)


@router.post("/monitoring/alerts/{alert_id}/assign", response_model=AlertDetailOut)
async def assign_monitoring_alert(
    alert_id: str,
    body: AlertAssign,
    request: Request,
    operator: Operator = Depends(require_role(OperatorRole.operator)),
    db: AsyncSession = Depends(get_db),
):
    alert, replay = await _lock_alert_action(
        db, alert_id, request_id=body.request_id,
        expected_version=body.expected_version,
    )
    # Tenant gate before any state change or replay response: a cross-tenant
    # alert id is a 404, indistinguishable from a missing one.
    await _assert_alert_visible(
        operator, alert, db, minimum=ClientRole.client_operator
    )
    if replay:
        return await _alert_detail(db, alert)
    assignee = None
    if body.assigned_to_operator_id is not None:
        assignee = await db.get(Operator, body.assigned_to_operator_id)
        if assignee is None or assignee.disabled:
            raise HTTPException(
                status_code=422, detail={"code": "alert_assignee_unavailable"}
            )
    alert.assigned_to_operator_id = assignee.id if assignee else None
    alert.assigned_to_email = assignee.email if assignee else None
    alert.version += 1
    alert.updated_at = _now()
    safe_comment, redacted = await _operator_alert_event(
        db, alert, AlertEventType.assigned, operator,
        request_id=body.request_id, from_state=alert.state,
        to_state=alert.state, comment=body.comment, assigned_to=assignee,
    )
    await audit.record(
        db, action="monitoring_alert.assigned",
        agent_id=alert.agent_id, **_alert_audit_context(request, operator),
        detail={
            "alert_id": alert.id, "generation": alert.generation,
            "request_id": body.request_id,
            "assigned_to_operator_id": assignee.id if assignee else "",
            "assigned_to_email": assignee.email if assignee else "",
            "comment": safe_comment or "", "comment_redacted": redacted,
        },
    )
    metrics.increment("monitoring_alert_assigned_total")
    await db.flush()
    return await _alert_detail(db, alert)


@router.post("/monitoring/alerts/{alert_id}/comments", response_model=AlertDetailOut)
async def comment_on_monitoring_alert(
    alert_id: str,
    body: AlertComment,
    request: Request,
    operator: Operator = Depends(require_role(OperatorRole.operator)),
    db: AsyncSession = Depends(get_db),
):
    alert, replay = await _lock_alert_action(
        db, alert_id, request_id=body.request_id,
        expected_version=body.expected_version,
    )
    # Tenant gate before any state change or replay response: a cross-tenant
    # alert id is a 404, indistinguishable from a missing one.
    await _assert_alert_visible(
        operator, alert, db, minimum=ClientRole.client_operator
    )
    if replay:
        return await _alert_detail(db, alert)
    alert.version += 1
    alert.updated_at = _now()
    safe_comment, redacted = await _operator_alert_event(
        db, alert, AlertEventType.commented, operator,
        request_id=body.request_id, from_state=alert.state,
        to_state=alert.state, comment=body.comment,
    )
    await audit.record(
        db, action="monitoring_alert.commented",
        agent_id=alert.agent_id, **_alert_audit_context(request, operator),
        detail={
            "alert_id": alert.id, "generation": alert.generation,
            "request_id": body.request_id, "state": alert.state.value,
            "comment": safe_comment or "", "comment_redacted": redacted,
        },
    )
    metrics.increment("monitoring_alert_commented_total")
    await db.flush()
    return await _alert_detail(db, alert)


@router.post("/monitoring/alerts/{alert_id}/resolve", response_model=AlertDetailOut)
async def resolve_monitoring_alert(
    alert_id: str,
    body: AlertResolve,
    request: Request,
    operator: Operator = Depends(require_role(OperatorRole.operator)),
    db: AsyncSession = Depends(get_db),
):
    alert, replay = await _lock_alert_action(
        db, alert_id, request_id=body.request_id,
        expected_version=body.expected_version,
    )
    # Tenant gate before any state change or replay response: a cross-tenant
    # alert id is a 404, indistinguishable from a missing one.
    await _assert_alert_visible(
        operator, alert, db, minimum=ClientRole.client_operator
    )
    if replay:
        return await _alert_detail(db, alert)
    if alert.state == AlertState.resolved:
        raise HTTPException(
            status_code=409,
            detail={"code": "alert_resolve_invalid_state", "state": alert.state.value},
        )
    previous = alert.state
    alert.state = AlertState.resolved
    alert.resolved_at = _now()
    alert.resolution_reason = "manual_resolution"
    alert.suppression_window_id = None
    alert.suppressed_until = None
    alert.version += 1
    alert.updated_at = _now()
    safe_comment, redacted = await _operator_alert_event(
        db, alert, AlertEventType.manual_resolution, operator,
        request_id=body.request_id, from_state=previous,
        to_state=alert.state, comment=body.comment,
    )
    await audit.record(
        db, action="monitoring_alert.resolved",
        agent_id=alert.agent_id, **_alert_audit_context(request, operator),
        detail={
            "alert_id": alert.id, "generation": alert.generation,
            "request_id": body.request_id, "from_state": previous.value,
            "to_state": alert.state.value, "comment": safe_comment or "",
            "comment_redacted": redacted,
        },
    )
    metrics.increment("monitoring_alert_manually_resolved_total")
    await db.flush()
    return await _alert_detail(db, alert)


def _email_delivery_out(
    delivery: AlertEmailDelivery,
    attempts: list[AlertEmailAttempt],
) -> AlertEmailDeliveryOut:
    return AlertEmailDeliveryOut(
        id=delivery.id,
        alert_id=delivery.alert_id,
        alert_event_id=delivery.alert_event_id,
        generation=delivery.generation,
        event_type=delivery.event_type,
        recipient=email_notifications.mask_recipient(delivery.recipient),
        status=delivery.status,
        attempt_count=delivery.attempt_count,
        max_attempts=delivery.max_attempts,
        next_attempt_at=delivery.next_attempt_at,
        provider_message_id=delivery.provider_message_id,
        last_error_code=delivery.last_error_code,
        sent_at=delivery.sent_at,
        created_at=delivery.created_at,
        updated_at=delivery.updated_at,
        attempts=[AlertEmailAttemptOut.model_validate(item) for item in attempts],
    )


@router.get(
    "/monitoring/email-alerts/status", response_model=AlertEmailStatusOut
)
async def monitoring_email_alert_status(
    db: AsyncSession = Depends(get_db),
):
    status_body = email_notifications.configuration_status(settings)
    status_body["counts"] = await email_notifications.delivery_counts(db)
    return status_body


@router.get(
    "/monitoring/alerts/{alert_id}/email-deliveries",
    response_model=AlertEmailDeliveryListOut,
)
async def list_monitoring_alert_email_deliveries(
    alert_id: str,
    operator: Operator = Depends(require_role(OperatorRole.readonly)),
    db: AsyncSession = Depends(get_db),
):
    alert = await db.get(Alert, alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="Monitoring alert not found")
    # Tenant boundary: delivery history belongs to the alert's client.
    await _assert_alert_visible(operator, alert, db)
    deliveries = list(
        (
            await db.execute(
                select(AlertEmailDelivery)
                .where(AlertEmailDelivery.alert_id == alert_id)
                .order_by(
                    AlertEmailDelivery.created_at.desc(),
                    AlertEmailDelivery.id.desc(),
                )
                .limit(250)
            )
        ).scalars().all()
    )
    attempts_by_delivery: dict[str, list[AlertEmailAttempt]] = {
        item.id: [] for item in deliveries
    }
    if deliveries:
        attempts = list(
            (
                await db.execute(
                    select(AlertEmailAttempt)
                    .where(
                        AlertEmailAttempt.delivery_id.in_(
                            [item.id for item in deliveries]
                        )
                    )
                    .order_by(
                        AlertEmailAttempt.created_at,
                        AlertEmailAttempt.id,
                    )
                )
            ).scalars().all()
        )
        for attempt in attempts:
            attempts_by_delivery[attempt.delivery_id].append(attempt)
    return AlertEmailDeliveryListOut(
        items=[
            _email_delivery_out(item, attempts_by_delivery[item.id])
            for item in deliveries
        ]
    )


@router.post(
    "/monitoring/email-deliveries/{delivery_id}/retry",
    response_model=AlertEmailDeliveryOut,
)
async def retry_monitoring_alert_email_delivery(
    delivery_id: str,
    body: AlertEmailRetry,
    request: Request,
    operator: Operator = Depends(require_role(OperatorRole.operator)),
    db: AsyncSession = Depends(get_db),
):
    delivery = await db.scalar(
        select(AlertEmailDelivery)
        .where(AlertEmailDelivery.id == delivery_id)
        .with_for_update()
    )
    if delivery is None:
        raise HTTPException(status_code=404, detail="Email delivery not found")
    # Tenant boundary: only an operator on the alert's client may retry it,
    # and a foreign delivery is indistinguishable from a missing one.
    await _assert_delivery_retry_visible(
        operator, delivery.alert_id, db, detail="Email delivery not found"
    )
    if delivery.last_retry_request_id == body.request_id:
        attempts = list(
            (
                await db.execute(
                    select(AlertEmailAttempt)
                    .where(AlertEmailAttempt.delivery_id == delivery.id)
                    .order_by(AlertEmailAttempt.created_at, AlertEmailAttempt.id)
                )
            ).scalars().all()
        )
        return _email_delivery_out(delivery, attempts)
    if delivery.status != EmailDeliveryStatus.failed:
        raise HTTPException(
            status_code=409,
            detail={
                "code": "email_delivery_retry_invalid_state",
                "status": delivery.status.value,
            },
        )
    if delivery.attempt_count >= 20:
        raise HTTPException(
            status_code=409,
            detail={"code": "email_delivery_retry_limit_reached"},
        )
    previous_status = delivery.status
    delivery.status = EmailDeliveryStatus.retrying
    delivery.next_attempt_at = _now()
    delivery.claimed_at = None
    delivery.max_attempts = max(delivery.max_attempts, delivery.attempt_count + 1)
    delivery.last_retry_request_id = body.request_id
    delivery.updated_at = _now()
    await audit.record(
        db,
        action="monitoring_alert_email.retried",
        agent_id=(await db.get(Alert, delivery.alert_id)).agent_id,
        **_alert_audit_context(request, operator),
        detail={
            "delivery_id": delivery.id,
            "alert_id": delivery.alert_id,
            "request_id": body.request_id,
            "previous_status": previous_status.value,
            "recipient": delivery.recipient,
        },
    )
    metrics.increment("email_alert_manual_retry_total")
    attempts = list(
        (
            await db.execute(
                select(AlertEmailAttempt)
                .where(AlertEmailAttempt.delivery_id == delivery.id)
                .order_by(AlertEmailAttempt.created_at, AlertEmailAttempt.id)
            )
        ).scalars().all()
    )
    return _email_delivery_out(delivery, attempts)


# --------------------------------------------------------------------------- #
# Signed webhook endpoints and delivery history (issue #46)
# --------------------------------------------------------------------------- #
def _webhook_destination_error(exc: webhook_notifications.WebhookError) -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        detail={"code": exc.code, "state": exc.state},
    )


async def _webhook_endpoint_out(
    db: AsyncSession, endpoint: WebhookEndpoint
) -> WebhookEndpointOut:
    secret = await db.scalar(
        select(WebhookSecretVersion).where(
            WebhookSecretVersion.endpoint_id == endpoint.id,
            WebhookSecretVersion.version == endpoint.current_secret_version,
        )
    )
    if secret is None:
        raise HTTPException(
            status_code=500,
            detail={"code": "webhook_secret_version_unavailable"},
        )
    return WebhookEndpointOut(
        id=endpoint.id,
        name=endpoint.name,
        url=webhook_notifications.mask_destination(endpoint.url),
        event_types=endpoint.event_types,
        enabled=endpoint.enabled,
        current_secret_version=endpoint.current_secret_version,
        current_secret_key_id=secret.id,
        version=endpoint.version,
        deleted_at=endpoint.deleted_at,
        created_at=endpoint.created_at,
        updated_at=endpoint.updated_at,
    )


@router.get("/monitoring/webhooks/status", response_model=WebhookStatusOut)
async def monitoring_webhook_status(db: AsyncSession = Depends(get_db)):
    total = await db.scalar(
        select(func.count()).select_from(WebhookEndpoint).where(
            WebhookEndpoint.deleted_at.is_(None)
        )
    )
    enabled = await db.scalar(
        select(func.count()).select_from(WebhookEndpoint).where(
            WebhookEndpoint.deleted_at.is_(None),
            WebhookEndpoint.enabled.is_(True),
        )
    )
    return WebhookStatusOut(
        encryption_key_configured=webhook_notifications.encryption_key_configured(
            settings
        ),
        endpoint_count=total or 0,
        enabled_endpoint_count=enabled or 0,
        endpoint_limit=settings.webhook_max_endpoints,
        counts=await webhook_notifications.delivery_counts(db),
    )


@router.get(
    "/monitoring/webhook-endpoints", response_model=list[WebhookEndpointOut]
)
async def list_webhook_endpoints(db: AsyncSession = Depends(get_db)):
    endpoints = list(
        (
            await db.execute(
                select(WebhookEndpoint)
                .where(WebhookEndpoint.deleted_at.is_(None))
                .order_by(WebhookEndpoint.name, WebhookEndpoint.id)
            )
        ).scalars().all()
    )
    return [await _webhook_endpoint_out(db, endpoint) for endpoint in endpoints]


@router.post(
    "/monitoring/webhook-endpoints",
    response_model=WebhookEndpointSecretOut,
    status_code=status.HTTP_201_CREATED,
)
async def create_webhook_endpoint(
    body: WebhookEndpointCreate,
    request: Request,
    operator: Operator = Depends(require_role(OperatorRole.admin)),
    db: AsyncSession = Depends(get_db),
):
    try:
        destination = await webhook_notifications.validate_destination(
            body.url, settings
        )
    except webhook_notifications.WebhookError as exc:
        raise _webhook_destination_error(exc) from exc
    endpoint_count = await db.scalar(
        select(func.count()).select_from(WebhookEndpoint).where(
            WebhookEndpoint.deleted_at.is_(None)
        )
    )
    if (endpoint_count or 0) >= settings.webhook_max_endpoints:
        raise HTTPException(
            status_code=409, detail={"code": "webhook_endpoint_limit_reached"}
        )
    now = _now()
    endpoint_id = str(uuid.uuid4())
    secret_id = str(uuid.uuid4())
    plaintext_secret = webhook_notifications.generate_endpoint_secret()
    try:
        encrypted_secret = webhook_notifications.encrypt_secret(
            plaintext_secret,
            endpoint_id=endpoint_id,
            secret_id=secret_id,
            version=1,
            config=settings,
        )
    except webhook_notifications.WebhookError as exc:
        raise HTTPException(
            status_code=503,
            detail={"code": exc.code, "state": exc.state},
        ) from exc
    endpoint = WebhookEndpoint(
        id=endpoint_id,
        name=body.name,
        url=destination.url,
        event_types=[item.value for item in body.event_types],
        enabled=body.enabled,
        current_secret_version=1,
        version=1,
        created_by=operator.email,
        updated_by=operator.email,
        created_at=now,
        updated_at=now,
    )
    secret_version = WebhookSecretVersion(
        id=secret_id,
        endpoint_id=endpoint.id,
        version=1,
        encrypted_secret=encrypted_secret,
        created_by=operator.email,
        created_at=now,
    )
    db.add_all([endpoint, secret_version])
    try:
        await db.flush()
    except IntegrityError as exc:
        raise HTTPException(
            status_code=409, detail={"code": "webhook_endpoint_name_exists"}
        ) from exc
    await audit.record(
        db,
        action="webhook_endpoint.created",
        **_alert_audit_context(request, operator),
        detail={
            "endpoint_id": endpoint.id,
            "name": endpoint.name,
            "url": endpoint.url,
            "enabled": endpoint.enabled,
            "event_types": endpoint.event_types,
            "secret_version": 1,
        },
    )
    public = await _webhook_endpoint_out(db, endpoint)
    return WebhookEndpointSecretOut(
        **public.model_dump(), secret=plaintext_secret
    )


@router.put(
    "/monitoring/webhook-endpoints/{endpoint_id}",
    response_model=WebhookEndpointOut,
)
async def update_webhook_endpoint(
    endpoint_id: str,
    body: WebhookEndpointUpdate,
    request: Request,
    operator: Operator = Depends(require_role(OperatorRole.admin)),
    db: AsyncSession = Depends(get_db),
):
    endpoint = await db.scalar(
        select(WebhookEndpoint)
        .where(
            WebhookEndpoint.id == endpoint_id,
            WebhookEndpoint.deleted_at.is_(None),
        )
        .with_for_update()
    )
    if endpoint is None:
        raise HTTPException(status_code=404, detail="Webhook endpoint not found")
    if endpoint.version != body.expected_version:
        raise HTTPException(
            status_code=409,
            detail={
                "code": "webhook_endpoint_version_conflict",
                "current_version": endpoint.version,
            },
        )
    if body.url is not None:
        try:
            endpoint.url = (
                await webhook_notifications.validate_destination(body.url, settings)
            ).url
        except webhook_notifications.WebhookError as exc:
            raise _webhook_destination_error(exc) from exc
    if body.name is not None:
        endpoint.name = body.name
    if body.event_types is not None:
        endpoint.event_types = [item.value for item in body.event_types]
    if body.enabled is not None:
        endpoint.enabled = body.enabled
    previous_version = endpoint.version
    endpoint.version += 1
    endpoint.updated_by = operator.email
    endpoint.updated_at = _now()
    try:
        await db.flush()
    except IntegrityError as exc:
        raise HTTPException(
            status_code=409, detail={"code": "webhook_endpoint_name_exists"}
        ) from exc
    await audit.record(
        db,
        action="webhook_endpoint.updated",
        **_alert_audit_context(request, operator),
        detail={
            "endpoint_id": endpoint.id,
            "request_id": body.request_id,
            "previous_version": previous_version,
            "version": endpoint.version,
            "name": endpoint.name,
            "url": endpoint.url,
            "enabled": endpoint.enabled,
            "event_types": endpoint.event_types,
        },
    )
    return await _webhook_endpoint_out(db, endpoint)


@router.post(
    "/monitoring/webhook-endpoints/{endpoint_id}/validate",
    response_model=WebhookDestinationValidationOut,
)
async def validate_webhook_endpoint(
    endpoint_id: str,
    _operator: Operator = Depends(require_role(OperatorRole.operator)),
    db: AsyncSession = Depends(get_db),
):
    endpoint = await db.get(WebhookEndpoint, endpoint_id)
    if endpoint is None or endpoint.deleted_at is not None:
        raise HTTPException(status_code=404, detail="Webhook endpoint not found")
    try:
        destination = await webhook_notifications.validate_destination(
            endpoint.url, settings
        )
    except webhook_notifications.WebhookError as exc:
        return WebhookDestinationValidationOut(
            endpoint_id=endpoint.id,
            state=exc.state,
            code=exc.code,
            resolved_address_count=0,
        )
    return WebhookDestinationValidationOut(
        endpoint_id=endpoint.id,
        state="valid",
        resolved_address_count=len(destination.addresses),
    )


@router.post(
    "/monitoring/webhook-endpoints/{endpoint_id}/rotate-secret",
    response_model=WebhookEndpointSecretOut,
)
async def rotate_webhook_endpoint_secret(
    endpoint_id: str,
    body: WebhookSecretRotate,
    request: Request,
    operator: Operator = Depends(require_role(OperatorRole.admin)),
    db: AsyncSession = Depends(get_db),
):
    endpoint = await db.scalar(
        select(WebhookEndpoint)
        .where(
            WebhookEndpoint.id == endpoint_id,
            WebhookEndpoint.deleted_at.is_(None),
        )
        .with_for_update()
    )
    if endpoint is None:
        raise HTTPException(status_code=404, detail="Webhook endpoint not found")
    if endpoint.version != body.expected_version:
        raise HTTPException(
            status_code=409,
            detail={
                "code": "webhook_endpoint_version_conflict",
                "current_version": endpoint.version,
            },
        )
    old_secret = await db.scalar(
        select(WebhookSecretVersion).where(
            WebhookSecretVersion.endpoint_id == endpoint.id,
            WebhookSecretVersion.version == endpoint.current_secret_version,
        )
    )
    if old_secret is None:
        raise HTTPException(
            status_code=409, detail={"code": "webhook_secret_version_unavailable"}
        )
    new_version_number = endpoint.current_secret_version + 1
    new_secret_id = str(uuid.uuid4())
    plaintext_secret = webhook_notifications.generate_endpoint_secret()
    try:
        encrypted_secret = webhook_notifications.encrypt_secret(
            plaintext_secret,
            endpoint_id=endpoint.id,
            secret_id=new_secret_id,
            version=new_version_number,
            config=settings,
        )
    except webhook_notifications.WebhookError as exc:
        raise HTTPException(
            status_code=503,
            detail={"code": exc.code, "state": exc.state},
        ) from exc
    now = _now()
    old_secret.retired_at = now
    db.add(
        WebhookSecretVersion(
            id=new_secret_id,
            endpoint_id=endpoint.id,
            version=new_version_number,
            encrypted_secret=encrypted_secret,
            created_by=operator.email,
            created_at=now,
        )
    )
    previous_version = endpoint.version
    previous_secret_version = endpoint.current_secret_version
    endpoint.current_secret_version = new_version_number
    endpoint.version += 1
    endpoint.updated_by = operator.email
    endpoint.updated_at = now
    await db.flush()
    await audit.record(
        db,
        action="webhook_endpoint.secret_rotated",
        **_alert_audit_context(request, operator),
        detail={
            "endpoint_id": endpoint.id,
            "request_id": body.request_id,
            "previous_version": previous_version,
            "version": endpoint.version,
            "previous_secret_version": previous_secret_version,
            "secret_version": new_version_number,
        },
    )
    public = await _webhook_endpoint_out(db, endpoint)
    return WebhookEndpointSecretOut(
        **public.model_dump(), secret=plaintext_secret
    )


@router.delete(
    "/monitoring/webhook-endpoints/{endpoint_id}", status_code=204
)
async def delete_webhook_endpoint(
    endpoint_id: str,
    request: Request,
    request_id: str = Query(min_length=16, max_length=64, pattern=r"^[A-Za-z0-9_-]+$"),
    expected_version: int = Query(ge=1),
    operator: Operator = Depends(require_role(OperatorRole.admin)),
    db: AsyncSession = Depends(get_db),
):
    endpoint = await db.scalar(
        select(WebhookEndpoint)
        .where(
            WebhookEndpoint.id == endpoint_id,
            WebhookEndpoint.deleted_at.is_(None),
        )
        .with_for_update()
    )
    if endpoint is None:
        raise HTTPException(status_code=404, detail="Webhook endpoint not found")
    if endpoint.version != expected_version:
        raise HTTPException(
            status_code=409,
            detail={
                "code": "webhook_endpoint_version_conflict",
                "current_version": endpoint.version,
            },
        )
    previous_version = endpoint.version
    endpoint.enabled = False
    endpoint.deleted_at = _now()
    endpoint.version += 1
    endpoint.updated_by = operator.email
    endpoint.updated_at = endpoint.deleted_at
    await audit.record(
        db,
        action="webhook_endpoint.deleted",
        **_alert_audit_context(request, operator),
        detail={
            "endpoint_id": endpoint.id,
            "request_id": request_id,
            "previous_version": previous_version,
            "version": endpoint.version,
            "name": endpoint.name,
            "url": endpoint.url,
        },
    )
    return None


def _webhook_delivery_out(
    delivery: AlertWebhookDelivery,
    endpoint_name: str,
    attempts: list[AlertWebhookAttempt],
) -> AlertWebhookDeliveryOut:
    return AlertWebhookDeliveryOut(
        id=delivery.id,
        endpoint_id=delivery.endpoint_id,
        endpoint_name=endpoint_name,
        alert_id=delivery.alert_id,
        alert_event_id=delivery.alert_event_id,
        generation=delivery.generation,
        event_type=delivery.event_type,
        destination=webhook_notifications.mask_destination(
            delivery.destination_url
        ),
        status=delivery.status,
        attempt_count=delivery.attempt_count,
        max_attempts=delivery.max_attempts,
        next_attempt_at=delivery.next_attempt_at,
        last_http_status=delivery.last_http_status,
        last_error_code=delivery.last_error_code,
        delivered_at=delivery.delivered_at,
        created_at=delivery.created_at,
        updated_at=delivery.updated_at,
        attempts=[
            AlertWebhookAttemptOut.model_validate(item) for item in attempts
        ],
    )


@router.get(
    "/monitoring/alerts/{alert_id}/webhook-deliveries",
    response_model=AlertWebhookDeliveryListOut,
)
async def list_monitoring_alert_webhook_deliveries(
    alert_id: str,
    operator: Operator = Depends(require_role(OperatorRole.readonly)),
    db: AsyncSession = Depends(get_db),
):
    alert = await db.get(Alert, alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="Monitoring alert not found")
    # Tenant boundary: delivery history belongs to the alert's client.
    await _assert_alert_visible(operator, alert, db)
    deliveries = list(
        (
            await db.execute(
                select(AlertWebhookDelivery)
                .where(AlertWebhookDelivery.alert_id == alert_id)
                .order_by(
                    AlertWebhookDelivery.created_at.desc(),
                    AlertWebhookDelivery.id.desc(),
                )
                .limit(250)
            )
        ).scalars().all()
    )
    attempts_by_delivery: dict[str, list[AlertWebhookAttempt]] = {
        item.id: [] for item in deliveries
    }
    endpoint_names: dict[str, str] = {}
    if deliveries:
        attempts = list(
            (
                await db.execute(
                    select(AlertWebhookAttempt)
                    .where(
                        AlertWebhookAttempt.delivery_id.in_(
                            [item.id for item in deliveries]
                        )
                    )
                    .order_by(
                        AlertWebhookAttempt.created_at,
                        AlertWebhookAttempt.id,
                    )
                )
            ).scalars().all()
        )
        for attempt in attempts:
            attempts_by_delivery[attempt.delivery_id].append(attempt)
        endpoints = list(
            (
                await db.execute(
                    select(WebhookEndpoint).where(
                        WebhookEndpoint.id.in_(
                            [item.endpoint_id for item in deliveries]
                        )
                    )
                )
            ).scalars().all()
        )
        endpoint_names = {item.id: item.name for item in endpoints}
    return AlertWebhookDeliveryListOut(
        items=[
            _webhook_delivery_out(
                item,
                endpoint_names.get(item.endpoint_id, "Deleted endpoint"),
                attempts_by_delivery[item.id],
            )
            for item in deliveries
        ]
    )


@router.post(
    "/monitoring/webhook-deliveries/{delivery_id}/retry",
    response_model=AlertWebhookDeliveryOut,
)
async def retry_monitoring_alert_webhook_delivery(
    delivery_id: str,
    body: AlertWebhookRetry,
    request: Request,
    operator: Operator = Depends(require_role(OperatorRole.operator)),
    db: AsyncSession = Depends(get_db),
):
    delivery = await db.scalar(
        select(AlertWebhookDelivery)
        .where(AlertWebhookDelivery.id == delivery_id)
        .with_for_update()
    )
    if delivery is None:
        raise HTTPException(status_code=404, detail="Webhook delivery not found")
    # Tenant boundary: only an operator on the alert's client may retry it,
    # and a foreign delivery is indistinguishable from a missing one.
    await _assert_delivery_retry_visible(
        operator, delivery.alert_id, db, detail="Webhook delivery not found"
    )
    endpoint = await db.get(WebhookEndpoint, delivery.endpoint_id)
    endpoint_name = endpoint.name if endpoint else "Deleted endpoint"
    if delivery.last_retry_request_id == body.request_id:
        attempts = list(
            (
                await db.execute(
                    select(AlertWebhookAttempt)
                    .where(AlertWebhookAttempt.delivery_id == delivery.id)
                    .order_by(
                        AlertWebhookAttempt.created_at, AlertWebhookAttempt.id
                    )
                )
            ).scalars().all()
        )
        return _webhook_delivery_out(delivery, endpoint_name, attempts)
    if delivery.status != WebhookDeliveryStatus.failed:
        raise HTTPException(
            status_code=409,
            detail={
                "code": "webhook_delivery_retry_invalid_state",
                "status": delivery.status.value,
            },
        )
    if delivery.attempt_count >= 20:
        raise HTTPException(
            status_code=409,
            detail={"code": "webhook_delivery_retry_limit_reached"},
        )
    previous_status = delivery.status
    delivery.status = WebhookDeliveryStatus.retrying
    delivery.next_attempt_at = _now()
    delivery.claimed_at = None
    delivery.max_attempts = max(delivery.max_attempts, delivery.attempt_count + 1)
    delivery.last_retry_request_id = body.request_id
    delivery.updated_at = _now()
    alert = await db.get(Alert, delivery.alert_id)
    await audit.record(
        db,
        action="monitoring_alert_webhook.retried",
        agent_id=alert.agent_id if alert else None,
        **_alert_audit_context(request, operator),
        detail={
            "delivery_id": delivery.id,
            "alert_id": delivery.alert_id,
            "endpoint_id": delivery.endpoint_id,
            "request_id": body.request_id,
            "previous_status": previous_status.value,
            "destination": delivery.destination_url,
        },
    )
    metrics.increment("webhook_manual_retry_total")
    attempts = list(
        (
            await db.execute(
                select(AlertWebhookAttempt)
                .where(AlertWebhookAttempt.delivery_id == delivery.id)
                .order_by(
                    AlertWebhookAttempt.created_at, AlertWebhookAttempt.id
                )
            )
        ).scalars().all()
    )
    return _webhook_delivery_out(delivery, endpoint_name, attempts)


# --------------------------------------------------------------------------- #
# Audit
# --------------------------------------------------------------------------- #
@router.get("/enrollment-dashboard", response_model=EnrollmentDashboardOut)
async def enrollment_dashboard(
    operator: Operator = Depends(require_role(OperatorRole.readonly)),
    db: AsyncSession = Depends(get_db),
):
    # Every aggregate is tenant-scoped: a non-platform-admin's dashboard reflects
    # only agents/tokens in their clients. Token scoping goes through the site.
    agent_filter = agent_client_filter(operator)
    token_filter = EnrollmentToken.site_id.in_(
        select(Site.id).where(client_id_filter(operator, Site.client_id))
    )
    agents = list(
        (await db.execute(select(Agent).where(agent_filter))).scalars().all()
    )
    tokens = list(
        (
            await db.execute(select(EnrollmentToken).where(token_filter))
        ).scalars().all()
    )
    recent_agents = list(
        (
            await db.execute(
                select(Agent)
                .where(agent_filter)
                .order_by(Agent.enrolled_at.desc(), Agent.id.desc())
                .limit(8)
            )
        ).scalars().all()
    )
    failure_cutoff = _now() - timedelta(hours=24)
    recent_failures = (
        await db.execute(
            select(func.count())
            .select_from(AuditEvent)
            .where(
                AuditEvent.action == "agent.enrollment_failed",
                AuditEvent.ts >= failure_cutoff,
                client_id_filter(operator, AuditEvent.organization_id),
            )
        )
    ).scalar_one()
    return EnrollmentDashboardOut(
        total_agents=len(agents),
        active_agents=sum(
            agent.trust_state == AgentTrustState.active
            and agent.status != AgentStatus.offline
            for agent in agents
        ),
        offline_agents=sum(agent.status == AgentStatus.offline for agent in agents),
        revoked_agents=sum(
            agent.trust_state == AgentTrustState.revoked for agent in agents
        ),
        active_enrollment_tokens=sum(
            token.status == EnrollmentTokenStatus.active for token in tokens
        ),
        expired_tokens=sum(
            token.status == EnrollmentTokenStatus.expired for token in tokens
        ),
        recently_enrolled_agents=recent_agents,
        recent_enrollment_failures=recent_failures,
    )


# --------------------------------------------------------------------------- #
# Inventory views (issue #40)
# --------------------------------------------------------------------------- #
@router.get("/endpoints/{endpoint_id}/inventory", response_model=InventoryOut)
async def get_endpoint_inventory(
    endpoint_id: str,
    access: TenantAccess = Depends(tenant_access(OperatorRole.readonly)),
    db: AsyncSession = Depends(get_db),
):
    """The endpoint's current inventory: the newest snapshot per section.

    Sections this build knows about but the endpoint has never reported are
    listed separately rather than omitted, so "we have no data for this" is
    visible instead of looking like the section does not exist.
    """
    await access.agent(endpoint_id, not_found="Endpoint not found")

    latest = await inventory.latest_sections(db, endpoint_id)
    items = [
        InventorySectionOut.model_validate(latest[name])
        for name in sorted(latest)
    ]
    missing = [
        section for section in InventorySection if section.value not in latest
    ]
    await access.record(
        "inventory.viewed",
        agent_id=endpoint_id,
        detail={
            "sections": sorted(latest),
            "missing_sections": [section.value for section in missing],
        },
    )
    return InventoryOut(
        agent_id=endpoint_id, sections=items, missing_sections=missing
    )


@router.get(
    "/endpoints/{endpoint_id}/inventory/{section}/history",
    response_model=InventoryHistoryOut,
)
async def get_inventory_history(
    endpoint_id: str,
    section: InventorySection,
    access: TenantAccess = Depends(tenant_access(OperatorRole.readonly)),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    db: AsyncSession = Depends(get_db),
):
    """Snapshots for one section, newest first.

    Rows exist only where content actually changed, so the history is a list of
    *changes* rather than a sample of every collection. Retention bounds how far
    back it reaches; the newest row is never pruned.
    """
    await access.agent(endpoint_id, not_found="Endpoint not found")

    filters = [
        AgentInventorySnapshot.agent_id == endpoint_id,
        AgentInventorySnapshot.section == section.value,
    ]
    total = (
        await db.execute(
            select(func.count()).select_from(AgentInventorySnapshot).where(*filters)
        )
    ).scalar_one()
    rows = list(
        (
            await db.execute(
                select(AgentInventorySnapshot)
                .where(*filters)
                .order_by(
                    AgentInventorySnapshot.received_at.desc(),
                    AgentInventorySnapshot.id.desc(),
                )
                .offset((page - 1) * page_size)
                .limit(page_size)
            )
        ).scalars().all()
    )
    return InventoryHistoryOut(
        agent_id=endpoint_id,
        section=section,
        items=[InventorySectionOut.model_validate(row) for row in rows],
        page=page,
        page_size=page_size,
        total=total,
    )


@router.get(
    "/endpoints/{endpoint_id}/inventory/{section}/diff",
    response_model=InventoryDiffOut,
)
async def get_inventory_diff(
    endpoint_id: str,
    section: InventorySection,
    access: TenantAccess = Depends(tenant_access(OperatorRole.readonly)),
    from_snapshot: str | None = Query(default=None, max_length=36),
    to_snapshot: str | None = Query(default=None, max_length=36),
    db: AsyncSession = Depends(get_db),
):
    """What changed between two snapshots of one section.

    With no explicit snapshots this compares the two most recent, which is the
    common question: "what changed on this endpoint most recently?". Both
    snapshots must belong to this endpoint and this section — a diff across
    endpoints would silently compare unrelated machines.
    """
    await access.agent(endpoint_id, not_found="Endpoint not found")

    async def _load(snapshot_id: str) -> AgentInventorySnapshot:
        row = await db.get(AgentInventorySnapshot, snapshot_id)
        if (
            row is None
            or row.agent_id != endpoint_id
            or row.section != section.value
        ):
            # Same response whether it belongs to another endpoint or does not
            # exist: no cross-endpoint probing through this parameter.
            raise HTTPException(status_code=404, detail="Snapshot not found")
        return row

    if from_snapshot and to_snapshot:
        before = await _load(from_snapshot)
        after = await _load(to_snapshot)
    else:
        recent = list(
            (
                await db.execute(
                    select(AgentInventorySnapshot)
                    .where(
                        AgentInventorySnapshot.agent_id == endpoint_id,
                        AgentInventorySnapshot.section == section.value,
                    )
                    .order_by(
                        AgentInventorySnapshot.received_at.desc(),
                        AgentInventorySnapshot.id.desc(),
                    )
                    .limit(2)
                )
            ).scalars().all()
        )
        if len(recent) < 2:
            # One snapshot (or none) is not an error: the endpoint simply has
            # not changed this section since it was first reported.
            return InventoryDiffOut(
                agent_id=endpoint_id,
                section=section,
                comparable=False,
                before=(
                    InventorySectionOut.model_validate(recent[0]) if recent else None
                ),
                after=None,
                diff={"field_changes": [], "list_changes": {}},
                summary=inventory_diff.summarize_diff({}),
            )
        after, before = recent[0], recent[1]

    computed = inventory_diff.diff_payloads(
        section.value, before.payload, after.payload
    )
    await access.record(
        "inventory.diff_viewed",
        agent_id=endpoint_id,
        detail={
            "section": section.value,
            "from_snapshot": before.id,
            "to_snapshot": after.id,
        },
    )
    return InventoryDiffOut(
        agent_id=endpoint_id,
        section=section,
        comparable=True,
        before=InventorySectionOut.model_validate(before),
        after=InventorySectionOut.model_validate(after),
        diff=computed,
        summary=inventory_diff.summarize_diff(computed),
    )


@router.get("/audit/event-types")
async def list_audit_event_types():
    """Every audit action a production producer may emit.

    Sourced from the redaction policy registry, which ``audit.record`` enforces
    fail-closed, so a filter list built from this endpoint cannot drift from the
    actions that can actually appear in the chain."""
    return {"items": sorted(AUDIT_DETAIL_SCHEMAS)}


@router.get("/audit/events", response_model=AuditEventListOut)
async def list_audit_events(
    operator: Operator = Depends(require_role(OperatorRole.readonly)),
    event_type: str | None = Query(default=None, max_length=100),
    actor: str | None = Query(default=None, max_length=255),
    agent_id: str | None = Query(default=None, max_length=36),
    organization_id: str | None = Query(default=None, max_length=36),
    date_from: datetime | None = None,
    date_to: datetime | None = None,
    before_seq: int | None = Query(default=None, ge=1),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=100),
    db: AsyncSession = Depends(get_db),
):
    """Audit events newest first by sequence number.

    Ordering is by ``seq`` rather than timestamp: the sequence is the value the
    chain hashes and verification walks, so a page boundary here matches the
    boundary verification uses. Legacy pre-sequence events sort last.

    Pagination is pinned to a sequence ceiling. The chain only ever appends, and
    newest-first offset pagination over a growing list shifts rows onto later
    pages — a caller turning the page would see a row twice and could conclude
    the register was inconsistent. The first request's ceiling is returned as
    ``before_seq``; passing it back makes every later page a view of that same
    snapshot. This view is also self-referential (reading it records an
    ``audit_timeline.viewed`` event), so without the ceiling paging would
    duplicate a row on every single page turn rather than only under concurrent
    activity.
    """
    if before_seq is None:
        before_seq = (
            await db.execute(select(func.max(AuditEvent.seq)))
        ).scalar_one_or_none()
    # Tenant boundary: a non-platform-admin sees only events anchored to one of
    # their clients. System/deployment events (organization_id NULL) and other
    # tenants' events are excluded by the IN-subquery for everyone but a
    # platform admin, whose filter is the always-true clause.
    filters = [client_id_filter(operator, AuditEvent.organization_id)]
    if before_seq is not None:
        # Legacy pre-sequence rows have no ceiling to compare against and sort
        # last; excluding them here would drop them from every snapshot.
        filters.append(
            or_(AuditEvent.seq <= before_seq, AuditEvent.seq.is_(None))
        )
    if event_type:
        filters.append(AuditEvent.action == event_type)
    if actor:
        filters.append(AuditEvent.actor.ilike(f"%{actor.strip()}%"))
    if agent_id:
        filters.append(AuditEvent.agent_id == agent_id)
    if organization_id:
        filters.append(AuditEvent.organization_id == organization_id)
    if date_from:
        filters.append(AuditEvent.ts >= date_from)
    if date_to:
        filters.append(AuditEvent.ts <= date_to)
    total = (
        await db.execute(
            select(func.count()).select_from(AuditEvent).where(*filters)
        )
    ).scalar_one()
    events = list(
        (
            await db.execute(
                select(AuditEvent)
                .where(*filters)
                # nullslast() is explicit because the backends disagree by
                # default: PostgreSQL sorts NULLs first under DESC, SQLite sorts
                # them last. Legacy pre-sequence events must land in the same
                # place on both, and the ts/id tiebreakers keep the total order
                # stable so a row cannot repeat or be skipped across pages.
                .order_by(
                    AuditEvent.seq.desc().nullslast(),
                    AuditEvent.ts.desc(),
                    AuditEvent.id.desc(),
                )
                .offset((page - 1) * page_size)
                .limit(page_size)
            )
        ).scalars().all()
    )
    await audit.record(
        db,
        action="audit_timeline.viewed",
        actor=operator.email,
        detail={
            # Only a registered action name is recorded verbatim; anything else
            # is collapsed so a query string cannot inject prose into the chain.
            "event_type": (
                event_type
                if event_type in AUDIT_DETAIL_SCHEMAS
                else "unregistered" if event_type else None
            ),
            "actor_filter": bool(actor),
            "agent_id": agent_id,
            "organization_id": organization_id,
            "date_from": bool(date_from),
            "date_to": bool(date_to),
            "before_seq": before_seq,
            "page": page,
            "page_size": page_size,
            "result_count": len(events),
            "total": total,
        },
    )
    return AuditEventListOut(
        items=[AuditEventOut.model_validate(event) for event in events],
        before_seq=before_seq,
        page=page,
        page_size=page_size,
        total=total,
    )


@router.get("/audit/events/{event_id}", response_model=AuditEventOut)
async def get_audit_event(
    event_id: str,
    operator: Operator = Depends(require_role(OperatorRole.readonly)),
    db: AsyncSession = Depends(get_db),
):
    """One audit event with its full recorded detail.

    The detail was already sanitized by the redaction policy before it was
    hashed, so this route exposes the same safe representation that chain and
    anchor verification cover — there is no unredacted form to leak."""
    event = await db.get(AuditEvent, event_id)
    if event is None:
        raise HTTPException(status_code=404, detail="Audit event not found")
    # An event outside the operator's tenants (or a system event with no client
    # anchor) is indistinguishable from a missing one.
    await assert_client_visible(
        operator, event.organization_id, db, detail="Audit event not found"
    )
    out = AuditEventOut.model_validate(event)
    await audit.record(
        db,
        action="audit_event.viewed",
        actor=operator.email,
        detail={"event_id": event.id, "action": event.action, "seq": event.seq},
    )
    return out


@router.get("/audit/verify")
async def verify_audit_chain(db: AsyncSession = Depends(get_db)):
    ok, broken_at = await audit.verify_chain(db)
    return {"intact": ok, "first_broken_event_id": broken_at}


@router.post("/audit/anchors", response_model=AnchorOut)
async def create_audit_anchor(
    operator: Operator = Depends(require_role(OperatorRole.operator)),
    db: AsyncSession = Depends(get_db),
):
    """Commit to the audit chain as it stands: compute the Merkle root over all
    event hashes and store it as an anchor.

    The returned `merkle_root` is the value to publish OUTSIDE this system
    (transparency log, on-chain, the monthly compliance report). The anchor row
    alone proves nothing against an attacker with database access — the
    external copies are what make history un-rewritable.
    """
    result = await anchor.create_anchor(db)
    if result is None:
        raise HTTPException(status_code=400, detail="No audit events to anchor")

    await audit.record(
        db,
        action="audit.anchored",
        actor=operator.email,
        detail={
            "anchor_id": result.id,
            "merkle_root": result.merkle_root,
            "event_count": result.event_count,
        },
    )
    return result


@router.get("/audit/anchors", response_model=list[AnchorOut])
async def list_audit_anchors(db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(AuditAnchor).order_by(AuditAnchor.created_at))
    return list(result.scalars().all())


@router.get("/audit/anchors/{anchor_id}/verify", response_model=AnchorVerifyOut)
async def verify_audit_anchor(anchor_id: str, db: AsyncSession = Depends(get_db)):
    """Recompute the Merkle root over the anchor's covered prefix and compare.
    A mismatch means events covered by the anchor were altered, removed, or
    reordered after it was made."""
    a = await db.get(AuditAnchor, anchor_id)
    if a is None:
        raise HTTPException(status_code=404, detail="Anchor not found")
    ok, reason = await anchor.verify_anchor(db, a)
    return AnchorVerifyOut(anchor_id=a.id, intact=ok, reason=reason)


@router.get("/audit/publication-status")
async def audit_publication_status(db: AsyncSession = Depends(get_db)):
    """Operator-visible lag/health of external anchor publication.

    `lag_alert` is true when the oldest unpublished anchor is older than the
    configured threshold — the window in which a database-owning attacker could
    rewrite history before any external copy exists. A null backend means
    publication is disabled, in which case every anchor is unpublished."""
    status = await anchor_publish.publication_status(db)
    return {
        "backend": status.backend,
        "total_anchors": status.total_anchors,
        "published": status.published,
        "pending": status.pending,
        "oldest_unpublished_age_seconds": status.oldest_unpublished_age_seconds,
        "lag_alert": status.lag_alert,
        "last_error": status.last_error,
    }


@router.get("/storage/status")
async def storage_status(db: AsyncSession = Depends(get_db)):
    """Observable storage growth for every persistent data class (issue #114).

    Reports per-class counts, oldest-age, backlog, host disk headroom, and
    unpublished-anchor lag, each with a threshold-breach flag; `alert` is true
    when any class has breached. Audit data and anchors are reported for capacity
    planning but are never pruned, so this endpoint has no effect on chain or
    external-anchor verification."""
    return await retention.storage_status(db, settings)


@router.get("/audit/anchors/{anchor_id}/receipt")
async def audit_anchor_receipt(anchor_id: str, db: AsyncSession = Depends(get_db)):
    """The external-publication receipt(s) for an anchor, with a tamper check.

    Each receipt is the destination's proof of publication (e.g. an S3 object
    version-id + ETag). `receipt_intact` recomputes the stored receipt digest —
    false means the receipt row itself was altered. Receipts never contain
    credentials."""
    a = await db.get(AuditAnchor, anchor_id)
    if a is None:
        raise HTTPException(status_code=404, detail="Anchor not found")
    rows = (
        await db.execute(
            select(AnchorPublication).where(AnchorPublication.anchor_id == anchor_id)
        )
    ).scalars().all()
    out = []
    for r in rows:
        intact, reason = anchor_publish.verify_receipt(r)
        out.append({
            "backend": r.backend,
            "status": r.status,
            "uri": r.uri,
            "receipt": r.receipt,
            "receipt_sha256": r.receipt_sha256,
            "receipt_intact": intact,
            "receipt_reason": reason,
            "attempts": r.attempts,
            "last_error": r.last_error,
            "published_at": r.published_at,
        })
    return {"anchor_id": anchor_id, "merkle_root": a.merkle_root, "publications": out}


# ---------------------------------------------------------------------------
# MeshCentral remote-desktop administration (issue #62). Admin-only. Manages the
# manual agent<->node identity mappings and reports provider status. Secrets
# (admin credential, encryption key) are environment-only and rotated by deploy,
# never through these endpoints.
# ---------------------------------------------------------------------------
@router.get("/remote-desktop/provider", response_model=MeshProviderStatusOut)
async def get_remote_desktop_provider(
    operator: Operator = Depends(require_role(OperatorRole.admin)),
    db: AsyncSession = Depends(get_db),
):
    status_info = meshcentral_provider.provider_status(settings)
    mappings = list((await db.execute(select(AgentMeshMapping))).scalars().all())
    now = _now()
    stale = sum(
        1
        for m in mappings
        if m.state != MeshMappingState.active
        or meshcentral_mapping.is_stale(m, settings, now)
    )
    return MeshProviderStatusOut(
        **status_info,
        mapping_count=len(mappings),
        stale_mapping_count=stale,
    )


@router.get("/remote-desktop/mappings", response_model=list[MeshMappingOut])
async def list_remote_desktop_mappings(
    operator: Operator = Depends(require_role(OperatorRole.admin)),
    db: AsyncSession = Depends(get_db),
):
    rows = list(
        (
            await db.execute(
                select(AgentMeshMapping)
                .where(
                    AgentMeshMapping.agent_id.in_(
                        select(Agent.id).where(agent_client_filter(operator))
                    )
                )
                .order_by(AgentMeshMapping.created_at.desc())
            )
        ).scalars().all()
    )
    return [MeshMappingOut.model_validate(row) for row in rows]


@router.post(
    "/remote-desktop/mappings",
    response_model=MeshMappingOut,
    status_code=201,
)
async def create_remote_desktop_mapping(
    body: MeshMappingCreate,
    request: Request,
    operator: Operator = Depends(require_role(OperatorRole.admin)),
    db: AsyncSession = Depends(get_db),
):
    agent = await db.get(Agent, body.agent_id)
    if agent is None:
        raise HTTPException(status_code=404, detail="Agent not found")
    await assert_agent_visible(
        operator, agent, db,
        minimum=ClientRole.client_admin, detail="Agent not found",
    )
    existing = await db.scalar(
        select(AgentMeshMapping).where(AgentMeshMapping.agent_id == body.agent_id)
    )
    if existing is not None:
        raise HTTPException(
            status_code=409, detail={"code": "meshcentral_mapping_exists"}
        )
    row = AgentMeshMapping(
        agent_id=body.agent_id,
        meshcentral_node_id=body.meshcentral_node_id,
        meshcentral_mesh_id=body.meshcentral_mesh_id,
        state=MeshMappingState.active,
        origin=MeshMappingOrigin.manual,
        created_by=operator.email,
        last_synced_at=None,
        created_at=_now(),
        updated_at=_now(),
    )
    db.add(row)
    try:
        await db.flush()
    except IntegrityError as exc:
        raise HTTPException(
            status_code=409, detail={"code": "meshcentral_mapping_exists"}
        ) from exc
    await audit.record(
        db,
        action="meshcentral.mapping_created",
        **_alert_audit_context(request, operator),
        agent_id=row.agent_id,
        detail={
            "mapping_id": row.id,
            "agent_id": row.agent_id,
            "meshcentral_node_id": row.meshcentral_node_id,
            "origin": row.origin.value,
        },
    )
    return MeshMappingOut.model_validate(row)


@router.delete("/remote-desktop/mappings/{mapping_id}", status_code=204)
async def delete_remote_desktop_mapping(
    mapping_id: str,
    request: Request,
    operator: Operator = Depends(require_role(OperatorRole.admin)),
    db: AsyncSession = Depends(get_db),
):
    row = await db.get(AgentMeshMapping, mapping_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Mapping not found")
    mapped_agent = await db.get(Agent, row.agent_id)
    if mapped_agent is None:
        raise HTTPException(status_code=404, detail="Mapping not found")
    await assert_agent_visible(
        operator, mapped_agent, db,
        minimum=ClientRole.client_admin, detail="Mapping not found",
    )
    detail = {
        "mapping_id": row.id,
        "agent_id": row.agent_id,
        "meshcentral_node_id": row.meshcentral_node_id,
    }
    agent_id = row.agent_id
    await db.delete(row)
    await audit.record(
        db,
        action="meshcentral.mapping_deleted",
        **_alert_audit_context(request, operator),
        agent_id=agent_id,
        detail=detail,
    )
    return None


@router.post("/remote-desktop/mappings/sync")
async def sync_remote_desktop_mappings(
    request: Request,
    operator: Operator = Depends(require_role(OperatorRole.admin)),
    db: AsyncSession = Depends(get_db),
):
    client = meshcentral_provider.get_client(settings)
    if client is None:
        raise HTTPException(409, detail={"code": "remote_desktop_disabled"})
    run = await meshcentral_mapping.reconcile_mappings(db, client, settings)
    if run.unavailable:
        raise HTTPException(503, detail={"code": "remote_desktop_unavailable"})
    for mapping_id, agent_id, node_id, previous, new_state in run.transitions:
        if new_state in ("stale", "unmapped", "conflict"):
            await audit.record(
                db,
                action="meshcentral.mapping_stale",
                **_alert_audit_context(request, operator),
                agent_id=agent_id,
                detail={
                    "mapping_id": mapping_id,
                    "agent_id": agent_id,
                    "meshcentral_node_id": node_id,
                    "previous_state": previous,
                    "state": new_state,
                },
            )
    await audit.record(
        db,
        action="meshcentral.mapping_synced",
        **_alert_audit_context(request, operator),
        detail=run.counts(),
    )
    return run.counts()
