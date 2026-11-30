# SPDX-License-Identifier: AGPL-3.0-only
"""Explicit authorization policy for command execution.

Typed operations remain governed by the ordinary operator role. Arbitrary
PowerShell and shell execution additionally requires a persisted, explicitly
granted scope on the acting operator. Admin is deliberately not a bypass.
"""
from __future__ import annotations

from dataclasses import dataclass

from app.models.models import (
    Agent,
    CommandKind,
    Operator,
    OperatorRole,
    ScriptExecutionScope,
)


@dataclass(frozen=True)
class CommandAuthorizationDecision:
    allowed: bool
    policy: str
    reason: str
    permission_scope: ScriptExecutionScope | None = None
    permission_scope_id: str | None = None


def authorize_command(
    operator: Operator,
    agent: Agent,
    kind: CommandKind,
) -> CommandAuthorizationDecision:
    """Return the deterministic role + explicit-scope authorization decision."""
    return _authorize(operator, kind, site_id=agent.site_id, agent_id=agent.id)


def authorize_site_command(
    operator: Operator,
    site_id: str | None,
    kind: CommandKind,
) -> CommandAuthorizationDecision:
    """The same decision for a whole site as the target, e.g. a site schedule.

    An agent scope never covers a site: it grants one endpoint, not every
    endpoint that may join the site later. ``site_id`` None (a target that no
    longer exists) is covered only by a global scope.
    """
    return _authorize(operator, kind, site_id=site_id, agent_id=None)


def denial_code(kind: CommandKind) -> str:
    """The 403 ``code`` for a refused decision on ``kind``, the same on every route."""
    if kind in (CommandKind.powershell, CommandKind.shell):
        return "script_execution_not_authorized"
    if kind in {
        CommandKind.reboot,
        CommandKind.shutdown,
        CommandKind.cancel_power_action,
    }:
        return "power_operation_not_authorized"
    if kind == CommandKind.query_event_log:
        return "event_log_query_not_authorized"
    if kind in {CommandKind.scan_packages, CommandKind.install_packages}:
        return "package_management_not_authorized"
    if kind == CommandKind.deploy_software:
        return "software_deployment_not_authorized"
    if kind in {
        CommandKind.list_services,
        CommandKind.control_service,
        CommandKind.list_processes,
        CommandKind.terminate_process,
    }:
        return "service_process_not_authorized"
    if kind in {CommandKind.agent_self_update, CommandKind.agent_update_rollback}:
        return "agent_self_update_not_authorized"
    if kind in {
        CommandKind.file_upload,
        CommandKind.file_download,
        CommandKind.registry_read,
        CommandKind.registry_write,
        CommandKind.registry_delete,
        CommandKind.remediation_rollback,
        CommandKind.wake_on_lan,
    }:
        return "privileged_remediation_not_authorized"
    return "command_role_not_authorized"


def _authorize(
    operator: Operator,
    kind: CommandKind,
    *,
    site_id: str | None,
    agent_id: str | None,
) -> CommandAuthorizationDecision:
    if operator.role == OperatorRole.readonly:
        return CommandAuthorizationDecision(
            allowed=False,
            policy="operator_role",
            reason="operator_role_insufficient",
        )

    if kind in (
        CommandKind.collect_inventory,
        CommandKind.scan_updates,
        CommandKind.install_updates,
        # Package discovery is read-only, like a Windows Update scan: operator+.
        CommandKind.scan_packages,
        CommandKind.list_services,
        CommandKind.list_processes,
        # Waking only broadcasts a magic packet; it changes nothing on the
        # proxy and powers on a machine the operator could already manage.
        CommandKind.wake_on_lan,
    ):
        return CommandAuthorizationDecision(
            allowed=True,
            policy="typed_operation",
            reason="typed_operation_role_allowed",
        )

    # File mutation, registry mutation/readback, and rollback can expose or
    # change privileged endpoint state. Keep them behind the administrator
    # role even though they are typed operations; script permission is not an
    # appropriate substitute for this distinct trust boundary.
    if kind in (
        CommandKind.file_upload,
        CommandKind.file_download,
        CommandKind.registry_read,
        CommandKind.registry_write,
        CommandKind.registry_delete,
        CommandKind.remediation_rollback,
        CommandKind.reboot,
        CommandKind.shutdown,
        CommandKind.cancel_power_action,
        CommandKind.query_event_log,
        # Installing/upgrading arbitrary software is a broad trust boundary
        # (chocolatey pulls third-party sources); keep it admin-only.
        CommandKind.install_packages,
        # Deploying a downloaded MSI/EXE runs arbitrary vendor code on the
        # endpoint; the broadest trust boundary here, so admin-only.
        CommandKind.deploy_software,
        CommandKind.control_service,
        CommandKind.terminate_process,
        # Replacing the agent binary, or restoring the previous one, changes the
        # code running on the endpoint itself. Nothing here is broader.
        CommandKind.agent_self_update,
        CommandKind.agent_update_rollback,
    ):
        return CommandAuthorizationDecision(
            allowed=operator.role == OperatorRole.admin,
            policy=(
                "agent_self_update"
                if kind in {
                    CommandKind.agent_self_update,
                    CommandKind.agent_update_rollback,
                }
                else "service_process"
                if kind in {
                    CommandKind.control_service,
                    CommandKind.terminate_process,
                }
                else "power_operation"
                if kind in {
                    CommandKind.reboot,
                    CommandKind.shutdown,
                    CommandKind.cancel_power_action,
                }
                else "event_log_query"
                if kind == CommandKind.query_event_log
                else "package_management"
                if kind == CommandKind.install_packages
                else "software_deployment"
                if kind == CommandKind.deploy_software
                else "privileged_remediation"
            ),
            reason=(
                "administrator_role_allowed"
                if operator.role == OperatorRole.admin
                else "administrator_role_required"
            ),
        )

    scope = operator.script_execution_scope
    scope_id = operator.script_execution_scope_id
    if scope is None:
        return CommandAuthorizationDecision(
            allowed=False,
            policy="script_permission",
            reason="script_permission_missing",
        )

    matches = (
        scope == ScriptExecutionScope.global_
        or (scope == ScriptExecutionScope.site and scope_id == site_id)
        or (
            scope == ScriptExecutionScope.agent
            and agent_id is not None
            and scope_id == agent_id
        )
    )
    return CommandAuthorizationDecision(
        allowed=matches,
        policy="script_permission",
        reason=(
            "script_permission_scope_allowed"
            if matches
            else "script_permission_scope_mismatch"
        ),
        permission_scope=scope,
        permission_scope_id=scope_id,
    )


def decision_audit_detail(
    decision: CommandAuthorizationDecision,
    *,
    operator: Operator,
    agent: Agent | None = None,
    site_id: str | None = None,
    kind: CommandKind,
) -> dict:
    """Safe accountable metadata for allow/deny events; never includes payload.

    Pass the target ``agent``, or ``site_id`` alone for a whole-site target.
    """
    return {
        "operator_id": operator.id,
        "operator_role": operator.role.value,
        "kind": kind.value,
        "site_id": agent.site_id if agent is not None else site_id,
        "policy": decision.policy,
        "reason": decision.reason,
        "permission_scope": (
            decision.permission_scope.value
            if decision.permission_scope is not None
            else None
        ),
        "permission_scope_id": decision.permission_scope_id,
    }
