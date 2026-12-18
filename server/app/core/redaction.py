# SPDX-License-Identifier: AGPL-3.0-only
"""Central, deterministic redaction boundary for audit detail and diagnostics.

Two related problems, one module:

* **Audit events (issue #115).** `audit.record` runs every action and ``detail``
  through :func:`sanitize_audit_detail` before sequence allocation, hashing, or
  persistence. Exact action/field schemas reject producer drift and malformed
  input; credential shapes are redacted and arbitrary prose is digest-only.
  The policy is deterministic, so chain and anchor verification stay
  reproducible over the stored safe representation.

* **Logs / diagnostics / errors (issue #112).** :func:`scrub_text` removes
  credential-shaped substrings from free text before it reaches a log line or
  an API error body.

A design constraint is specific to this codebase: audit detail legitimately
carries high-entropy *public* values—Merkle roots and event hashes (64 hex
chars), replay nonces (URL-safe base64, the same shape as bearer tokens), and
envelope digests. Exact per-action schemas distinguish those reviewed fields
from unclassified input; public evidence is preserved while unknown fields are
rejected.

:func:`scrub_text` has no verification obligation, so it is allowed to
over-redact and casts a wider net (bearer headers, ``key=value`` secrets, PEM,
JWTs).
"""
from __future__ import annotations

import hashlib
import math
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

REDACTED = "[redacted]"
_TOO_DEEP = "[redacted:too-deep]"

# Recursion guard. Mirrors the 16-level envelope nesting limit's intent: bound
# the work and fail closed (redact) rather than recurse without limit.
_MAX_DEPTH = 64

# Audit producers are intentionally much more constrained than the generic
# recursive redactor. No production event currently needs nested objects, and
# accepting arbitrary object graphs would create an easy place for a future
# producer to hide an unclassified credential.
_MAX_AUDIT_STRING_BYTES = 4096
_MAX_AUDIT_LIST_ITEMS = 1000


class AuditDetailError(ValueError):
    """An audit action or detail failed the fail-closed producer policy."""


@dataclass(frozen=True)
class AuditDetailSchema:
    """Exact top-level input contract for one audit action.

    ``digest_fields`` are accepted as strings but never stored verbatim. Their
    UTF-8 SHA-256 and byte count are stored instead, retaining correlation and
    accountability without committing operator/agent-controlled prose to the
    immutable audit chain.
    """

    fields: frozenset[str]
    digest_fields: frozenset[str] = frozenset()

    @property
    def stored_fields(self) -> frozenset[str]:
        stored = set(self.fields - self.digest_fields)
        for field in self.digest_fields:
            stored.update((f"{field}_sha256", f"{field}_bytes"))
        return frozenset(stored)


def _schema(
    *fields: str,
    digest_fields: tuple[str, ...] = (),
) -> AuditDetailSchema:
    schema = AuditDetailSchema(frozenset(fields), frozenset(digest_fields))
    if not schema.digest_fields <= schema.fields:
        raise ValueError("digest fields must be part of the audit schema")
    return schema


# Every production audit producer is represented here. ``sanitize_audit_detail``
# rejects unknown actions and any field drift, so adding or changing a producer
# requires an explicit, reviewable policy update.
AUDIT_DETAIL_SCHEMAS: dict[str, AuditDetailSchema] = {
    "assistant.activity": _schema("conversation_id", "run_id", "tool", "outcome"),
    # Public API tokens (issue #72). The plaintext and its hash never reach
    # the log; the display prefix is non-secret by construction.
    "api_token.created": _schema(
        "token_id", "prefix", "operator_id", "client_id", "role_ceiling",
        "client_role_ceiling", "expires_at", "name", digest_fields=("name",),
    ),
    "api_token.revoked": _schema(
        "token_id", "prefix", "operator_id", "client_id", "revoked_by_operator_id",
    ),
    "agent.enrolled": _schema(
        "hostname",
        "agent_name",
        "os",
        "architecture",
        "site_id",
        "environment",
        "command_envelope_version",
        "supported_command_envelope_versions",
        "public_key_supplied",
        digest_fields=("hostname", "agent_name", "os"),
    ),
    "agent.enrollment_failed": _schema(
        "reason",
        "hostname",
        "agent_name",
        digest_fields=("hostname", "agent_name"),
    ),
    "agent.credential_renewed": _schema(
        "credential_fingerprint", "credential_generation"
    ),
    # Bounded recovery of a lapsed current bearer (issue #223). The action is
    # distinct from both enrollment and routine renewal; detail remains the
    # same secret-free credential lineage metadata.
    "agent.credential_reattached": _schema(
        "credential_fingerprint", "credential_generation"
    ),
    # Non-secret reason a renewal was refused (e.g. rotation_nonce_reused),
    # issue #125. Never carries a token or nonce value, only the coded reason.
    "agent.credential_renewal_rejected": _schema("reason"),
    "agent.command_envelope_capabilities_changed": _schema(
        "previous",
        "current",
    ),
    # Running agent build changed between beats (issue #179). Both values are
    # bounded, non-secret build identifiers, so they stay readable — that is
    # what makes an unexpected downgrade auditable.
    "agent.version_changed": _schema("previous", "current"),
    "agent.offline": _schema("last_seen_at"),
    "agent.quarantined": _schema(
        "previous_trust_state",
        "trust_state",
        "reason",
        digest_fields=("reason",),
    ),
    "agent.restored": _schema(
        "previous_trust_state",
        "trust_state",
        "reason",
        digest_fields=("reason",),
    ),
    "agent.revoked": _schema(
        "previous_trust_state",
        "trust_state",
        "reason",
        digest_fields=("reason",),
    ),
    "agent.commands_expired_on_revoke": _schema("command_ids"),
    # Interactive shell session lifecycle (issue #61). Metadata only — the
    # streamed input and output bytes are sensitive like command output and are
    # never recorded in an audit detail, a log line, or an error message.
    "shell_session.opened": _schema(
        "session_id",
        "capability_version",
        "output_bytes_limit",
        "absolute_deadline",
        "idle_deadline",
    ),
    "shell_session.viewed": _schema("session_id", "status"),
    "shell_session.activated": _schema("session_id", "capability_version"),
    "shell_session.denied": _schema(
        "session_id",
        "reason",
        "policy",
        "trust_state",
    ),
    "shell_session.closed": _schema(
        "session_id",
        "status",
        "reason",
        "output_bytes_total",
        "frames_in",
        "frames_out",
    ),
    "shell_session.timed_out": _schema(
        "session_id",
        "reason",
        "output_bytes_total",
        "frames_in",
        "frames_out",
    ),
    "shell_session.failed": _schema(
        "session_id",
        "reason",
        "output_bytes_total",
        "output_bytes_limit",
        "frames_in",
        "frames_out",
    ),
    # Support chat lifecycle (issue #237). Identifiers, counts, reason codes,
    # and versions only — message bodies, subjects, and chat tokens never enter
    # the chain, so transcripts can age out under retention while the record
    # that a conversation happened is kept.
    "support_chat.opened": _schema("conversation_id", "opened_by", "message_count"),
    "support_chat.token_minted": _schema(
        "conversation_id", "reason", "token_expires_at", "message_count"
    ),
    "support_chat.notice_acknowledged": _schema(
        "conversation_id", "notice_version", "message_count"
    ),
    "support_chat.technician_joined": _schema("conversation_id", "message_count"),
    "support_chat.closed": _schema("conversation_id", "reason", "message_count"),
    # Support tickets (issue #350). Identifiers only: a subject, description,
    # submitter username, or intake token never enters the chain.
    "ticket.created": _schema("ticket_id", "ticket_number", "intake_id"),
    # MeshCentral remote-desktop launch lifecycle (issue #62). Metadata only —
    # the minted login URL/cookie and MeshCentral admin credential are never
    # recorded in an audit detail, a log line, or an error message. NodeLink's
    # chain covers the launch *decision*, not MeshCentral's in-session activity.
    "meshcentral.launch_requested": _schema(
        "launch_id", "agent_id", "meshcentral_node_id", "mapping_id"
    ),
    "meshcentral.session_launched": _schema(
        "launch_id",
        "agent_id",
        "meshcentral_node_id",
        "mapping_id",
        "expires_at",
        "meshcentral_session_ref",
        "reason",
        digest_fields=("reason",),
    ),
    "meshcentral.launch_denied": _schema(
        "launch_id", "agent_id", "reason", "policy", "trust_state"
    ),
    "meshcentral.launch_failed": _schema(
        "launch_id", "agent_id", "meshcentral_node_id", "reason"
    ),
    "meshcentral.session_closed": _schema(
        "launch_id",
        "agent_id",
        "meshcentral_node_id",
        "status",
        "reason",
        digest_fields=("reason",),
    ),
    "meshcentral.mapping_created": _schema(
        "mapping_id", "agent_id", "meshcentral_node_id", "origin"
    ),
    "meshcentral.mapping_deleted": _schema(
        "mapping_id", "agent_id", "meshcentral_node_id"
    ),
    "meshcentral.mapping_synced": _schema(
        "reconciled", "active", "stale", "unmapped", "conflict"
    ),
    "meshcentral.mapping_stale": _schema(
        "mapping_id", "agent_id", "meshcentral_node_id", "previous_state", "state"
    ),
    "audit.anchored": _schema("anchor_id", "merkle_root", "event_count"),
    # Reading the evidence is itself an auditable act, so the timeline and
    # single-event views record who looked and what they scoped the view to.
    # Free-text filters are recorded as booleans, and ``event_type`` only as a
    # registered action name, so an operator cannot write arbitrary prose into
    # the tamper-evident chain through a query string.
    "audit_timeline.viewed": _schema(
        "event_type",
        "actor_filter",
        "agent_id",
        "organization_id",
        "date_from",
        "date_to",
        "before_seq",
        "page",
        "page_size",
        "result_count",
        "total",
    ),
    "audit_event.viewed": _schema("event_id", "action", "seq"),
    # Inventory payloads carry serials, adapter addresses, and volume labels.
    # Only section names, counts, and sizes reach the permanent chain.
    "inventory.received": _schema(
        "stored_sections",
        "unchanged_sections",
        "schema_version",
        "total_bytes",
    ),
    # "fields" carries only schema locations and rule names from the rejected
    # payload (e.g. "installed.0.description"), never the offending values,
    # which may contain endpoint data.
    "inventory.rejected": _schema("reason", "section", "byte_size", "fields"),
    # Reading inventory is audited like reading the audit log itself: section
    # names only, never the collected values, which include serials, program
    # lists, and encryption state.
    "inventory.viewed": _schema("sections", "missing_sections"),
    "inventory.diff_viewed": _schema("section", "from_snapshot", "to_snapshot"),
    "client_navigation.list_viewed": _schema("client_count", "truncated"),
    "client_navigation.client_viewed": _schema("client_id"),
    "client_navigation.site_viewed": _schema("site_id", "client_id"),
    "client.created": _schema(
        "client_id",
        "name",
        digest_fields=("name",),
    ),
    "site.created": _schema(
        "site_id",
        "client_id",
        "name",
        digest_fields=("name",),
    ),
    "monitoring_policy.created": _schema(
        "policy_id",
        "scope",
        "scope_id",
        "enabled",
        "check_count",
        "name",
        "change_note",
        digest_fields=("name", "change_note"),
    ),
    "monitoring_policy.revised": _schema(
        "policy_id",
        "version",
        "enabled",
        "check_count",
        "change_note",
        digest_fields=("change_note",),
    ),
    "monitoring_policy.deleted": _schema(
        "policy_id",
        "scope",
        "scope_id",
        "name",
        digest_fields=("name",),
    ),
    "monitoring_policy.viewed": _schema(
        "policy_id", "version", "check_count", "revision_count"
    ),
    # Patch approval policies (issue #52). Names and change notes are operator
    # prose and are digest-only; the install gate records only counts and an
    # outcome code, never update titles.
    "patch_approval_policy.created": _schema(
        "policy_id",
        "scope",
        "scope_id",
        "enabled",
        "rule_count",
        "name",
        "change_note",
        digest_fields=("name", "change_note"),
    ),
    "patch_approval_policy.revised": _schema(
        "policy_id",
        "version",
        "enabled",
        "rule_count",
        "change_note",
        digest_fields=("change_note",),
    ),
    "patch_approval_policy.deleted": _schema(
        "policy_id",
        "scope",
        "scope_id",
        "name",
        digest_fields=("name",),
    ),
    "patch_install.gated": _schema(
        "policy_id",
        "outcome",
        "install_all",
        "requested",
        "approved",
        "denied",
        "deferred",
        "window_required",
        "window_present",
    ),
    # Signed reboot evidence injected into an approved install (issue #53).
    "patch_install.reboot_authorized": _schema(
        "policy_id",
        "reboot_policy",
        "delay_seconds",
        "requires_no_user",
        "window_present",
        "user_present",
    ),
    # Package install/upgrade gate decision (issue #55). Package ids and source
    # URLs are never stored as prose: only counts and the accountable SHA-256
    # source digest ride the audit trail.
    "package_install.gated": _schema(
        "provider",
        "operation",
        "requested",
        "source_present",
        "source_digest",
        "signer_present",
    ),
    # Package discovery dispatch (issue #55): what provider was scanned, no results.
    "package_scan.dispatched": _schema(
        "provider",
    ),
    # Software deployment dispatch (issue #56). The source URL is prose and never
    # stored — only its SHA-256 digest and the artifact digest, plus bounds.
    "software_deployment.dispatched": _schema(
        "installer_type",
        "sha256",
        "url_sha256",
        "argument_count",
        "timeout_seconds",
        "signer_pinned",
        "success_code_override",
        "reboot_policy",
    ),
    # Wake-on-LAN through same-site wake proxies (issue #369). Identifiers and
    # a count only: the MACs themselves stay in the signed command payload.
    "wake.requested": _schema(
        "wake_id", "target_agent_id", "proxy_agent_ids", "command_ids", "mac_count",
    ),
    "wake.decided": _schema("wake_id", "target_agent_id", "status", "elapsed_seconds"),
    # Windows service control dispatch (issue #57): action, service, reason digest.
    "service_control.dispatched": _schema(
        "action",
        "service",
        "reason",
        digest_fields=("reason",),
    ),
    # Windows process termination dispatch (issue #57): pid, expected_name_present, reason digest.
    "process_terminate.dispatched": _schema(
        "pid",
        "expected_name_present",
        "reason",
        digest_fields=("reason",),
    ),
    # Signed, staged agent self-update (issue #63). Every field here is a
    # bounded, non-secret build or policy identifier, which is exactly what makes
    # an unexpected update or an unexplained rollback auditable. The artifact
    # source URL is operator prose, so only its digest is recorded; the operator
    # halt/rollback reasons are prose too and are stored digest-only.
    "agent_update.release_published": _schema(
        "release_id",
        "version",
        "channel",
        "platform",
        "artifact_sha256",
        "artifact_size_bytes",
        "artifact_url_sha256",
        "min_supported_version",
        "signer_pinned",
        "manifest_sha256",
        "signing_key_id",
        "failure_threshold_percent",
        "min_attempts_before_halt",
    ),
    "agent_update.rollout_advanced": _schema(
        "release_id", "version", "channel", "rollout_percent", "dispatched",
        "truncated",
    ),
    "agent_update.dispatched": _schema(
        "release_id", "command_id", "version", "channel", "from_version",
        "artifact_sha256", "rollout_bucket",
    ),
    # A governed endpoint refused by the rollout (issue #292). Identifiers and
    # counts only, the same shape as scheduled_task.approval_refused.
    "agent_update.approval_refused": _schema(
        "release_id", "version", "agent_id", "policy_id", "required_approvals",
    ),
    "agent_update.rollout_paused": _schema("release_id", "rollout_percent"),
    "agent_update.rollout_resumed": _schema("release_id", "rollout_percent"),
    "agent_update.rollout_halted": _schema(
        "release_id", "version", "channel", "reason", "rollout_percent",
    ),
    "agent_update.halt_reason_recorded": _schema(
        "release_id", "reason", digest_fields=("reason",),
    ),
    "agent_update.rollback_dispatched": _schema(
        "reason", "expected_current_version", "current_version",
        digest_fields=("reason",),
    ),
    # The endpoint's post-restart resolution. Coded reasons only — the agent
    # never sends prose here, and the schema is what enforces that.
    "agent_update.outcome_reported": _schema(
        "release_id", "command_id", "status", "reason", "from_version",
        "to_version", "observed_version", "health_attempts", "recorded",
    ),
    # A report refused because the endpoint is not active or because it
    # contradicts an already-resolved attempt (issue #291). Coded values only.
    "agent_update.outcome_rejected": _schema(
        "release_id", "command_id", "status", "rejection", "trust_state",
    ),
    "patch_compliance.viewed": _schema(
        "client_id", "site_id", "state", "view", "result_count",
    ),
    "patch_compliance.exported": _schema(
        "client_id", "site_id", "state", "format", "row_count",
    ),
    "evidence_bundle.exported": _schema(
        "bundle_id",
        "package_id",
        "signing_key_id",
        "tenant_id",
        "format",
        "from_seq",
        "through_seq",
        "record_count",
        "content_sha256",
    ),
    # Evidence vault (issue #81). Identifiers, digests, and states only; the
    # free-text disposal/hold reasons are digested, never stored verbatim.
    "evidence_vault.stored": _schema(
        "record_id", "tenant_id", "package_id", "bundle_id", "backend", "sha256",
        "size_bytes", "retention_mode", "retain_until", "legal_hold",
    ),
    "evidence_vault.store_failed": _schema("tenant_id", "package_id", "backend", "code"),
    "evidence_vault.retrieved": _schema("record_id", "tenant_id", "package_id", "sha256"),
    "evidence_vault.verified": _schema(
        "record_id", "tenant_id", "trigger", "integrity_state", "reason",
    ),
    "evidence_vault.deletion_denied": _schema("record_id", "tenant_id", "code", "retain_until"),
    "evidence_vault.deleted": _schema(
        "record_id", "tenant_id", "package_id", "sha256", "reason",
        digest_fields=("reason",),
    ),
    "evidence_legal_hold.placed": _schema(
        "hold_id", "tenant_id", "record_id", "scope", "reason", "covered_records",
        "storage_pending", digest_fields=("reason",),
    ),
    "evidence_legal_hold.released": _schema(
        "hold_id", "tenant_id", "record_id", "scope", "reason", "covered_records",
        "storage_pending", digest_fields=("reason",),
    ),
    "monitoring_alert.acknowledged": _schema(
        "alert_id", "generation", "request_id", "from_state", "to_state",
        "comment", "comment_redacted", digest_fields=("comment",),
    ),
    "monitoring_alert.assigned": _schema(
        "alert_id", "generation", "request_id", "assigned_to_operator_id",
        "assigned_to_email", "comment", "comment_redacted",
        digest_fields=("assigned_to_email", "comment"),
    ),
    "monitoring_alert.commented": _schema(
        "alert_id", "generation", "request_id", "state", "comment",
        "comment_redacted", digest_fields=("comment",),
    ),
    "monitoring_alert.resolved": _schema(
        "alert_id", "generation", "request_id", "from_state", "to_state",
        "comment", "comment_redacted", digest_fields=("comment",),
    ),
    "monitoring_alert_email.retried": _schema(
        "delivery_id", "alert_id", "request_id", "previous_status", "recipient",
        digest_fields=("recipient",),
    ),
    "webhook_endpoint.created": _schema(
        "endpoint_id", "name", "url", "enabled", "event_types",
        "secret_version", digest_fields=("name", "url"),
    ),
    "webhook_endpoint.updated": _schema(
        "endpoint_id", "request_id", "previous_version", "version", "name",
        "url", "enabled", "event_types", digest_fields=("name", "url"),
    ),
    "webhook_endpoint.deleted": _schema(
        "endpoint_id", "request_id", "previous_version", "version", "name",
        "url", digest_fields=("name", "url"),
    ),
    "webhook_endpoint.secret_rotated": _schema(
        "endpoint_id", "request_id", "previous_version", "version",
        "previous_secret_version", "secret_version",
    ),
    "monitoring_alert_webhook.retried": _schema(
        "delivery_id", "alert_id", "endpoint_id", "request_id",
        "previous_status", "destination", digest_fields=("destination",),
    ),
    "script_library.list_viewed": _schema(
        "page", "page_size", "result_count", "total"
    ),
    "script_library.item_viewed": _schema("script_id", "version_count"),
    "script_library.version_viewed": _schema(
        "script_id", "version", "content_sha256", "content_bytes"
    ),
    "script_library.created": _schema(
        "script_id", "version", "language", "content_sha256", "content_bytes",
        "tags", "supported_platforms", "parameter_count", "name",
        digest_fields=("name",),
    ),
    "script_library.version_created": _schema(
        "script_id", "version", "language", "content_sha256", "content_bytes",
        "tags", "supported_platforms", "parameter_count",
    ),
    "script_library.parameter_values_prepared": _schema(
        "script_id", "version", "parameter_value_set_id", "request_id",
        "provided_keys", "defaulted_keys", "secret_keys",
        "values_fingerprint", "expires_at",
    ),
    "script_library.reviewed": _schema(
        "script_id", "version", "state", "reason", digest_fields=("reason",),
    ),
    "script_library.review_refused": _schema("script_id", "version", "code"),
    "script_library.deprecated": _schema(
        "script_id", "request_id", "previous_record_version", "record_version",
        "reason", digest_fields=("reason",),
    ),
    # Moderated community script repository (issue #74). Script content,
    # signatures, and moderator prose are never stored; digests are.
    "community.publisher_created": _schema("publisher_id", "slug"),
    "community.publisher_key_added": _schema("publisher_id", "key_id", "fingerprint"),
    "community.publisher_key_revoked": _schema(
        "publisher_id", "key_id", "fingerprint", "request_id", "reason",
        digest_fields=("reason",),
    ),
    "community.publisher_revoked": _schema(
        "publisher_id", "slug", "request_id", "reason", digest_fields=("reason",),
    ),
    "community.catalog_viewed": _schema("page", "page_size", "result_count", "total"),
    "community.version_viewed": _schema(
        "package_id", "package_version_id", "version", "content_sha256"
    ),
    # Refused submissions carry unauthenticated identity claims, so the
    # claimed publisher/name/version are digested rather than stored.
    "community.submission_refused": _schema(
        "code", "publisher", "name", "version", "key_id", "content_sha256",
        digest_fields=("publisher", "name", "version"),
    ),
    "community.submitted": _schema(
        "package_id", "package_version_id", "qualified_name", "version",
        "manifest_sha256", "content_sha256", "content_bytes", "key_id",
        "capabilities",
    ),
    "community.moderated": _schema(
        "package_id", "package_version_id", "qualified_name", "version", "state",
        "capability_escalation", "reason", digest_fields=("reason",),
    ),
    "community.version_revoked": _schema(
        "package_id", "package_version_id", "qualified_name", "version",
        "request_id", "reason", digest_fields=("reason",),
    ),
    "community.installed": _schema(
        "install_id", "package_version_id", "qualified_name", "version",
        "script_id", "script_version_id", "capabilities", "request_id",
    ),
    "community.updated": _schema(
        "install_id", "package_version_id", "qualified_name", "version",
        "previous_version", "script_id", "script_version_id", "capabilities",
        "request_id",
    ),
    "community.rolled_back": _schema(
        "install_id", "package_version_id", "qualified_name", "version",
        "previous_version", "script_id", "script_version_id", "capabilities",
        "request_id",
    ),
    "community.dispatch_refused": _schema(
        "source", "code", "kind", "script_version_id", "package_version_id",
        "agent_id",
    ),
    "maintenance_window.created": _schema(
        "maintenance_window_id",
        "scope",
        "scope_id",
        "starts_at",
        "ends_at",
        "name",
        digest_fields=("name",),
    ),
    "maintenance_window.deleted": _schema(
        "maintenance_window_id",
        "scope",
        "scope_id",
        "name",
        digest_fields=("name",),
    ),
    "command.authorization_allowed": _schema(
        "operator_id",
        "operator_role",
        "kind",
        "site_id",
        "policy",
        "reason",
        "permission_scope",
        "permission_scope_id",
    ),
    "command.authorization_denied": _schema(
        "operator_id",
        "operator_role",
        "kind",
        "site_id",
        "policy",
        "reason",
        "permission_scope",
        "permission_scope_id",
    ),
    "command.completed": _schema(
        "command_id",
        "kind",
        "exit_code",
        "status",
        "agent_completed_at",
        "stdout_truncated",
        "stderr_truncated",
        "stdout_total_bytes",
        "stderr_total_bytes",
    ),
    "command.dispatched": _schema(
        "command_id",
        "kind",
        "payload_keys",
        "envelope_version",
        "schema_version",
        "issued_at",
        "expires_at",
        "nonce",
        "signing_key_id",
        "envelope_sha256",
        # Run provenance (issue #50): script-library origin of the run, or NULL
        # for an ad-hoc command. Plain ids, never secret-bearing values.
        "script_version_id",
        "script_parameter_value_set_id",
    ),
    "command.result_pending": _schema(
        "command_id",
        "kind",
        "agent_completed_at",
    ),
    # Bounded Windows event log query (issue #58). Records the minimum-necessary
    # scope of the read — channel, tier, filters, and bounds — never any event
    # contents. v1 is metadata-only, so there is no free text to digest here.
    "event_log_query.dispatched": _schema(
        "channel",
        "tier",
        "time_window_seconds",
        "max_events",
        "provider_filter",
        "level_filter",
        "event_id_filter",
        "paginated",
    ),
    # Approval workflows and two-person authorization (issue #64). The whole
    # family shares one discipline: identities, ids, counts, and the binding
    # digest are stored plainly because they are the evidence; the proposed
    # command's payload never appears, only its key names and SHA-256; and every
    # operator-written justification is digested, never stored verbatim.
    "approval_policy.created": _schema(
        "policy_id",
        "name",
        "scope",
        "scope_id",
        "command_kinds",
        "required_approvals",
        "request_ttl_seconds",
        "enabled",
        "emergency_override_allowed",
        digest_fields=("name",),
    ),
    "approval_policy.updated": _schema(
        "policy_id",
        "name",
        "scope",
        "scope_id",
        "previous_command_kinds",
        "command_kinds",
        "previous_required_approvals",
        "required_approvals",
        "previous_request_ttl_seconds",
        "request_ttl_seconds",
        "previous_enabled",
        "enabled",
        "previous_emergency_override_allowed",
        "emergency_override_allowed",
        digest_fields=("name",),
    ),
    "approval_policy.deleted": _schema(
        "policy_id",
        "name",
        "scope",
        "scope_id",
        "command_kinds",
        "required_approvals",
        digest_fields=("name",),
    ),
    "approval_request.created": _schema(
        "approval_request_id",
        "kind",
        "agent_id",
        "client_id",
        "site_id",
        "policy_id",
        "required_approvals",
        "payload_keys",
        "payload_sha256",
        "status",
        "reason",
        "expires_at",
        digest_fields=("reason",),
    ),
    # A request refused before it was ever created: the would-be requester was
    # not authorized to run the command in the first place.
    "approval_request.denied": _schema("kind", "agent_id", "policy", "reason"),
    "approval_request.decision_recorded": _schema(
        "approval_request_id",
        "kind",
        "agent_id",
        "client_id",
        "site_id",
        "policy_id",
        "required_approvals",
        "payload_keys",
        "payload_sha256",
        "status",
        "decision",
        "reason",
        "approvals_recorded",
        digest_fields=("reason",),
    ),
    # A refused verdict — self-approval, a duplicate, a lapsed request, or an
    # approver who is not (or is no longer) eligible. ``reason`` here is a coded
    # refusal, not operator prose, so it stays readable.
    "approval_request.decision_denied": _schema(
        "approval_request_id",
        "kind",
        "agent_id",
        "client_id",
        "site_id",
        "policy_id",
        "required_approvals",
        "payload_keys",
        "payload_sha256",
        "status",
        "decision",
        "reason",
    ),
    "approval_request.cancelled": _schema(
        "approval_request_id",
        "kind",
        "agent_id",
        "client_id",
        "site_id",
        "policy_id",
        "required_approvals",
        "payload_keys",
        "payload_sha256",
        "status",
        "reason",
        "cancelled_by_requester",
        digest_fields=("reason",),
    ),
    "approval_request.expired": _schema(
        "approval_request_id",
        "kind",
        "agent_id",
        "client_id",
        "site_id",
        "policy_id",
        "required_approvals",
        "payload_keys",
        "payload_sha256",
        "status",
    ),
    # The dispatch-time gate. ``approver_operator_ids`` is the two-person
    # evidence: which identities' authority was still live at execution.
    "approval_gate.allowed": _schema(
        "kind",
        "agent_id",
        "policy_id",
        "required_approvals",
        "approval_request_id",
        "emergency_override_id",
        "reason",
        "payload_sha256",
        "approver_operator_ids",
    ),
    "approval_gate.denied": _schema(
        "kind",
        "agent_id",
        "policy_id",
        "required_approvals",
        "approval_request_id",
        "emergency_override_id",
        "reason",
    ),
    # Justified emergency override (issue #65). Same shape and the same rule
    # as the approval events: identifiers, counts, key names, and the binding
    # digest are stored; the justification, revoke reason, and review note are
    # operator prose and are digested, never stored verbatim.
    "emergency_override.activated": _schema(
        "emergency_override_id",
        "kind",
        "agent_id",
        "client_id",
        "site_id",
        "policy_id",
        "required_approvals",
        "payload_keys",
        "payload_sha256",
        "status",
        "justification",
        "expires_at",
        digest_fields=("justification",),
    ),
    # Refused before a row existed: no policy, policy not opted in, wrong role,
    # or the activator could not run the command anyway. ``reason`` is a code.
    "emergency_override.denied": _schema("kind", "agent_id", "policy_id", "reason"),
    "emergency_override.notified": _schema(
        "emergency_override_id",
        "kind",
        "agent_id",
        "client_id",
        "site_id",
        "policy_id",
        "required_approvals",
        "payload_keys",
        "payload_sha256",
        "status",
        "recipient_count",
    ),
    "emergency_override.notification_failed": _schema(
        "emergency_override_id",
        "kind",
        "agent_id",
        "client_id",
        "site_id",
        "policy_id",
        "required_approvals",
        "payload_keys",
        "payload_sha256",
        "status",
        "recipient_count",
        "error",
    ),
    "emergency_override.expired": _schema(
        "emergency_override_id",
        "kind",
        "agent_id",
        "client_id",
        "site_id",
        "policy_id",
        "required_approvals",
        "payload_keys",
        "payload_sha256",
        "status",
    ),
    "emergency_override.revoked": _schema(
        "emergency_override_id",
        "kind",
        "agent_id",
        "client_id",
        "site_id",
        "policy_id",
        "required_approvals",
        "payload_keys",
        "payload_sha256",
        "status",
        "reason",
        "revoked_by_activator",
        digest_fields=("reason",),
    ),
    "emergency_override.reviewed": _schema(
        "emergency_override_id",
        "kind",
        "agent_id",
        "client_id",
        "site_id",
        "policy_id",
        "required_approvals",
        "payload_keys",
        "payload_sha256",
        "status",
        "note",
        digest_fields=("note",),
    ),
    # A scheduled task whose kind is under an approval policy. Unattended runs
    # cannot obtain two-person authorization at fire time, so they are refused.
    "scheduled_task.approval_refused": _schema(
        "scheduled_task_id",
        "scheduled_task_name",
        "kind",
        "agent_id",
        "policy_id",
        "required_approvals",
        digest_fields=("scheduled_task_name",),
    ),
    # A scheduled run refused because the task's creator no longer holds the
    # role or script scope it needs, or no longer exists (issue #384).
    "scheduled_task.authorization_refused": _schema(
        "scheduled_task_id",
        "agent_id",
        "kind",
        "policy",
        "reason",
    ),
    "command_detail.viewed": _schema("command_id", "status"),
    "command_detail.access_denied": _schema(
        "command_id", "kind", "operator_role", "reason"
    ),
    "endpoint_detail.viewed": _schema(
        "history_hours",
        "history_limit",
        "history_count",
        "history_truncated",
        "script_execution_allowed",
    ),
    "endpoint_list.viewed": _schema(
        "client_id",
        "site_id",
        "status",
        "search",
        "sort",
        "direction",
        "page",
        "page_size",
        "result_count",
    ),
    "enrollment_token.created": _schema(
        "site_id",
        "name",
        "expires_at",
        "max_uses",
        "has_hostname_restriction",
        "has_agent_name_restriction",
        "labels",
        digest_fields=("name",),
    ),
    "enrollment_token.revoked": _schema(
        "site_id",
        "reason",
        digest_fields=("reason",),
    ),
    # Personalized installer download (issue #9). Records who packaged what for
    # which site and the verified artifact digest. The minted token's secret is
    # never here — only its id, whose hash lives on the enrollment_tokens row.
    "installer_package.created": _schema(
        "site_id",
        "download_id",
        "enrollment_token_id",
        "artifact_version",
        "artifact_sha256",
        "token_expires_at",
    ),
    # Fail-closed refusal to ship a package (feature disabled, artifact missing,
    # or a digest mismatch). ``reason`` is a coded, non-secret string.
    "installer_package.rejected": _schema("site_id", "reason"),
    "operator.script_permission_changed": _schema(
        "operator_id",
        "operator_role",
        "previous_scope",
        "previous_scope_id",
        "new_scope",
        "new_scope_id",
        "reason",
        digest_fields=("reason",),
    ),
    "operator.script_permission_revoked": _schema(
        "operator_id",
        "operator_role",
        "previous_scope",
        "previous_scope_id",
        "reason",
        digest_fields=("reason",),
    ),
    "operator.created": _schema(
        "operator_id",
        "operator_role",
        "email",
        digest_fields=("email",),
    ),
    "operator.role_changed": _schema(
        "operator_id",
        "previous_role",
        "new_role",
        "script_permission_revoked",
        "reason",
        digest_fields=("reason",),
    ),
    "operator.status_changed": _schema(
        "operator_id",
        "previous_disabled",
        "new_disabled",
        "reason",
        digest_fields=("reason",),
    ),
    # Tenant authorization (issue #66). ``reason`` is operator prose, kept
    # digest-only; the remaining fields are ids and coded role/flag strings.
    "operator.tenant_membership_granted": _schema(
        "operator_id",
        "client_id",
        "previous_role",
        "new_role",
        "reason",
        digest_fields=("reason",),
    ),
    "operator.tenant_membership_revoked": _schema(
        "operator_id",
        "client_id",
        "previous_role",
        "reason",
        digest_fields=("reason",),
    ),
    "operator.platform_admin_changed": _schema(
        "operator_id",
        "previous",
        "new",
        "reason",
        digest_fields=("reason",),
    ),
    # A cross-tenant mutation/dispatch attempt that failed closed. ``resource``
    # is a coded string (e.g. "command"); ids are opaque.
    # Multi-region relays (issue #87).
    "relay_region.created": _schema("region_id", "code", "name"),
    "relay_region.status_changed": _schema("region_id", "previous", "current"),
    "relay.registered": _schema(
        "relay_id", "region_id", "name", "base_url", "pin_count"
    ),
    "relay.status_changed": _schema("relay_id", "previous", "current"),
    "relay.key_registered": _schema(
        "relay_id", "key_id", "public_key_sha256", "not_after"
    ),
    "relay.key_retired": _schema("relay_id", "key_id"),
    "relay.key_revoked": _schema("relay_id", "key_id", "reason", digest_fields=("reason",)),
    "relay.forward_refused": _schema(
        "relay_id", "key_id", "reason", "path", "suppressed_count"
    ),
    "tenant.region_policy_set": _schema(
        "client_id", "region_id", "mode", "previous_region_id", "previous_mode"
    ),
    "tenant.retention_policy_set": _schema(
        "client_id", "version", "previous_version", "categories", "values",
        "previous_values",
    ),
    "tenant.retention_policy_cleared": _schema(
        "client_id", "version", "previous_version", "categories", "previous_values"
    ),
    "retention.purged": _schema(
        "client_id", "category", "table", "operation", "cutoff", "keep_per_section",
        "policy_version", "policy_source", "rows", "dependent_rows", "ids_sha256",
        "truncated",
    ),
    "retention.purge_suspended": _schema("client_id", "reason", "policy_version"),
    "retention.purge_failed": _schema("client_id", "error_class", "policy_version"),
    "retention.sweep_completed": _schema(
        "swept_at", "tenants", "tenants_suspended", "tenants_failed",
        "heartbeats_deleted", "command_outputs_cleared", "command_records_deleted",
        "inventory_snapshots_deleted", "alerts_deleted", "notifications_deleted",
        "check_results_deleted", "support_chat_conversations_deleted",
        "relay_receipts_deleted",
    ),
    "agent.route_changed": _schema("previous", "current", "region"),
    "tenant.access_denied": _schema(
        "operator_id",
        "resource",
        "resource_id",
        "agent_id",
        "client_id",
    ),
    "operator.tokens_revoked": _schema("operator_id", "by"),
    # Out-of-band reset from scripts/reset_password.py. Counts only: the new
    # credential, and whether the old one was ever known, are never recorded.
    "operator.password_reset": _schema(
        "operator_id",
        "sessions_revoked",
        "mfa_reset",
        "credentials_revoked",
        "recovery_codes_invalidated",
        "by",
    ),
    # --- Administrative sessions and break-glass (issue #69) ---
    # `session_id` throughout is the session row id, which the owner already
    # holds; it is not a credential and cannot be presented as one. Free-form
    # reasons and review notes are digest-only. Break-glass credentials never
    # appear in any form -- only the domain-separated, non-authenticating
    # fingerprint, which is what lets a reviewer match an event to a sealed
    # envelope without the event carrying anything that could open it.
    "operator.session_started": _schema(
        "operator_id", "session_id", "auth_methods", "break_glass"
    ),
    "operator.session_revoked": _schema(
        "operator_id",
        "session_id",
        "by",
        "reason",
        "session_count",
        digest_fields=("reason",),
    ),
    "break_glass.account_created": _schema(
        "account_id",
        "operator_id",
        "label",
        "credential_fingerprint",
        "reason",
        digest_fields=("label", "reason"),
    ),
    "break_glass.credential_rotated": _schema(
        "account_id",
        "label",
        "previous_fingerprint",
        "credential_fingerprint",
        "reason",
        digest_fields=("label", "reason"),
    ),
    "break_glass.account_state_changed": _schema(
        "account_id",
        "label",
        "disabled",
        "reason",
        digest_fields=("label", "reason"),
    ),
    # The loudest event in the system. Everything needed to investigate is
    # here; nothing that could be replayed to repeat the activation is.
    "break_glass.activated": _schema(
        "account_id",
        "activation_id",
        "operator_id",
        "session_id",
        "label",
        "credential_fingerprint",
        "reason",
        digest_fields=("label", "reason"),
    ),
    # Coded, non-secret refusal. Never echoes the submitted credential.
    "break_glass.activation_failed": _schema("reason"),
    "break_glass.activation_reviewed": _schema(
        "activation_id", "account_id", "note", digest_fields=("note",)
    ),
    # --- Multi-factor authentication (issue #67) ---
    # Nothing in this group may carry a credential. Device names are
    # operator-controlled prose and are digested; recovery codes never appear at
    # all, not even as a digest, because a digest of a low-cardinality human
    # secret is itself an offline attack surface. ``credential_id`` throughout
    # is the credential *row* id (a UUID we mint), never the WebAuthn credential
    # identifier the authenticator produced.
    "mfa.second_factor_required": _schema(
        "operator_id", "enrollment_required", "methods"
    ),
    "mfa.credential_registered": _schema(
        "operator_id",
        "credential_id",
        "name",
        "algorithm",
        "aaguid",
        "attestation_format",
        "backup_eligible",
        digest_fields=("name",),
    ),
    "mfa.credential_renamed": _schema(
        "operator_id",
        "credential_id",
        "previous_name",
        "new_name",
        digest_fields=("previous_name", "new_name"),
    ),
    "mfa.credential_revoked": _schema(
        "operator_id",
        "credential_id",
        "name",
        "reason",
        "by",
        digest_fields=("name", "reason"),
    ),
    # Coded, non-secret ceremony outcome. ``reason`` is a WebAuthnError code
    # (e.g. origin_mismatch, sign_count_regressed) — it names the rule that
    # refused the ceremony and never the value that failed it.
    "mfa.authentication_failed": _schema("operator_id", "method", "reason"),
    "mfa.authentication_succeeded": _schema(
        "operator_id", "credential_id", "method", "purpose"
    ),
    "mfa.step_up_succeeded": _schema("operator_id", "credential_id"),
    # The batch id correlates a generation with the codes later spent from it.
    # It is a server-minted identifier, not derived from any code.
    "mfa.recovery_codes_generated": _schema(
        "operator_id", "batch_id", "code_count"
    ),
    # Deliberately records only that a code was spent and how many remain. Which
    # code was used is not recorded: it would narrow the search space for the
    # remaining ones if the audit log were ever disclosed.
    "mfa.recovery_code_used": _schema("operator_id", "codes_remaining"),
    # Email one-time codes (issue #226). The code itself never appears in any of
    # these, in any form -- not even as a digest. A digest of a six-digit value
    # is trivially reversible by enumeration, so recording one would put a live
    # code in the chain for anyone who later reads it, which is precisely the
    # reasoning that keeps recovery codes out of the chain entirely. What is
    # recorded is the masked destination: enough to review where a code went,
    # not enough to be a mailing list if the log is disclosed.
    "mfa.email_code_sent": _schema("operator_id", "purpose", "destination"),
    "mfa.email_code_send_failed": _schema("operator_id", "purpose", "reason"),
    "mfa.email_factor_verified": _schema("operator_id", "destination"),
    "mfa.email_factor_removed": _schema(
        "operator_id", "reason", "by", digest_fields=("reason",)
    ),
    "mfa.reset": _schema(
        "operator_id",
        "credentials_revoked",
        "recovery_codes_invalidated",
        "reason",
        "by",
        digest_fields=("reason",),
    ),
    "scheduled_task.created": _schema(
        "scheduled_task_id",
        "name",
        "target_type",
        "target_id",
        "cron_expression",
        "timezone",
        "next_run_at",
        "actor",
        "actor_user_id",
        "source_ip",
        "user_agent",
        digest_fields=("name",),
    ),
    # A payload change is evidenced by digests only; the script never reaches
    # the log (issue #383).
    "scheduled_task.updated": _schema(
        "scheduled_task_id",
        "name",
        "enabled",
        "next_run_at",
        "payload_changed",
        "previous_payload_sha256",
        "payload_sha256",
        "actor",
        "actor_user_id",
        "source_ip",
        "user_agent",
        digest_fields=("name",),
    ),
    "scheduled_task.deleted": _schema(
        "scheduled_task_id",
        "name",
        "target_type",
        "target_id",
        "actor",
        "actor_user_id",
        "source_ip",
        "user_agent",
        digest_fields=("name",),
    ),
    "scheduled_task.toggled": _schema(
        "scheduled_task_id",
        "name",
        "enabled",
        "actor",
        "actor_user_id",
        "source_ip",
        "user_agent",
        digest_fields=("name",),
    ),
    "scheduled_task.manually_triggered": _schema(
        "scheduled_task_id",
        "name",
        "dispatched_count",
        "actor",
        "actor_user_id",
        "source_ip",
        "user_agent",
        digest_fields=("name",),
    ),
    "scheduled_task.dispatched": _schema(
        "scheduled_task_id",
        "scheduled_task_name",
        "command_id",
        "kind",
        "target_type",
        "target_id",
        digest_fields=("scheduled_task_name",),
    ),
    "scheduled_task.misfire_skipped": _schema(
        "scheduled_task_id",
        "scheduled_task_name",
        "scheduled_for",
        "detected_at",
        digest_fields=("scheduled_task_name",),
    ),
}


# Substrings that make a mapping key sensitive (matched case-insensitively).
# Curated to avoid colliding with legitimate accountable keys that this
# codebase stores in audit detail: ``signing_key_id``, ``command_public_key``,
# ``payload_keys``, ``nonce``, ``merkle_root``, ``envelope_sha256`` etc. must
# survive, so bare "key", "sig", and "hash" are deliberately NOT here.
_SENSITIVE_KEY_PARTS: tuple[str, ...] = (
    "password",
    "passphrase",
    "secret",
    "token",
    "authorization",
    "bearer",
    "credential",
    "private_key",
    "privatekey",
    "api_key",
    "apikey",
    "session_key",
    "cookie",
)

# A PEM private-key block. Ed25519 signing keys and backup key material are the
# real risk; this catches them regardless of the key they might be filed under.
_PEM_PRIVATE_KEY = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.DOTALL,
)

# A JWT: three base64url segments separated by dots. Operator access tokens are
# JWTs and never belong in audit detail. Nonces (no dots) and hashes (hex, no
# dots) do not match, so this is safe on the audit path.
_JWT = re.compile(r"\b[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\b")

# Sentinel tests and accidentally labelled credentials often reach the boundary
# as a bare string rather than a full JWT/PEM. This narrow marker check is safe
# for audit detail because free-form producer text is digest-only; readable
# strings are identifiers, enum-like codes, timestamps, and public evidence.
_CREDENTIAL_VALUE_MARKER = re.compile(
    r"(?i)(?:password|passphrase|secret|bearer|credential|"
    r"private[-_ ]?key|api[-_ ]?key|access[-_ ]?token|"
    r"agent[-_ ]?token|enrollment[-_ ]?token|session[-_ ]?key)"
)


def is_sensitive_key(key: Any) -> bool:
    """True if *key* names a credential-bearing field."""
    k = str(key).lower()
    return any(part in k for part in _SENSITIVE_KEY_PARTS)


def _redact_scalar_str(value: str) -> str:
    """Redact a credential-shaped or explicitly credential-labelled value."""
    if _PEM_PRIVATE_KEY.search(value):
        return REDACTED
    if _JWT.fullmatch(value):
        return REDACTED
    if _CREDENTIAL_VALUE_MARKER.search(value):
        return REDACTED
    return value


def _redact_value(value: Any, depth: int) -> Any:
    if depth > _MAX_DEPTH:
        return _TOO_DEEP
    if isinstance(value, Mapping):
        return _redact_mapping(value, depth)
    # Strings are a Sequence too — handle before the generic Sequence branch.
    if isinstance(value, str):
        return _redact_scalar_str(value)
    if isinstance(value, (bytes, bytearray)):
        # Bytes are not JSON and could be raw key material; never persist them.
        return REDACTED
    if isinstance(value, Sequence):
        return [_redact_value(v, depth + 1) for v in value]
    # int / float / bool / None: no secret shape, pass through unchanged.
    return value


def _redact_mapping(m: Mapping, depth: int) -> dict:
    out: dict[str, Any] = {}
    for key, value in m.items():
        # str(key) keeps output JSON-stable even if a producer used a non-str
        # key; sort is not needed here because canonical hashing sorts keys.
        skey = str(key)
        if is_sensitive_key(skey):
            out[skey] = REDACTED
        else:
            out[skey] = _redact_value(value, depth + 1)
    return out


def redact_detail(detail: Any) -> dict:
    """Return a deterministically redacted copy of an audit-event ``detail``.

    Always returns a dict so the audit schema stays a mapping. A non-mapping
    (malformed) ``detail`` is wrapped under ``_value`` and redacted, rather than
    trusted or dropped silently.
    """
    if isinstance(detail, Mapping):
        return _redact_mapping(detail, 0)
    return {"_value": _redact_value(detail, 0)}


def _normalize_audit_scalar(value: Any, field: str) -> Any:
    """Validate one producer value and return its deterministic safe form."""
    if value is None or isinstance(value, bool) or isinstance(value, int):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise AuditDetailError(f"audit detail field {field!r} is not finite")
        return value
    if isinstance(value, str):
        if len(value.encode("utf-8")) > _MAX_AUDIT_STRING_BYTES:
            raise AuditDetailError(f"audit detail field {field!r} is too large")
        return _redact_scalar_str(value)
    if isinstance(value, (bytes, bytearray)):
        raise AuditDetailError(f"audit detail field {field!r} may not contain bytes")
    if isinstance(value, Mapping):
        raise AuditDetailError(
            f"audit detail field {field!r} may not contain a nested object"
        )
    if isinstance(value, Sequence):
        if len(value) > _MAX_AUDIT_LIST_ITEMS:
            raise AuditDetailError(f"audit detail field {field!r} has too many items")
        normalized = []
        for item in value:
            if isinstance(item, (Mapping, Sequence)) and not isinstance(item, str):
                raise AuditDetailError(
                    f"audit detail field {field!r} may contain only scalar items"
                )
            normalized.append(_normalize_audit_scalar(item, field))
        return normalized
    raise AuditDetailError(
        f"audit detail field {field!r} has unsupported type "
        f"{type(value).__name__}"
    )


def sanitize_audit_detail(action: str, detail: Any) -> dict:
    """Enforce one action's schema, then return the only form that may be hashed.

    The boundary is intentionally fail closed. Unknown actions, field drift,
    malformed structures, and non-canonical JSON values are rejected before a
    sequence number is allocated or an ``AuditEvent`` is added to the session.
    """
    if not isinstance(action, str):
        raise AuditDetailError("audit action must be a string")
    schema = AUDIT_DETAIL_SCHEMAS.get(action)
    if schema is None:
        raise AuditDetailError(f"unregistered audit action {action!r}")
    if not isinstance(detail, Mapping):
        raise AuditDetailError("audit detail must be a mapping")
    if any(not isinstance(key, str) for key in detail):
        raise AuditDetailError("audit detail keys must be strings")

    actual = frozenset(detail)
    missing = sorted(schema.fields - actual)
    unexpected = sorted(actual - schema.fields)
    if missing or unexpected:
        parts = []
        if missing:
            parts.append(f"missing fields: {missing}")
        if unexpected:
            parts.append(f"unexpected fields: {unexpected}")
        raise AuditDetailError(
            f"audit detail does not match schema for {action!r}: "
            + "; ".join(parts)
        )

    output: dict[str, Any] = {}
    for field in sorted(schema.fields):
        value = detail[field]
        if field in schema.digest_fields:
            if not isinstance(value, str):
                raise AuditDetailError(
                    f"audit digest-only field {field!r} must be a string"
                )
            encoded = value.encode("utf-8")
            if len(encoded) > _MAX_AUDIT_STRING_BYTES:
                raise AuditDetailError(f"audit detail field {field!r} is too large")
            output[f"{field}_sha256"] = hashlib.sha256(encoded).hexdigest()
            output[f"{field}_bytes"] = len(encoded)
        else:
            output[field] = _normalize_audit_scalar(value, field)
    return output


# --- Free-text scrubbing for logs / diagnostics / API errors (issue #112) ---

_BEARER = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]+")
# key=value / key: value / "key": "value" forms where the key *contains* a
# sensitive part (so ``enrollment_token`` and ``backup_passphrase`` match, not
# just bare ``token``). The full key is captured and kept; only the value is
# replaced.
_KV_SECRET = re.compile(
    r"(?i)([\w.-]*(?:"
    + "|".join(re.escape(p) for p in _SENSITIVE_KEY_PARTS)
    + r")[\w.-]*)[\"']?\s*[:=]\s*[\"']?[^\s\"',;}&]+"
)


def scrub_text(text: str) -> str:
    """Remove credential-shaped substrings from free text (log lines, error
    messages, diagnostics). Over-redaction is acceptable here: unlike the audit
    path there is no verification that depends on the exact text."""
    if not text:
        return text
    # Support-chat and ticket-form URLs are bearer credentials, including the
    # short `t` field in a fragment (fragments never go to HTTP access logs,
    # but may be pasted).
    text = re.sub(r"https?://[^\s<>\"']+/(?:chat|ticket)[?#][^\s<>\"']*", REDACTED, text, flags=re.IGNORECASE)
    text = _PEM_PRIVATE_KEY.sub(REDACTED, text)
    text = _BEARER.sub("Bearer " + REDACTED, text)
    text = _JWT.sub(REDACTED, text)

    # The sensitive key is captured as group 1 at the match start; keep it and
    # replace only the value that follows.
    text = _KV_SECRET.sub(lambda m: m.group(1) + "=" + REDACTED, text)
    return text
