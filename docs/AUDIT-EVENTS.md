# NodeLink audit-event contracts

This is the authoritative producer inventory and stored-detail contract for the
tamper-evident audit chain. It completes issue #115's requirement that every
event producer be reviewed, bounded, and documented.

`audit.record` calls `sanitize_audit_detail` before it allocates a sequence
number, hashes content, or adds an `AuditEvent` to the database. The boundary:

- rejects an unregistered action;
- requires the exact top-level fields listed below (missing or extra fields
  fail);
- rejects non-string keys, nested producer objects, nested arrays, bytes,
  unsupported objects, non-finite numbers, oversized strings, and oversized
  lists;
- redacts PEM private keys, JWTs, and credential-labelled values in readable
  scalar fields; and
- converts operator/agent-controlled prose to a UTF-8 SHA-256 plus byte count.

The last rule retains correlation evidence without making arbitrary prose
permanent. A field such as `reason` becomes `reason_sha256` and
`reason_bytes`; its plaintext is never hashed into or stored in the chain.
Public evidence needed for accountability and independent verification—actor,
action, target IDs, policy decision codes, nonces, key IDs, timestamps, counts,
and SHA-256/Merkle roots—remains readable.

## Registered actions

| Action | Producer | Stored detail fields |
|---|---|---|
| `agent.enrolled` | `api/agents.py` enrollment | `hostname_sha256`, `hostname_bytes`, `agent_name_sha256`, `agent_name_bytes`, `os_sha256`, `os_bytes`, `architecture`, `site_id`, `environment`, `command_envelope_version`, `supported_command_envelope_versions`, `public_key_supplied` |
| `agent.enrollment_failed` | `api/agents.py` rejected enrollment | `reason`, `hostname_sha256`, `hostname_bytes`, `agent_name_sha256`, `agent_name_bytes` |
| `agent.credential_renewed` | `api/agents.py` credential renewal | `credential_fingerprint`, `credential_generation` |
| `agent.credential_reattached` | `api/agents.py` bounded recovery of a lapsed active credential | `credential_fingerprint`, `credential_generation` |
| `agent.credential_renewal_rejected` | `api/agents.py` credential renewal | `reason` |
| `agent.command_envelope_capabilities_changed` | `api/agents.py` heartbeat | `previous`, `current` |
| `agent.version_changed` | `api/agents.py` heartbeat | `previous`, `current` |
| `agent.route_changed` | `api/agents.py` heartbeat; server-observed ingress path changed (#87) | `previous`, `current`, `region` |
| `agent.offline` | `core/tasks.py` offline sweep | `last_seen_at` |
| `agent.quarantined` | `api/management.py` trust transition | `previous_trust_state`, `trust_state`, `reason_sha256`, `reason_bytes` |
| `agent.restored` | `api/management.py` trust transition | `previous_trust_state`, `trust_state`, `reason_sha256`, `reason_bytes` |
| `agent.revoked` | `api/management.py` trust transition | `previous_trust_state`, `trust_state`, `reason_sha256`, `reason_bytes` |
| `agent.commands_expired_on_revoke` | `api/management.py` revoke cleanup | `command_ids` |
| `shell_session.opened` | `api/shell_sessions.py` session open (issue #61) | `session_id`, `capability_version`, `output_bytes_limit`, `absolute_deadline`, `idle_deadline` |
| `shell_session.viewed` | `api/shell_sessions.py` session status read | `session_id`, `status` |
| `shell_session.activated` | `api/shell_sessions.py` authenticated agent attach | `session_id`, `capability_version` |
| `shell_session.denied` | `api/shell_sessions.py` fail-closed open refusal | `session_id`, `reason`, `policy`, `trust_state` |
| `shell_session.closed` | `api/shell_sessions.py` operator close | `session_id`, `status`, `reason`, `output_bytes_total`, `frames_in`, `frames_out` |
| `shell_session.timed_out` | `core/tasks.py` shell session sweep | `session_id`, `reason`, `output_bytes_total`, `frames_in`, `frames_out` |
| `shell_session.failed` | `api/shell_sessions.py` fail-closed transport/process/output termination | `session_id`, `reason`, `output_bytes_total`, `output_bytes_limit`, `frames_in`, `frames_out` |
| `support_chat.opened` | `core/support_chat.py` new conversation, end-user or technician-initiated (issue #237) | `conversation_id`, `opened_by`, `message_count` |
| `support_chat.token_minted` | `core/support_chat.py` chat credential issued on open, refresh, or technician launch; the token itself is never recorded | `conversation_id`, `reason`, `token_expires_at`, `message_count` |
| `support_chat.notice_acknowledged` | `api/support_chat.py` end user acknowledged the recording and retention notice | `conversation_id`, `notice_version`, `message_count` |
| `support_chat.technician_joined` | `core/support_chat.py` a technician's first reply in a conversation | `conversation_id`, `message_count` |
| `support_chat.closed` | `core/support_chat.py` technician close; invalidates the chat token | `conversation_id`, `reason`, `message_count` |
| `ticket.created` | `core/support_tickets.py` an end user submitted a ticket with a single-use intake token (issue #350); the subject, description, submitter username, and intake token are never recorded | `ticket_id`, `ticket_number`, `intake_id` |
| `meshcentral.launch_requested` | `api/meshcentral.py` authorized remote-desktop launch record created (issue #62) | `launch_id`, `agent_id`, `meshcentral_node_id`, `mapping_id` |
| `meshcentral.session_launched` | `api/meshcentral.py` MeshCentral minted a scoped single-device access URL | `launch_id`, `agent_id`, `meshcentral_node_id`, `mapping_id`, `expires_at`, `meshcentral_session_ref`, `reason_sha256`, `reason_bytes` |
| `meshcentral.launch_denied` | `api/meshcentral.py` fail-closed launch refusal | `launch_id`, `agent_id`, `reason`, `policy`, `trust_state` |
| `meshcentral.launch_failed` | `api/meshcentral.py` MeshCentral unavailable/rejected the mint | `launch_id`, `agent_id`, `meshcentral_node_id`, `reason` |
| `meshcentral.session_closed` | `api/meshcentral.py` operator close (best-effort MeshCentral revoke) | `launch_id`, `agent_id`, `meshcentral_node_id`, `status`, `reason_sha256`, `reason_bytes` |
| `meshcentral.mapping_created` | `api/management.py` admin creates a manual agent-to-node mapping | `mapping_id`, `agent_id`, `meshcentral_node_id`, `origin` |
| `meshcentral.mapping_deleted` | `api/management.py` admin deletes a mapping | `mapping_id`, `agent_id`, `meshcentral_node_id` |
| `meshcentral.mapping_synced` | `api/management.py` reconciliation run summary (counts only) | `reconciled`, `active`, `stale`, `unmapped`, `conflict` |
| `meshcentral.mapping_stale` | `api/management.py` reconciliation aged a mapping | `mapping_id`, `agent_id`, `meshcentral_node_id`, `previous_state`, `state` |
| `audit.anchored` | `api/management.py` local anchor creation | `anchor_id`, `merkle_root`, `event_count` |
| `audit_timeline.viewed` | `api/management.py` audit timeline list | `event_type`, `actor_filter`, `agent_id`, `organization_id`, `date_from`, `date_to`, `before_seq`, `page`, `page_size`, `result_count`, `total` |
| `audit_event.viewed` | `api/management.py` audit event detail | `event_id`, `action`, `seq` |
| `inventory.received` | `api/agents.py` inventory submission | `stored_sections`, `unchanged_sections`, `schema_version`, `total_bytes` |
| `inventory.rejected` | `api/agents.py` inventory submission | `reason`, `section`, `byte_size`, `fields` |
| `inventory.viewed` | `api/management.py` inventory view | `sections`, `missing_sections` |
| `inventory.diff_viewed` | `api/management.py` inventory diff | `section`, `from_snapshot`, `to_snapshot` |
| `client_navigation.list_viewed` | `api/management.py` navigation list | `client_count`, `truncated` |
| `client_navigation.client_viewed` | `api/management.py` client view | `client_id` |
| `client_navigation.site_viewed` | `api/management.py` site view | `site_id`, `client_id` |
| `client.created` | `api/management.py` client creation | `client_id`, `name_sha256`, `name_bytes` |
| `site.created` | `api/management.py` site creation | `site_id`, `client_id`, `name_sha256`, `name_bytes` |
| `monitoring_policy.created` | `api/management.py` policy creation | `policy_id`, `scope`, `scope_id`, `enabled`, `check_count`, `name_sha256`, `name_bytes`, `change_note_sha256`, `change_note_bytes` |
| `monitoring_policy.revised` | `api/management.py` policy revision | `policy_id`, `version`, `enabled`, `check_count`, `change_note_sha256`, `change_note_bytes` |
| `monitoring_policy.deleted` | `api/management.py` policy deletion | `policy_id`, `scope`, `scope_id`, `name_sha256`, `name_bytes` |
| `monitoring_policy.viewed` | `api/management.py` policy detail view | `policy_id`, `version`, `check_count`, `revision_count` |
| `patch_approval_policy.created` | `api/management.py` patch policy creation (issue #52) | `policy_id`, `scope`, `scope_id`, `enabled`, `rule_count`, `name_sha256`, `name_bytes`, `change_note_sha256`, `change_note_bytes` |
| `patch_approval_policy.revised` | `api/management.py` patch policy revision | `policy_id`, `version`, `enabled`, `rule_count`, `change_note_sha256`, `change_note_bytes` |
| `patch_approval_policy.deleted` | `api/management.py` patch policy deletion | `policy_id`, `scope`, `scope_id`, `name_sha256`, `name_bytes` |
| `patch_install.gated` | `api/management.py` install_updates approval gate | `policy_id`, `outcome`, `install_all`, `requested`, `approved`, `denied`, `deferred`, `window_required`, `window_present` |
| `patch_install.reboot_authorized` | `api/management.py` signed reboot evidence injected into an approved install (issue #53) | `policy_id`, `reboot_policy`, `delay_seconds`, `requires_no_user`, `window_present`, `user_present` |
| `patch_compliance.viewed` | `api/management.py` patch compliance summary or list view (issue #54) | `client_id`, `site_id`, `state`, `view`, `result_count` |
| `patch_compliance.exported` | `api/management.py` patch compliance CSV/JSON export (issue #54) | `client_id`, `site_id`, `state`, `format`, `row_count` |
| `evidence_bundle.exported` | `api/evidence.py` tenant evidence JSON/CSV/PDF/signed-ZIP download (issues #79/#80) | `bundle_id`, `package_id`, `signing_key_id`, `tenant_id`, `format`, `from_seq`, `through_seq`, `record_count`, `content_sha256` |
| `evidence_vault.stored` | `api/evidence_vault.py` signed package retained in the evidence vault (issue #81) | `record_id`, `tenant_id`, `package_id`, `bundle_id`, `backend`, `sha256`, `size_bytes`, `retention_mode`, `retain_until`, `legal_hold` |
| `evidence_vault.store_failed` | `api/evidence_vault.py` vault write refused or storage unavailable; nothing recorded as retained | `tenant_id`, `package_id`, `backend`, `code` |
| `evidence_vault.retrieved` | `api/evidence_vault.py` digest-checked download of retained bytes | `record_id`, `tenant_id`, `package_id`, `sha256` |
| `evidence_vault.verified` | `api/evidence_vault.py` operator re-verification, or `core/tasks.py` sweep on a transition into a failing state | `record_id`, `tenant_id`, `trigger`, `integrity_state`, `reason` |
| `evidence_vault.deletion_denied` | `api/evidence_vault.py` disposal refused by retention, legal hold, or storage lock | `record_id`, `tenant_id`, `code`, `retain_until` |
| `evidence_vault.deleted` | `api/evidence_vault.py` administrator disposal after retention with no active hold | `record_id`, `tenant_id`, `package_id`, `sha256`, `reason_sha256`, `reason_bytes` |
| `evidence_legal_hold.placed` | `api/evidence_vault.py` record- or tenant-scoped legal hold | `hold_id`, `tenant_id`, `record_id`, `scope`, `reason_sha256`, `reason_bytes`, `covered_records`, `storage_pending` |
| `evidence_legal_hold.released` | `api/evidence_vault.py` legal hold release | `hold_id`, `tenant_id`, `record_id`, `scope`, `reason_sha256`, `reason_bytes`, `covered_records`, `storage_pending` |
| `package_install.gated` | `api/management.py` package install/upgrade gate (issue #55) | `provider`, `operation`, `requested`, `source_present`, `source_digest`, `signer_present` |
| `package_scan.dispatched` | `api/management.py` package discovery dispatch (issue #55) | `provider` |
| `software_deployment.dispatched` | `api/management.py` MSI/EXE deployment dispatch (issue #56) | `installer_type`, `sha256`, `url_sha256`, `argument_count`, `timeout_seconds`, `signer_pinned`, `success_code_override`, `reboot_policy` |
| `wake.requested` | `api/management.py` operator wake of an offline endpoint through same-site wake proxies (issue #369) | `wake_id`, `target_agent_id`, `proxy_agent_ids`, `command_ids`, `mac_count` |
| `wake.decided` | `core/wake.py` wake outcome: `succeeded` on the target's next accepted heartbeat, `no_response` when first read past the timeout | `wake_id`, `target_agent_id`, `status`, `elapsed_seconds` |
| `service_control.dispatched` | `api/management.py` service control dispatch (issue #57) | `action`, `service`, `reason_sha256`, `reason_bytes` |
| `process_terminate.dispatched` | `api/management.py` process termination dispatch (issue #57) | `pid`, `expected_name_present`, `reason_sha256`, `reason_bytes` |
| `agent_update.release_published` | `api/agent_updates.py` signed agent release publication (issue #63) | `release_id`, `version`, `channel`, `platform`, `artifact_sha256`, `artifact_size_bytes`, `artifact_url_sha256`, `min_supported_version`, `signer_pinned`, `manifest_sha256`, `signing_key_id`, `failure_threshold_percent`, `min_attempts_before_halt` |
| `agent_update.rollout_advanced` | `api/agent_updates.py` staged rollout widened (issue #63) | `release_id`, `version`, `channel`, `rollout_percent`, `dispatched`, `truncated` |
| `agent_update.dispatched` | `api/agent_updates.py` signed self-update command queued for one endpoint (issue #63) | `release_id`, `command_id`, `version`, `channel`, `from_version`, `artifact_sha256`, `rollout_bucket` |
| `agent_update.approval_refused` | `api/agent_updates.py` rollout skipped an endpoint whose `agent_self_update` is under an approval policy (issue #292) | `release_id`, `version`, `agent_id`, `policy_id`, `required_approvals` |
| `agent_update.rollout_paused` | `api/agent_updates.py` rollout paused (issue #63) | `release_id`, `rollout_percent` |
| `agent_update.rollout_resumed` | `api/agent_updates.py` rollout resumed (issue #63) | `release_id`, `rollout_percent` |
| `agent_update.rollout_halted` | `api/agent_updates.py` rollout halted by operator or canary rule (issue #63) | `release_id`, `version`, `channel`, `reason`, `rollout_percent` |
| `agent_update.halt_reason_recorded` | `api/agent_updates.py` operator halt justification (issue #63) | `release_id`, `reason_sha256`, `reason_bytes` |
| `agent_update.rollback_dispatched` | `api/management.py` operator-requested rollback to the retained previous build (issue #63) | `reason_sha256`, `reason_bytes`, `expected_current_version`, `current_version` |
| `agent_update.outcome_reported` | `api/agent_updates.py` endpoint post-restart resolution (issue #63) | `release_id`, `command_id`, `status`, `reason`, `from_version`, `to_version`, `observed_version`, `health_attempts`, `recorded` |
| `agent_update.outcome_rejected` | `api/agent_updates.py` endpoint outcome report refused: endpoint not `active`, or a retry conflicting with the resolved attempt (issue #291) | `release_id`, `command_id`, `status`, `rejection`, `trust_state` |
| `monitoring_alert.acknowledged` | `api/management.py` technician acknowledgement | `alert_id`, `generation`, `request_id`, `from_state`, `to_state`, `comment_sha256`, `comment_bytes`, `comment_redacted` |
| `monitoring_alert.assigned` | `api/management.py` technician assignment | `alert_id`, `generation`, `request_id`, `assigned_to_operator_id`, `assigned_to_email_sha256`, `assigned_to_email_bytes`, `comment_sha256`, `comment_bytes`, `comment_redacted` |
| `monitoring_alert.commented` | `api/management.py` technician comment | `alert_id`, `generation`, `request_id`, `state`, `comment_sha256`, `comment_bytes`, `comment_redacted` |
| `monitoring_alert.resolved` | `api/management.py` manual resolution | `alert_id`, `generation`, `request_id`, `from_state`, `to_state`, `comment_sha256`, `comment_bytes`, `comment_redacted` |
| `monitoring_alert_email.retried` | `api/management.py` operator-requested failed-delivery retry | `delivery_id`, `alert_id`, `request_id`, `previous_status`, `recipient_sha256`, `recipient_bytes` |
| `api_token.created` | `api/api_tokens.py` public API token creation (issue #72) | `token_id`, `prefix`, `operator_id`, `client_id`, `role_ceiling`, `client_role_ceiling`, `expires_at`, `name_sha256`, `name_bytes` |
| `api_token.revoked` | `api/api_tokens.py` public API token revocation (issue #72) | `token_id`, `prefix`, `operator_id`, `client_id`, `revoked_by_operator_id` |
| `webhook_endpoint.created` | `api/management.py` endpoint creation | `endpoint_id`, `name_sha256`, `name_bytes`, `url_sha256`, `url_bytes`, `enabled`, `event_types`, `secret_version` |
| `webhook_endpoint.updated` | `api/management.py` endpoint revision | `endpoint_id`, `request_id`, `previous_version`, `version`, `name_sha256`, `name_bytes`, `url_sha256`, `url_bytes`, `enabled`, `event_types` |
| `webhook_endpoint.deleted` | `api/management.py` endpoint soft deletion | `endpoint_id`, `request_id`, `previous_version`, `version`, `name_sha256`, `name_bytes`, `url_sha256`, `url_bytes` |
| `webhook_endpoint.secret_rotated` | `api/management.py` signing-secret rotation | `endpoint_id`, `request_id`, `previous_version`, `version`, `previous_secret_version`, `secret_version` |
| `monitoring_alert_webhook.retried` | `api/management.py` operator-requested failed webhook retry | `delivery_id`, `alert_id`, `endpoint_id`, `request_id`, `previous_status`, `destination_sha256`, `destination_bytes` |
| `script_library.list_viewed` | `api/script_library.py` bounded register read | `page`, `page_size`, `result_count`, `total` |
| `script_library.item_viewed` | `api/script_library.py` item/version-ledger read | `script_id`, `version_count` |
| `script_library.version_viewed` | `api/script_library.py` exact source read | `script_id`, `version`, `content_sha256`, `content_bytes` |
| `script_library.created` | `api/script_library.py` stable identity and v1 draft | `script_id`, `version`, `language`, `content_sha256`, `content_bytes`, `tags`, `supported_platforms`, `parameter_count`, `name_sha256`, `name_bytes` |
| `script_library.version_created` | `api/script_library.py` immutable version append | `script_id`, `version`, `language`, `content_sha256`, `content_bytes`, `tags`, `supported_platforms`, `parameter_count` |
| `script_library.parameter_values_prepared` | `api/script_library.py` encrypted per-run parameter values | `script_id`, `version`, `parameter_value_set_id`, `request_id`, `provided_keys`, `defaulted_keys`, `secret_keys`, `values_fingerprint`, `expires_at` |
| `script_library.reviewed` | `api/script_library.py` final review | `script_id`, `version`, `state`, `reason_sha256`, `reason_bytes` |
| `script_library.deprecated` | `api/script_library.py` terminal idempotent deprecation | `script_id`, `request_id`, `previous_record_version`, `record_version`, `reason_sha256`, `reason_bytes` |
| `community.publisher_created` | `api/community_packages.py` publisher namespace registration | `publisher_id`, `slug` |
| `community.publisher_key_added` | `api/community_packages.py` Ed25519 public key registration | `publisher_id`, `key_id`, `fingerprint` |
| `community.publisher_key_revoked` | `api/community_packages.py` terminal key revocation | `publisher_id`, `key_id`, `fingerprint`, `request_id`, `reason_sha256`, `reason_bytes` |
| `community.publisher_revoked` | `api/community_packages.py` terminal idempotent publisher revocation | `publisher_id`, `slug`, `request_id`, `reason_sha256`, `reason_bytes` |
| `community.catalog_viewed` | `api/community_packages.py` bounded catalog read | `page`, `page_size`, `result_count`, `total` |
| `community.version_viewed` | `api/community_packages.py` exact signed source read | `package_id`, `package_version_id`, `version`, `content_sha256` |
| `community.submission_refused` | `api/community_packages.py` tampered/forged/unauthorized submission (committed despite refusal) | `code`, `publisher_sha256`, `publisher_bytes`, `name_sha256`, `name_bytes`, `version_sha256`, `version_bytes`, `key_id`, `content_sha256` |
| `community.submitted` | `api/community_packages.py` verified immutable version submission | `package_id`, `package_version_id`, `qualified_name`, `version`, `manifest_sha256`, `content_sha256`, `content_bytes`, `key_id`, `capabilities` |
| `community.moderated` | `api/community_packages.py` final moderation (separation of duties) | `package_id`, `package_version_id`, `qualified_name`, `version`, `state`, `capability_escalation`, `reason_sha256`, `reason_bytes` |
| `community.version_revoked` | `api/community_packages.py` terminal version revocation | `package_id`, `package_version_id`, `qualified_name`, `version`, `request_id`, `reason_sha256`, `reason_bytes` |
| `community.installed` | `api/community_packages.py` install into the script library | `install_id`, `package_version_id`, `qualified_name`, `version`, `script_id`, `script_version_id`, `capabilities`, `request_id` |
| `community.updated` | `api/community_packages.py` forward update (appends a library version) | `install_id`, `package_version_id`, `qualified_name`, `version`, `previous_version`, `script_id`, `script_version_id`, `capabilities`, `request_id` |
| `community.rolled_back` | `api/community_packages.py` rollback (appends a library version with older content) | `install_id`, `package_version_id`, `qualified_name`, `version`, `previous_version`, `script_id`, `script_version_id`, `capabilities`, `request_id` |
| `community.dispatch_refused` | `api/management.py` dispatch and `core/scheduler.py` scheduled run trust refusal | `source`, `code`, `kind`, `script_version_id`, `package_version_id`, `agent_id` |
| `maintenance_window.created` | `api/management.py` maintenance-window creation | `maintenance_window_id`, `scope`, `scope_id`, `starts_at`, `ends_at`, `name_sha256`, `name_bytes` |
| `maintenance_window.deleted` | `api/management.py` maintenance-window deletion | `maintenance_window_id`, `scope`, `scope_id`, `name_sha256`, `name_bytes` |
| `command.authorization_allowed` | `api/management.py` dispatch policy, including power-operation role decisions | `operator_id`, `operator_role`, `kind`, `site_id`, `policy`, `reason`, `permission_scope`, `permission_scope_id` |
| `command.authorization_denied` | `api/management.py` dispatch policy; `api/scheduled_tasks.py` schedule create refused (issue #384; no `agent_id` for a site target) | `operator_id`, `operator_role`, `kind`, `site_id`, `policy`, `reason`, `permission_scope`, `permission_scope_id` |
| `command.completed` | `api/agents.py` result acceptance | `command_id`, `kind`, `exit_code`, `status`, `agent_completed_at`, `stdout_truncated`, `stderr_truncated`, `stdout_total_bytes`, `stderr_total_bytes` |
| `command.dispatched` | `api/management.py` signed dispatch; power intent is durable here before pickup | `command_id`, `kind`, `payload_keys`, `envelope_version`, `schema_version`, `issued_at`, `expires_at`, `nonce`, `signing_key_id`, `envelope_sha256`, `script_version_id`, `script_parameter_value_set_id` |
| `command.result_pending` | `api/agents.py` durable-result notice | `command_id`, `kind`, `agent_completed_at` |
| `event_log_query.dispatched` | `api/management.py` event log query dispatch (issue #58) | `channel`, `tier`, `time_window_seconds`, `max_events`, `provider_filter`, `level_filter`, `event_id_filter`, `paginated` |
| `command_detail.viewed` | `api/management.py` sensitive result view | `command_id`, `status` |
| `command_detail.access_denied` | `api/management.py` privileged remediation detail denial | `command_id`, `kind`, `operator_role`, `reason` |
| `endpoint_detail.viewed` | `api/management.py` endpoint detail | `history_hours`, `history_limit`, `history_count`, `history_truncated`, `script_execution_allowed` |
| `endpoint_list.viewed` | `api/management.py` endpoint list | `client_id`, `site_id`, `status`, `search`, `sort`, `direction`, `page`, `page_size`, `result_count` |
| `enrollment_token.created` | `api/management.py` token creation | `site_id`, `name_sha256`, `name_bytes`, `expires_at`, `max_uses`, `has_hostname_restriction`, `has_agent_name_restriction`, `labels` |
| `enrollment_token.revoked` | `api/management.py` token revocation | `site_id`, `reason_sha256`, `reason_bytes` |
| `installer_package.created` | `api/management.py` personalized installer download | `site_id`, `download_id`, `enrollment_token_id`, `artifact_version`, `artifact_sha256`, `token_expires_at` |
| `installer_package.rejected` | `api/management.py` personalized installer download | `site_id`, `reason` |
| `operator.script_permission_changed` | `api/auth.py` permission grant/change | `operator_id`, `operator_role`, `previous_scope`, `previous_scope_id`, `new_scope`, `new_scope_id`, `reason_sha256`, `reason_bytes` |
| `operator.script_permission_revoked` | `api/auth.py` permission revoke | `operator_id`, `operator_role`, `previous_scope`, `previous_scope_id`, `reason_sha256`, `reason_bytes` |
| `operator.created` | `api/auth.py` operator creation | `operator_id`, `operator_role`, `email_sha256`, `email_bytes` |
| `operator.role_changed` | `api/auth.py` global-role change | `operator_id`, `previous_role`, `new_role`, `script_permission_revoked`, `reason_sha256`, `reason_bytes` |
| `operator.status_changed` | `api/auth.py` disable/re-enable | `operator_id`, `previous_disabled`, `new_disabled`, `reason_sha256`, `reason_bytes` |
| `operator.tokens_revoked` | `api/auth.py` token-generation bump | `operator_id`, `by` |
| `operator.password_reset` | `core/password_reset.py` out-of-band reset via `scripts/reset_password.py` | `operator_id`, `sessions_revoked`, `mfa_reset`, `credentials_revoked`, `recovery_codes_invalidated`, `by` |
| `operator.session_started` | `api/auth.py` sign-in opening a tracked session (#69) | `operator_id`, `session_id`, `auth_methods`, `break_glass` |
| `operator.session_revoked` | `api/admin_sessions.py` self, other-devices, or administrative session revocation (#69) | `operator_id`, `session_id`, `by`, `reason_sha256`, `reason_bytes`, `session_count` |
| `break_glass.account_created` | `api/admin_sessions.py` emergency credential provisioned (#69); the credential itself is never recorded | `account_id`, `operator_id`, `label_sha256`, `label_bytes`, `credential_fingerprint`, `reason_sha256`, `reason_bytes` |
| `break_glass.credential_rotated` | `api/admin_sessions.py` emergency credential rotated (#69) | `account_id`, `label_sha256`, `label_bytes`, `previous_fingerprint`, `credential_fingerprint`, `reason_sha256`, `reason_bytes` |
| `break_glass.account_state_changed` | `api/admin_sessions.py` emergency credential disabled or re-enabled (#69) | `account_id`, `label_sha256`, `label_bytes`, `disabled`, `reason_sha256`, `reason_bytes` |
| `break_glass.activated` | `api/admin_sessions.py` emergency access used (#69) — the loudest event in the system | `account_id`, `activation_id`, `operator_id`, `session_id`, `label_sha256`, `label_bytes`, `credential_fingerprint`, `reason_sha256`, `reason_bytes` |
| `break_glass.activation_failed` | `api/admin_sessions.py` refused activation (#69); `reason` is a coded value, never the submitted credential | `reason` |
| `break_glass.activation_reviewed` | `api/admin_sessions.py` activation signed off (#69) | `activation_id`, `account_id`, `note_sha256`, `note_bytes` |
| `operator.tenant_membership_granted` | `api/auth.py` client-membership grant (#66) | `operator_id`, `client_id`, `previous_role`, `new_role`, `reason_sha256`, `reason_bytes` |
| `operator.tenant_membership_revoked` | `api/auth.py` client-membership revoke (#66) | `operator_id`, `client_id`, `previous_role`, `reason_sha256`, `reason_bytes` |
| `operator.platform_admin_changed` | `api/auth.py` platform-admin toggle (#66) | `operator_id`, `previous`, `new`, `reason_sha256`, `reason_bytes` |
| `relay_region.created` | `api/relays.py` platform admin created a relay region (#87) | `region_id`, `code`, `name` |
| `relay_region.status_changed` | `api/relays.py` region active/draining/disabled (#87) | `region_id`, `previous`, `current` |
| `relay.registered` | `api/relays.py` relay registered as `pending` (#87) | `relay_id`, `region_id`, `name`, `base_url`, `pin_count` |
| `relay.status_changed` | `api/relays.py` relay activated, drained, or revoked (#87) | `relay_id`, `previous`, `current` |
| `relay.key_registered` | `api/relays.py` relay public key registered, step-up required (#87) | `relay_id`, `key_id`, `public_key_sha256`, `not_after` |
| `relay.key_retired` | `api/relays.py` relay key retired (#87) | `relay_id`, `key_id` |
| `relay.key_revoked` | `api/relays.py` relay key revoked, step-up required (#87) | `relay_id`, `key_id`, `reason_sha256`, `reason_bytes` |
| `relay.forward_refused` | `core/relays.py` a registered relay's forward was refused; at most one row per relay and reason per minute (#87) | `relay_id`, `key_id`, `reason`, `path`, `suppressed_count` |
| `tenant.region_policy_set` | `api/relays.py` tenant ingress-residency policy set or cleared (#87) | `client_id`, `region_id`, `mode`, `previous_region_id`, `previous_mode` |
| `tenant.retention_policy_set` | `core/retention_policy.py` tenant retention overrides replaced, admin + `client_admin` + step-up (#88); `values`/`previous_values` align with `categories`, `null` = inherit | `client_id`, `version`, `previous_version`, `categories`, `values`, `previous_values` |
| `tenant.retention_policy_cleared` | `core/retention_policy.py` every tenant retention override cleared back to inherit (#88) | `client_id`, `version`, `previous_version`, `categories`, `previous_values` |
| `retention.purged` | `core/retention.py` deletion proof for one table of one tenant in one sweep; `ids_sha256` is SHA-256 over the affected primary keys sorted ascending, each followed by a newline; no content is recorded (#88) | `client_id`, `category`, `table`, `operation`, `cutoff`, `keep_per_section`, `policy_version`, `policy_source`, `rows`, `dependent_rows`, `ids_sha256`, `truncated` |
| `retention.purge_suspended` | `core/retention.py` a tenant-wide legal hold suspended all pruning for the tenant this sweep (#88) | `client_id`, `reason`, `policy_version` |
| `retention.purge_failed` | `core/retention.py` a tenant's purge failed and was rolled back; only the exception class is recorded; the next sweep retries (#88) | `client_id`, `error_class`, `policy_version` |
| `retention.sweep_completed` | `core/retention.py` one retention sweep finished, with per-class totals (#88) | `swept_at`, `tenants`, `tenants_suspended`, `tenants_failed`, `heartbeats_deleted`, `command_outputs_cleared`, `command_records_deleted`, `inventory_snapshots_deleted`, `alerts_deleted`, `notifications_deleted`, `check_results_deleted`, `support_chat_conversations_deleted`, `relay_receipts_deleted` |
| `tenant.access_denied` | `api/management.py` cross-tenant dispatch attempt (#66); `api/tenant_access.py` reach for another client's scheduled task (#385). `resource` is `command` or `scheduled_task`, `resource_id` the agent or task id, `agent_id` null for a site-targeted task | `operator_id`, `resource`, `resource_id`, `agent_id`, `client_id` |
| `mfa.second_factor_required` | `api/auth.py` login that stopped at the password step | `operator_id`, `enrollment_required`, `methods` |
| `mfa.credential_registered` | `api/mfa.py` WebAuthn enrolment | `operator_id`, `credential_id`, `name_sha256`, `name_bytes`, `algorithm`, `aaguid`, `attestation_format`, `backup_eligible` |
| `mfa.credential_renamed` | `api/mfa.py` device rename | `operator_id`, `credential_id`, `previous_name_sha256`, `previous_name_bytes`, `new_name_sha256`, `new_name_bytes` |
| `mfa.credential_revoked` | `api/mfa.py` device revoke | `operator_id`, `credential_id`, `name_sha256`, `name_bytes`, `reason_sha256`, `reason_bytes`, `by` |
| `mfa.authentication_failed` | `api/mfa.py` refused ceremony; `reason` is a coded rule name, never a submitted value | `operator_id`, `method`, `reason` |
| `mfa.authentication_succeeded` | `api/mfa.py` accepted assertion | `operator_id`, `credential_id`, `method`, `purpose` |
| `mfa.step_up_succeeded` | `api/mfa.py` re-assertion for a sensitive operation | `operator_id`, `credential_id` |
| `mfa.recovery_codes_generated` | `api/mfa.py` recovery batch mint; the codes themselves are never recorded | `operator_id`, `batch_id`, `code_count` |
| `mfa.recovery_code_used` | `api/mfa.py` recovery login; which code was spent is deliberately not recorded | `operator_id`, `codes_remaining` |
| `mfa.email_code_sent` | `api/mfa.py` email one-time code dispatched; the code is never recorded, and `destination` is masked | `operator_id`, `purpose`, `destination` |
| `mfa.email_code_send_failed` | `api/mfa.py` delivery refused by the provider; `reason` is a coded fault, never provider prose | `operator_id`, `purpose`, `reason` |
| `mfa.email_factor_verified` | `api/mfa.py` email factor enrolment completed | `operator_id`, `destination` |
| `mfa.email_factor_removed` | `api/mfa.py` email factor removed; step-up gated | `operator_id`, `reason_sha256`, `reason_bytes`, `by` |
| `mfa.reset` | `api/mfa.py` administrative MFA reset after device loss | `operator_id`, `credentials_revoked`, `recovery_codes_invalidated`, `reason_sha256`, `reason_bytes`, `by` |
| `scheduled_task.created` | `api/scheduled_tasks.py` task schedule creation | `scheduled_task_id`, `name_sha256`, `name_bytes`, `target_type`, `target_id`, `cron_expression`, `timezone`, `next_run_at`, `actor`, `actor_user_id`, `source_ip`, `user_agent` |
| `scheduled_task.updated` | `api/scheduled_tasks.py` task schedule update; a payload change is evidenced only by SHA-256 digests of the canonical JSON before and after | `scheduled_task_id`, `name_sha256`, `name_bytes`, `enabled`, `next_run_at`, `payload_changed`, `previous_payload_sha256`, `payload_sha256`, `actor`, `actor_user_id`, `source_ip`, `user_agent` |
| `scheduled_task.deleted` | `api/scheduled_tasks.py` task schedule deletion | `scheduled_task_id`, `name_sha256`, `name_bytes`, `target_type`, `target_id`, `actor`, `actor_user_id`, `source_ip`, `user_agent` |
| `scheduled_task.toggled` | `api/scheduled_tasks.py` task schedule enable/disable | `scheduled_task_id`, `name_sha256`, `name_bytes`, `enabled`, `actor`, `actor_user_id`, `source_ip`, `user_agent` |
| `scheduled_task.manually_triggered` | `api/scheduled_tasks.py` manual run-now trigger | `scheduled_task_id`, `name_sha256`, `name_bytes`, `dispatched_count`, `actor`, `actor_user_id`, `source_ip`, `user_agent` |
| `scheduled_task.dispatched` | `core/scheduler.py` cron dispatch tick | `scheduled_task_id`, `scheduled_task_name_sha256`, `scheduled_task_name_bytes`, `command_id`, `kind`, `target_type`, `target_id` |
| `scheduled_task.misfire_skipped` | `core/scheduler.py` misfire handling | `scheduled_task_id`, `scheduled_task_name_sha256`, `scheduled_task_name_bytes`, `scheduled_for`, `detected_at` |
| `approval_policy.created` | `api/approvals.py` approval policy written (issue #64) | `policy_id`, `name_sha256`, `name_bytes`, `scope`, `scope_id`, `command_kinds`, `required_approvals`, `request_ttl_seconds`, `enabled`, `emergency_override_allowed` |
| `approval_policy.updated` | `api/approvals.py` approval policy terms changed | `policy_id`, `name_sha256`, `name_bytes`, `scope`, `scope_id`, `previous_command_kinds`, `command_kinds`, `previous_required_approvals`, `required_approvals`, `previous_request_ttl_seconds`, `request_ttl_seconds`, `previous_enabled`, `enabled`, `previous_emergency_override_allowed`, `emergency_override_allowed` |
| `approval_policy.deleted` | `api/approvals.py` approval policy removed | `policy_id`, `name_sha256`, `name_bytes`, `scope`, `scope_id`, `command_kinds`, `required_approvals` |
| `approval_request.created` | `api/approvals.py` sensitive command proposed for approval | `approval_request_id`, `kind`, `agent_id`, `client_id`, `site_id`, `policy_id`, `required_approvals`, `payload_keys`, `payload_sha256`, `status`, `reason_sha256`, `reason_bytes`, `expires_at` |
| `approval_request.denied` | `api/approvals.py` request refused: requester not authorized for the command | `kind`, `agent_id`, `policy`, `reason` |
| `approval_request.decision_recorded` | `api/approvals.py` one identity's approve/reject | `approval_request_id`, `kind`, `agent_id`, `client_id`, `site_id`, `policy_id`, `required_approvals`, `payload_keys`, `payload_sha256`, `status`, `decision`, `reason_sha256`, `reason_bytes`, `approvals_recorded` |
| `approval_request.decision_denied` | `api/approvals.py` refused verdict (self-approval, duplicate, lapsed, ineligible) | `approval_request_id`, `kind`, `agent_id`, `client_id`, `site_id`, `policy_id`, `required_approvals`, `payload_keys`, `payload_sha256`, `status`, `decision`, `reason` |
| `approval_request.cancelled` | `api/approvals.py` request withdrawn by requester or tenant admin | `approval_request_id`, `kind`, `agent_id`, `client_id`, `site_id`, `policy_id`, `required_approvals`, `payload_keys`, `payload_sha256`, `status`, `reason_sha256`, `reason_bytes`, `cancelled_by_requester` |
| `approval_request.expired` | `api/approvals.py`, `api/management.py` lazy expiry of a lapsed request | `approval_request_id`, `kind`, `agent_id`, `client_id`, `site_id`, `policy_id`, `required_approvals`, `payload_keys`, `payload_sha256`, `status` |
| `approval_gate.allowed` | `api/management.py` dispatch spent an approval, or a justified emergency override standing in for one (issue #65, `reason` = `emergency_override_satisfied`, empty `approver_operator_ids`) | `kind`, `agent_id`, `policy_id`, `required_approvals`, `approval_request_id`, `emergency_override_id`, `reason`, `payload_sha256`, `approver_operator_ids` |
| `approval_gate.denied` | `api/management.py` fail-closed dispatch refusal under an approval policy | `kind`, `agent_id`, `policy_id`, `required_approvals`, `approval_request_id`, `emergency_override_id`, `reason` |
| `scheduled_task.approval_refused` | `core/scheduler.py` unattended run refused: kind is under an approval policy | `scheduled_task_id`, `scheduled_task_name_sha256`, `scheduled_task_name_bytes`, `kind`, `agent_id`, `policy_id`, `required_approvals` |
| `scheduled_task.authorization_refused` | `core/scheduler.py` unattended run refused for one agent: the task's creator, as they stand at fire time, may not run its kind there (scope revoked or narrowed, role demoted, or `policy` = `schedule_creator` with `reason` `creator_missing`/`creator_disabled`; issue #384) | `scheduled_task_id`, `agent_id`, `kind`, `policy`, `reason` |
| `emergency_override.activated` | `api/emergency_overrides.py` one person took sole responsibility for a governed command (issue #65) | `emergency_override_id`, `kind`, `agent_id`, `client_id`, `site_id`, `policy_id`, `required_approvals`, `payload_keys`, `payload_sha256`, `status`, `justification_sha256`, `justification_bytes`, `expires_at` |
| `emergency_override.denied` | `api/emergency_overrides.py` activation refused: no policy, policy not opted in, insufficient tenant role, or the activator may not run the command | `kind`, `agent_id`, `policy_id`, `reason` |
| `emergency_override.notified` | `api/emergency_overrides.py` activation notice accepted by the email provider | `emergency_override_id`, `kind`, `agent_id`, `client_id`, `site_id`, `policy_id`, `required_approvals`, `payload_keys`, `payload_sha256`, `status`, `recipient_count` |
| `emergency_override.notification_failed` | `api/emergency_overrides.py` activation notice not sent; the override stands and the queue flags it | `emergency_override_id`, `kind`, `agent_id`, `client_id`, `site_id`, `policy_id`, `required_approvals`, `payload_keys`, `payload_sha256`, `status`, `recipient_count`, `error` |
| `emergency_override.expired` | `api/emergency_overrides.py`, `api/management.py` deadline passed on read or use | `emergency_override_id`, `kind`, `agent_id`, `client_id`, `site_id`, `policy_id`, `required_approvals`, `payload_keys`, `payload_sha256`, `status` |
| `emergency_override.revoked` | `api/emergency_overrides.py` unspent override withdrawn by the activator or a tenant admin | `emergency_override_id`, `kind`, `agent_id`, `client_id`, `site_id`, `policy_id`, `required_approvals`, `payload_keys`, `payload_sha256`, `status`, `reason_sha256`, `reason_bytes`, `revoked_by_activator` |
| `emergency_override.reviewed` | `api/emergency_overrides.py` post-hoc sign-off by a tenant or platform admin who is not the activator | `emergency_override_id`, `kind`, `agent_id`, `client_id`, `site_id`, `policy_id`, `required_approvals`, `payload_keys`, `payload_sha256`, `status`, `note_sha256`, `note_bytes` |


`server/tests/test_redaction.py` parses the production source and compares every
literal producer (plus the typed trust-transition helper) with
`AUDIT_DETAIL_SCHEMAS`. A new action without a schema, sample, and documentation
fails the test suite. The same suite attempts to inject nested sentinel
credentials into every action, verifies that no rejected append consumes a
sequence number, persists one valid event for every action, and then verifies
the complete hash chain and its Merkle anchor over the stored safe form.

## Compatibility and recovery

This policy changes only new event input. Existing rows retain their original
canonical detail and continue to verify under their recorded hash schema. No
database migration or history rewrite is performed.

If a deployment fails after adding or changing a producer, treat an
`AuditDetailError` as a contract mismatch: stop that operation, correct the
producer/schema/documentation together, and deploy forward. Never bypass the
boundary or edit historical audit rows.
# Assistant investigation

`assistant.activity` stores only `conversation_id`, `run_id`, `tool`, and
`outcome`. Existing event columns identify the operator (`actor_user_id`), client
(`organization_id`) and authorized endpoint (`agent_id`) where applicable.
Unknown tools are recorded as `rejected`, never as raw model-supplied names.
Prompts, answers, provider errors, credentials and tool bodies are excluded.
