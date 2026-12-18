# SPDX-License-Identifier: AGPL-3.0-only
"""Redaction-boundary tests (issues #112 and #115).

Behavior under test:
  - audit detail is redacted by key name across nesting, arrays, and casing
    variants, and malformed (non-dict) detail is handled fail-closed (#115)
  - credential value shapes that never legitimately appear in audit detail
    (PEM private keys, JWTs) are redacted regardless of key (#115)
  - legitimately public high-entropy fields (Merkle roots, event hashes,
    replay nonces, envelope digests) are preserved so chain/anchor
    verification stays reproducible (#115)
  - sentinel secrets seeded into every existing producer's detail shape do not
    survive into the stored/hashed event, and the chain still verifies (#115)
  - free-text scrubbing removes bearer headers, key=value secrets, PEM blocks,
    and JWTs from logs/diagnostics/errors (#112)

Run just this file:  pytest tests/test_redaction.py -q
"""
from __future__ import annotations

import ast
import json
import os
from pathlib import Path

os.environ.setdefault("DATABASE_URL", "sqlite+aiosqlite:///./test_redaction.db")
os.environ.setdefault("DEBUG", "false")
os.environ.setdefault("SECRET_KEY", "test-secret")
os.environ.setdefault("COMMAND_SIGNING_KEY_PATH", "command_signing_key.pem")

import pytest  # noqa: E402
import pytest_asyncio  # noqa: E402

from app.core import anchor, audit  # noqa: E402
from app.core.database import Base, engine, AsyncSessionLocal  # noqa: E402
from app.core.redaction import (  # noqa: E402
    AUDIT_DETAIL_SCHEMAS,
    AuditDetailError,
    REDACTED,
    is_sensitive_key,
    redact_detail,
    sanitize_audit_detail,
    scrub_text,
)
from app.models.models import AuditEvent  # noqa: E402
from sqlalchemy import select  # noqa: E402

# A recognizable sentinel that must never survive redaction where it is secret.
SENTINEL = "nlk-SENTINEL-SECRET-do-not-log-4c8f2a"

# A real-looking Ed25519 private key PEM (structurally valid header/footer).
PEM_KEY = (
    "-----BEGIN PRIVATE KEY-----\n"
    "MC4CAQAwBQYDK2VwBCIEIH" + "A" * 40 + "\n"
    "-----END PRIVATE KEY-----"
)

# A JWT-shaped operator token.
JWT = (
    "eyJhbGciOiJIUzI1NiJ9."
    "eyJzdWIiOiJvcCIsImV4cCI6MjAwMDAwMDAwMH0."
    "abc123DEF456ghi789_-jkl"
)


# --------------------------- pure redaction (#115) ---------------------------


def _contains(obj, needle: str) -> bool:
    return needle in json.dumps(obj)


@pytest.mark.parametrize(
    "key",
    [
        "password", "PASSWORD", "Passphrase", "backup_passphrase",
        "agent_token", "enrollment_token", "bearer", "Authorization",
        "api_key", "session_key", "operator_secret", "cookie",
        "some_credential",
    ],
)
def test_sensitive_keys_are_redacted(key):
    out = redact_detail({key: SENTINEL})
    assert out[key] == REDACTED
    assert not _contains(out, SENTINEL)


@pytest.mark.parametrize(
    "key",
    [
        "signing_key_id", "command_public_key", "command_public_keys",
        "payload_keys", "nonce", "merkle_root", "envelope_sha256",
        "command_id", "agent_id", "seq", "hostname", "kind", "actor",
    ],
)
def test_accountable_keys_are_preserved(key):
    # These are public/accountable and must be hashed as-is for verification.
    out = redact_detail({key: "keep-me-1234567890abcdef"})
    assert out[key] == "keep-me-1234567890abcdef"


def test_nested_and_array_redaction():
    detail = {
        "outer": {
            "password": SENTINEL,
            "list": [{"token": SENTINEL}, {"nonce": "n0nce-value"}],
        },
        "items": [SENTINEL, {"api_key": SENTINEL}],
    }
    out = redact_detail(detail)
    # Every value under a sensitive key is redacted, at any depth / in arrays.
    assert out["outer"]["password"] == REDACTED
    assert out["outer"]["list"][0]["token"] == REDACTED
    assert out["items"][1]["api_key"] == REDACTED
    assert out["outer"]["list"][1]["nonce"] == "n0nce-value"
    # Credential-labelled sentinel values are redacted even when a caller files
    # them under an innocuous key.
    assert out["items"][0] == REDACTED


def test_pem_private_key_redacted_regardless_of_key():
    out = redact_detail({"note": PEM_KEY, "blob": [PEM_KEY]})
    assert out["note"] == REDACTED
    assert out["blob"][0] == REDACTED


def test_jwt_value_redacted_regardless_of_key():
    out = redact_detail({"note": JWT})
    assert out["note"] == REDACTED


def test_nonce_and_hash_shapes_are_not_treated_as_secret():
    # Nonce shares the URL-safe-base64 shape of our bearer tokens; a 64-hex
    # Merkle root/hash looks high-entropy. Neither may be redacted, or anchor
    # verification would break.
    nonce = "Zx9_ab-CD012345defGHIjk"
    root = "a" * 64
    out = redact_detail({"nonce": nonce, "merkle_root": root})
    assert out["nonce"] == nonce
    assert out["merkle_root"] == root


def test_bytes_never_persisted():
    out = redact_detail({"raw": b"secret-bytes"})
    assert out["raw"] == REDACTED


def test_malformed_detail_is_wrapped_not_trusted():
    # The generic recursive helper remains total for diagnostic callers.
    assert redact_detail("just a string") == {"_value": "just a string"}
    assert redact_detail([1, 2, 3]) == {"_value": [1, 2, 3]}
    assert redact_detail(None) == {"_value": None}

    # The audit boundary is stricter: malformed producer input is rejected
    # before hashing/persistence.
    for malformed in ("just a string", [1, 2, 3], None):
        with pytest.raises(AuditDetailError, match="must be a mapping"):
            sanitize_audit_detail("agent.offline", malformed)


def test_deep_structure_is_bounded():
    node = {}
    cur = node
    for _ in range(200):
        cur["child"] = {}
        cur = cur["child"]
    cur["password"] = SENTINEL
    out = redact_detail(node)
    assert not _contains(out, SENTINEL)  # never reached, but never leaked either


def test_scalar_types_pass_through():
    out = redact_detail({"a": 1, "b": True, "c": None, "d": 1.5})
    assert out == {"a": 1, "b": True, "c": None, "d": 1.5}


def test_redaction_is_deterministic():
    detail = {"password": SENTINEL, "outer": {"token": SENTINEL, "id": "x"}}
    assert redact_detail(detail) == redact_detail(detail)


def test_is_sensitive_key():
    assert is_sensitive_key("Agent_Token")
    assert not is_sensitive_key("signing_key_id")
    assert not is_sensitive_key("payload_keys")


# ------------------------- free-text scrubbing (#112) ------------------------


def test_scrub_bearer_header():
    # Both the Bearer rule and the Authorization key=value rule fire; the point
    # is only that the raw token never survives (over-redaction is acceptable).
    out = scrub_text("Authorization: Bearer abc.def-123")
    assert "abc.def-123" not in out
    assert REDACTED in out


def test_scrub_bearer_in_sentence():
    out = scrub_text("sent Bearer " + SENTINEL + " to server")
    assert SENTINEL not in out
    assert "Bearer [redacted]" in out


def test_scrub_kv_secret_forms():
    for form in [
        f"password={SENTINEL}",
        f'"passphrase": "{SENTINEL}"',
        f"enrollment_token: {SENTINEL}",
    ]:
        assert SENTINEL not in scrub_text(form)


def test_scrub_pem_and_jwt():
    assert PEM_KEY.split("\n")[1] not in scrub_text("dump " + PEM_KEY)
    assert JWT not in scrub_text("token " + JWT)


def test_scrub_preserves_ordinary_text():
    msg = "command 7f3a completed exit_code=0 nonce=Zx9_ab-CD01"
    # 'nonce' is not sensitive; exit_code value is numeric and stays.
    assert "command 7f3a completed" in scrub_text(msg)


# ----------------------- end-to-end through audit (#115) ---------------------


@pytest_asyncio.fixture
async def db():
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
        await conn.run_sync(Base.metadata.create_all)
    async with AsyncSessionLocal() as session:
        yield session
    await engine.dispose()


ID1 = "11111111-1111-4111-8111-111111111111"
ID2 = "22222222-2222-4222-8222-222222222222"
ID3 = "33333333-3333-4333-8333-333333333333"

# Exact input shape for every production action. Free-form agent/operator text
# deliberately contains the sentinel and must become digest+byte-count fields.
PRODUCER_DETAILS = {
    "assistant.activity": {"conversation_id": ID1, "run_id": ID2, "tool": "list_endpoints", "outcome": "observed"},
    "api_token.created": {
        "token_id": ID1,
        "prefix": "nlk_AbCdEf",
        "operator_id": ID2,
        "client_id": ID1,
        "role_ceiling": "operator",
        "client_role_ceiling": "client_operator",
        "expires_at": "2026-12-12T00:00:00Z",
        "name": SENTINEL,
    },
    "api_token.revoked": {
        "token_id": ID1,
        "prefix": "nlk_AbCdEf",
        "operator_id": ID2,
        "client_id": ID1,
        "revoked_by_operator_id": ID2,
    },
    "agent.enrolled": {
        "hostname": SENTINEL,
        "agent_name": SENTINEL,
        "os": "windows",
        "architecture": "amd64",
        "site_id": ID1,
        "environment": "production",
        "command_envelope_version": "command-v3",
        "supported_command_envelope_versions": ["command-v3"],
        "public_key_supplied": False,
    },
    "agent.enrollment_failed": {
        "reason": "invalid_token",
        "hostname": SENTINEL,
        "agent_name": SENTINEL,
    },
    "agent.credential_renewed": {
        "credential_fingerprint": "a" * 64,
        "credential_generation": 2,
    },
    "agent.credential_reattached": {
        "credential_fingerprint": "b" * 64,
        "credential_generation": 3,
    },
    "agent.credential_renewal_rejected": {"reason": "rotation_nonce_reused"},
    "agent.command_envelope_capabilities_changed": {
        "previous": ["command-v2"],
        "current": ["command-v3"],
    },
    "agent.version_changed": {"previous": "0.1.3", "current": "0.1.4"},
    "agent.offline": {"last_seen_at": "2026-07-23T00:00:00+00:00"},
    "agent.quarantined": {
        "previous_trust_state": "active",
        "trust_state": "quarantined",
        "reason": SENTINEL,
    },
    "agent.restored": {
        "previous_trust_state": "quarantined",
        "trust_state": "active",
        "reason": SENTINEL,
    },
    "agent.revoked": {
        "previous_trust_state": "active",
        "trust_state": "revoked",
        "reason": SENTINEL,
    },
    "agent.commands_expired_on_revoke": {"command_ids": [ID3]},
    "shell_session.opened": {
        "session_id": ID1,
        "capability_version": "shell-session-v2",
        "output_bytes_limit": 1048576,
        "absolute_deadline": "2026-08-08T00:30:00+00:00",
        "idle_deadline": "2026-08-08T00:05:00+00:00",
    },
    "shell_session.viewed": {"session_id": ID1, "status": "pending"},
    "shell_session.activated": {
        "session_id": ID1,
        "capability_version": "shell-session-v2",
    },
    "shell_session.denied": {
        "session_id": None,
        "reason": "shell_session_unsupported",
        "policy": "capability_gate",
        "trust_state": "active",
    },
    "shell_session.closed": {
        "session_id": ID1,
        "status": "closed",
        "reason": "operator_closed",
        "output_bytes_total": 0,
        "frames_in": 0,
        "frames_out": 0,
    },
    "shell_session.timed_out": {
        "session_id": ID1,
        "reason": "idle_timeout",
        "output_bytes_total": 0,
        "frames_in": 0,
        "frames_out": 0,
    },
    "shell_session.failed": {
        "session_id": ID1,
        "reason": "output_limit",
        "output_bytes_total": 1048576,
        "output_bytes_limit": 1048576,
        "frames_in": 2,
        "frames_out": 128,
    },
    "audit.anchored": {
        "anchor_id": ID1,
        "merkle_root": "c" * 64,
        "event_count": 21,
    },
    "audit_timeline.viewed": {
        "event_type": "agent.enrolled",
        "actor_filter": True,
        "agent_id": ID1,
        "organization_id": ID2,
        "date_from": True,
        "date_to": False,
        "before_seq": 4096,
        "page": 2,
        "page_size": 50,
        "result_count": 50,
        "total": 91,
    },
    "audit_event.viewed": {
        "event_id": ID1,
        "action": "agent.revoked",
        "seq": 42,
    },
    "inventory.received": {
        "stored_sections": ["cpu", "system"],
        "unchanged_sections": ["memory"],
        "schema_version": 1,
        "total_bytes": 4096,
    },
    "inventory.rejected": {
        "reason": "section_schema_invalid",
        "section": "storage",
        "byte_size": 512,
        "fields": ["installed.0.description"],
    },
    "inventory.viewed": {
        "sections": ["cpu", "system"],
        "missing_sections": ["security_tpm"],
    },
    "inventory.diff_viewed": {
        "section": "installed_software",
        "from_snapshot": ID1,
        "to_snapshot": ID2,
    },
    "client_navigation.list_viewed": {
        "client_count": 3,
        "truncated": False,
    },
    "client_navigation.client_viewed": {"client_id": ID1},
    "client_navigation.site_viewed": {"site_id": ID1, "client_id": ID2},
    "client.created": {
        "client_id": ID1,
        "name": SENTINEL,
    },
    "site.created": {
        "site_id": ID1,
        "client_id": ID2,
        "name": SENTINEL,
    },
    "monitoring_policy.created": {
        "policy_id": ID1,
        "scope": "site",
        "scope_id": ID2,
        "enabled": True,
        "check_count": 2,
        "name": SENTINEL,
        "change_note": SENTINEL,
    },
    "monitoring_policy.revised": {
        "policy_id": ID1,
        "version": 2,
        "enabled": True,
        "check_count": 3,
        "change_note": SENTINEL,
    },
    "monitoring_policy.deleted": {
        "policy_id": ID1,
        "scope": "site",
        "scope_id": ID2,
        "name": SENTINEL,
    },
    "monitoring_policy.viewed": {
        "policy_id": ID1,
        "version": 2,
        "check_count": 3,
        "revision_count": 2,
    },
    "patch_approval_policy.created": {
        "policy_id": ID1,
        "scope": "site",
        "scope_id": ID2,
        "enabled": True,
        "rule_count": 3,
        "name": SENTINEL,
        "change_note": SENTINEL,
    },
    "patch_approval_policy.revised": {
        "policy_id": ID1,
        "version": 2,
        "enabled": True,
        "rule_count": 4,
        "change_note": SENTINEL,
    },
    "patch_approval_policy.deleted": {
        "policy_id": ID1,
        "scope": "site",
        "scope_id": ID2,
        "name": SENTINEL,
    },
    "patch_install.gated": {
        "policy_id": ID1,
        "outcome": "denied",
        "install_all": False,
        "requested": 3,
        "approved": 1,
        "denied": 2,
        "deferred": 0,
        "window_required": True,
        "window_present": True,
    },
    "patch_install.reboot_authorized": {
        "policy_id": ID1,
        "reboot_policy": "if_required",
        "delay_seconds": 300,
        "requires_no_user": True,
        "window_present": True,
        "user_present": False,
    },
    "package_install.gated": {
        "provider": "chocolatey",
        "operation": "install",
        "requested": 2,
        "source_present": True,
        "source_digest": "a" * 64,
        "signer_present": True,
    },
    "package_scan.dispatched": {
        "provider": "winget",
    },
    "software_deployment.dispatched": {
        "installer_type": "msi",
        "sha256": "b" * 64,
        "url_sha256": "c" * 64,
        "argument_count": 1,
        "timeout_seconds": 600,
        "signer_pinned": True,
        "success_code_override": False,
        "reboot_policy": "never",
    },
    # Signed, staged agent self-update (issue #63). Operator prose (the halt and
    # rollback reasons) carries the sentinel and must survive only as a digest;
    # everything else is a bounded, non-secret build or policy identifier.
    "agent_update.release_published": {
        "release_id": ID1,
        "version": "0.2.0",
        "channel": "stable",
        "platform": "windows/amd64",
        "artifact_sha256": "d" * 64,
        "artifact_size_bytes": 12_345_678,
        "artifact_url_sha256": "e" * 64,
        "min_supported_version": "0.1.0",
        "signer_pinned": True,
        "manifest_sha256": "f" * 64,
        "signing_key_id": "key-1",
        "failure_threshold_percent": 20,
        "min_attempts_before_halt": 5,
    },
    "agent_update.rollout_advanced": {
        "release_id": ID1,
        "version": "0.2.0",
        "channel": "stable",
        "rollout_percent": 10,
        "dispatched": 3,
        "truncated": False,
    },
    "agent_update.dispatched": {
        "release_id": ID1,
        "command_id": ID3,
        "version": "0.2.0",
        "channel": "stable",
        "from_version": "0.1.0",
        "artifact_sha256": "d" * 64,
        "rollout_bucket": 7,
    },
    "agent_update.approval_refused": {
        "release_id": ID1,
        "version": "0.2.0",
        "agent_id": ID2,
        "policy_id": ID3,
        "required_approvals": 2,
    },
    "agent_update.rollout_paused": {"release_id": ID1, "rollout_percent": 10},
    "agent_update.rollout_resumed": {"release_id": ID1, "rollout_percent": 10},
    "agent_update.rollout_halted": {
        "release_id": ID1,
        "version": "0.2.0",
        "channel": "stable",
        "reason": "failure_threshold_exceeded",
        "rollout_percent": 10,
    },
    "agent_update.halt_reason_recorded": {"release_id": ID1, "reason": SENTINEL},
    "agent_update.rollback_dispatched": {
        "reason": SENTINEL,
        "expected_current_version": "0.2.0",
        "current_version": "0.2.0",
    },
    "agent_update.outcome_reported": {
        "release_id": ID1,
        "command_id": ID3,
        "status": "rolled_back",
        "reason": "health_check_failed",
        "from_version": "0.1.0",
        "to_version": "0.2.0",
        "observed_version": "0.1.0",
        "health_attempts": 1,
        "recorded": True,
    },
    "agent_update.outcome_rejected": {
        "release_id": ID1,
        "command_id": ID3,
        "status": "succeeded",
        "rejection": "agent_not_active",
        "trust_state": "quarantined",
    },
    "wake.requested": {
        "wake_id": ID1,
        "target_agent_id": ID2,
        "proxy_agent_ids": [ID3],
        "command_ids": [ID1],
        "mac_count": 2,
    },
    "wake.decided": {
        "wake_id": ID1,
        "target_agent_id": ID2,
        "status": "no_response",
        "elapsed_seconds": 301,
    },
    "service_control.dispatched": {
        "action": "stop",
        "service": "Spooler",
        "reason": SENTINEL,
    },
    "process_terminate.dispatched": {
        "pid": 1234,
        "expected_name_present": True,
        "reason": SENTINEL,
    },
    "patch_compliance.viewed": {
        "client_id": None,
        "site_id": None,
        "state": None,
        "view": "summary",
        "result_count": 3,
    },
    "patch_compliance.exported": {
        "client_id": None,
        "site_id": ID1,
        "state": "non_compliant",
        "format": "csv",
        "row_count": 5,
    },
    "evidence_bundle.exported": {
        "bundle_id": "e" * 64,
        "package_id": None,
        "signing_key_id": None,
        "tenant_id": ID1,
        "format": "json",
        "from_seq": 1,
        "through_seq": 42,
        "record_count": 120,
        "content_sha256": "f" * 64,
    },
    "evidence_vault.stored": {
        "record_id": ID1,
        "tenant_id": ID2,
        "package_id": "a" * 64,
        "bundle_id": "b" * 64,
        "backend": "s3",
        "sha256": "c" * 64,
        "size_bytes": 4096,
        "retention_mode": "COMPLIANCE",
        "retain_until": "2033-10-21T00:00:00+00:00",
        "legal_hold": False,
    },
    "evidence_vault.store_failed": {
        "tenant_id": ID2,
        "package_id": "a" * 64,
        "backend": "s3",
        "code": "evidence_vault_unavailable",
    },
    "evidence_vault.retrieved": {
        "record_id": ID1,
        "tenant_id": ID2,
        "package_id": "a" * 64,
        "sha256": "c" * 64,
    },
    "evidence_vault.verified": {
        "record_id": ID1,
        "tenant_id": ID2,
        "trigger": "operator",
        "integrity_state": "intact",
        "reason": None,
    },
    "evidence_vault.deletion_denied": {
        "record_id": ID1,
        "tenant_id": ID2,
        "code": "evidence_retention_active",
        "retain_until": "2033-10-21T00:00:00+00:00",
    },
    "evidence_vault.deleted": {
        "record_id": ID1,
        "tenant_id": ID2,
        "package_id": "a" * 64,
        "sha256": "c" * 64,
        "reason": SENTINEL,
    },
    "evidence_legal_hold.placed": {
        "hold_id": ID1,
        "tenant_id": ID2,
        "record_id": None,
        "scope": "tenant",
        "reason": SENTINEL,
        "covered_records": 3,
        "storage_pending": 0,
    },
    "evidence_legal_hold.released": {
        "hold_id": ID1,
        "tenant_id": ID2,
        "record_id": ID3,
        "scope": "record",
        "reason": SENTINEL,
        "covered_records": 1,
        "storage_pending": 1,
    },
    "monitoring_alert.acknowledged": {
        "alert_id": ID1,
        "generation": 1,
        "request_id": "request-12345678",
        "from_state": "open",
        "to_state": "acknowledged",
        "comment": SENTINEL,
        "comment_redacted": False,
    },
    "monitoring_alert.assigned": {
        "alert_id": ID1,
        "generation": 1,
        "request_id": "request-12345679",
        "assigned_to_operator_id": ID2,
        "assigned_to_email": SENTINEL,
        "comment": SENTINEL,
        "comment_redacted": False,
    },
    "monitoring_alert.commented": {
        "alert_id": ID1,
        "generation": 1,
        "request_id": "request-12345680",
        "state": "acknowledged",
        "comment": SENTINEL,
        "comment_redacted": False,
    },
    "monitoring_alert.resolved": {
        "alert_id": ID1,
        "generation": 1,
        "request_id": "request-12345681",
        "from_state": "acknowledged",
        "to_state": "resolved",
        "comment": SENTINEL,
        "comment_redacted": False,
    },
    "monitoring_alert_email.retried": {
        "delivery_id": ID3,
        "alert_id": ID1,
        "request_id": "request-12345682",
        "previous_status": "failed",
        "recipient": SENTINEL,
    },
    "webhook_endpoint.created": {
        "endpoint_id": ID1,
        "name": SENTINEL,
        "url": SENTINEL,
        "enabled": True,
        "event_types": ["opened", "automatic_recovery"],
        "secret_version": 1,
    },
    "webhook_endpoint.updated": {
        "endpoint_id": ID1,
        "request_id": "request-12345683",
        "previous_version": 1,
        "version": 2,
        "name": SENTINEL,
        "url": SENTINEL,
        "enabled": True,
        "event_types": ["opened"],
    },
    "webhook_endpoint.deleted": {
        "endpoint_id": ID1,
        "request_id": "request-12345684",
        "previous_version": 2,
        "version": 3,
        "name": SENTINEL,
        "url": SENTINEL,
    },
    "webhook_endpoint.secret_rotated": {
        "endpoint_id": ID1,
        "request_id": "request-12345685",
        "previous_version": 2,
        "version": 3,
        "previous_secret_version": 1,
        "secret_version": 2,
    },
    "monitoring_alert_webhook.retried": {
        "delivery_id": ID3,
        "alert_id": ID1,
        "endpoint_id": ID2,
        "request_id": "request-12345686",
        "previous_status": "failed",
        "destination": SENTINEL,
    },
    "script_library.list_viewed": {
        "page": 1,
        "page_size": 50,
        "result_count": 3,
        "total": 3,
    },
    "script_library.item_viewed": {
        "script_id": ID1,
        "version_count": 2,
    },
    "script_library.version_viewed": {
        "script_id": ID1,
        "version": 2,
        "content_sha256": "d" * 64,
        "content_bytes": 128,
    },
    "script_library.created": {
        "script_id": ID1,
        "version": 1,
        "language": "powershell",
        "content_sha256": "d" * 64,
        "content_bytes": 128,
        "tags": ["remediation"],
        "supported_platforms": ["windows"],
        "parameter_count": 2,
        "name": SENTINEL,
    },
    "script_library.version_created": {
        "script_id": ID1,
        "version": 2,
        "language": "powershell",
        "content_sha256": "e" * 64,
        "content_bytes": 144,
        "tags": ["remediation"],
        "supported_platforms": ["windows"],
        "parameter_count": 2,
    },
    "script_library.parameter_values_prepared": {
        "script_id": ID1,
        "version": 2,
        "parameter_value_set_id": ID2,
        "request_id": "request-12345687",
        # Only key names and a keyed fingerprint are evidence; a submitted
        # value must never be representable in this schema.
        "provided_keys": ["ServiceName", "ApiToken"],
        "defaulted_keys": ["Attempts"],
        "secret_keys": ["ApiToken"],
        "values_fingerprint": "f" * 64,
        "expires_at": "2026-08-06T10:00:00+00:00",
    },
    "script_library.reviewed": {
        "script_id": ID1,
        "version": 2,
        "state": "approved",
        "reason": SENTINEL,
    },
    "script_library.review_refused": {
        "script_id": ID1,
        "version": 2,
        "code": "review_self_not_permitted",
    },
    "script_library.deprecated": {
        "script_id": ID1,
        "request_id": "request-12345687",
        "previous_record_version": 2,
        "record_version": 3,
        "reason": SENTINEL,
    },
    "community.publisher_created": {"publisher_id": ID1, "slug": "acme"},
    "community.publisher_key_added": {
        "publisher_id": ID1, "key_id": "acme-2026", "fingerprint": "a" * 64,
    },
    "community.publisher_key_revoked": {
        "publisher_id": ID1, "key_id": "acme-2026", "fingerprint": "a" * 64,
        "request_id": "request-12345688", "reason": SENTINEL,
    },
    "community.publisher_revoked": {
        "publisher_id": ID1, "slug": "acme", "request_id": "request-12345689",
        "reason": SENTINEL,
    },
    "community.catalog_viewed": {
        "page": 1, "page_size": 50, "result_count": 1, "total": 1,
    },
    "community.version_viewed": {
        "package_id": ID1, "package_version_id": ID2, "version": "1.0.0",
        "content_sha256": "b" * 64,
    },
    "community.submission_refused": {
        "code": "signature_invalid", "publisher": SENTINEL, "name": SENTINEL,
        "version": SENTINEL, "key_id": "acme-2026", "content_sha256": "b" * 64,
    },
    "community.submitted": {
        "package_id": ID1, "package_version_id": ID2,
        "qualified_name": "acme/temp-cleanup", "version": "1.0.0",
        "manifest_sha256": "c" * 64, "content_sha256": "b" * 64,
        "content_bytes": 120, "key_id": "acme-2026",
        "capabilities": ["platform.windows", "script.run.powershell"],
    },
    "community.moderated": {
        "package_id": ID1, "package_version_id": ID2,
        "qualified_name": "acme/temp-cleanup", "version": "1.0.0",
        "state": "approved", "capability_escalation": ["network.egress"],
        "reason": SENTINEL,
    },
    "community.version_revoked": {
        "package_id": ID1, "package_version_id": ID2,
        "qualified_name": "acme/temp-cleanup", "version": "1.0.0",
        "request_id": "request-12345690", "reason": SENTINEL,
    },
    "community.installed": {
        "install_id": ID1, "package_version_id": ID2,
        "qualified_name": "acme/temp-cleanup", "version": "1.0.0",
        "script_id": ID3, "script_version_id": ID3,
        "capabilities": ["platform.windows", "script.run.powershell"],
        "request_id": "request-12345691",
    },
    "community.updated": {
        "install_id": ID1, "package_version_id": ID2,
        "qualified_name": "acme/temp-cleanup", "version": "1.1.0",
        "previous_version": "1.0.0", "script_id": ID3, "script_version_id": ID3,
        "capabilities": ["platform.windows", "script.run.powershell"],
        "request_id": "request-12345692",
    },
    "community.rolled_back": {
        "install_id": ID1, "package_version_id": ID2,
        "qualified_name": "acme/temp-cleanup", "version": "1.0.0",
        "previous_version": "1.1.0", "script_id": ID3, "script_version_id": ID3,
        "capabilities": ["platform.windows", "script.run.powershell"],
        "request_id": "request-12345693",
    },
    "community.dispatch_refused": {
        "source": "dispatch", "code": "community_package_blocked",
        "kind": "powershell", "script_version_id": ID1,
        "package_version_id": ID2, "agent_id": ID3,
    },
    "maintenance_window.created": {
        "maintenance_window_id": ID3,
        "scope": "client",
        "scope_id": ID2,
        "starts_at": "2026-07-29T00:00:00+00:00",
        "ends_at": "2026-07-29T02:00:00+00:00",
        "name": SENTINEL,
    },
    "maintenance_window.deleted": {
        "maintenance_window_id": ID3,
        "scope": "client",
        "scope_id": ID2,
        "name": SENTINEL,
    },
    "enrollment_token.created": {
        "site_id": ID1,
        "name": SENTINEL,
        "expires_at": "2026-07-29T00:00:00+00:00",
        "max_uses": 1,
        "has_hostname_restriction": True,
        "has_agent_name_restriction": False,
        "labels": ["canary"],
    },
    "enrollment_token.revoked": {
        "site_id": ID1,
        "reason": SENTINEL,
    },
    "installer_package.created": {
        "site_id": ID1,
        "download_id": ID2,
        "enrollment_token_id": ID3,
        "artifact_version": "0.1.2",
        "artifact_sha256": "a" * 64,
        "token_expires_at": "2026-07-29T00:00:00+00:00",
    },
    "installer_package.rejected": {
        "site_id": ID1,
        "reason": "installer_artifact_integrity",
    },
    "command.authorization_allowed": {
        "operator_id": ID1,
        "operator_role": "operator",
        "kind": "powershell",
        "site_id": ID2,
        "policy": "script_permission",
        "reason": "script_permission_scope_allowed",
        "permission_scope": "site",
        "permission_scope_id": ID2,
    },
    "command.authorization_denied": {
        "operator_id": ID1,
        "operator_role": "operator",
        "kind": "powershell",
        "site_id": ID2,
        "policy": "script_permission",
        "reason": "script_permission_missing",
        "permission_scope": None,
        "permission_scope_id": None,
    },
    "command.completed": {
        "command_id": ID3,
        "kind": "powershell",
        "exit_code": 0,
        "status": "succeeded",
        "agent_completed_at": "2026-07-23T00:00:00+00:00",
        "stdout_truncated": False,
        "stderr_truncated": False,
        "stdout_total_bytes": 12,
        "stderr_total_bytes": 0,
    },
    "command.dispatched": {
        "command_id": ID3,
        "kind": "powershell",
        "payload_keys": ["script"],
        "envelope_version": "command-v3",
        "schema_version": 3,
        "issued_at": "2026-07-23T00:00:00Z",
        "expires_at": "2026-07-23T00:05:00Z",
        "nonce": "Zx9_ab-CD012345",
        "signing_key_id": "key-1",
        "envelope_sha256": "b" * 64,
        "script_version_id": None,
        "script_parameter_value_set_id": None,
    },
    # Approval workflows and two-person authorization (issue #64). Names and
    # justifications carry the sentinel: both are operator prose and must leave
    # only a digest behind.
    "approval_policy.created": {
        "policy_id": ID1,
        "name": SENTINEL,
        "scope": "client",
        "scope_id": ID2,
        "command_kinds": ["powershell"],
        "required_approvals": 2,
        "request_ttl_seconds": 3600,
        "enabled": True,
        "emergency_override_allowed": False,
    },
    "approval_policy.updated": {
        "policy_id": ID1,
        "name": SENTINEL,
        "scope": "client",
        "scope_id": ID2,
        "previous_command_kinds": ["powershell"],
        "command_kinds": ["powershell", "shell"],
        "previous_required_approvals": 2,
        "required_approvals": 2,
        "previous_request_ttl_seconds": 3600,
        "request_ttl_seconds": 900,
        "previous_enabled": True,
        "enabled": False,
        "previous_emergency_override_allowed": False,
        "emergency_override_allowed": True,
    },
    "approval_policy.deleted": {
        "policy_id": ID1,
        "name": SENTINEL,
        "scope": "client",
        "scope_id": ID2,
        "command_kinds": ["powershell"],
        "required_approvals": 2,
    },
    "approval_request.created": {
        "approval_request_id": ID1,
        "kind": "powershell",
        "agent_id": ID2,
        "client_id": ID3,
        "site_id": ID1,
        "policy_id": ID2,
        "required_approvals": 2,
        "payload_keys": ["script"],
        "payload_sha256": "c" * 64,
        "status": "pending",
        "reason": SENTINEL,
        "expires_at": "2026-07-23T01:00:00Z",
    },
    "approval_request.denied": {
        "kind": "powershell",
        "agent_id": ID2,
        "policy": "script_permission",
        "reason": "script_permission_missing",
    },
    "approval_request.decision_recorded": {
        "approval_request_id": ID1,
        "kind": "powershell",
        "agent_id": ID2,
        "client_id": ID3,
        "site_id": ID1,
        "policy_id": ID2,
        "required_approvals": 2,
        "payload_keys": ["script"],
        "payload_sha256": "c" * 64,
        "status": "approved",
        "decision": "approve",
        "reason": SENTINEL,
        "approvals_recorded": 2,
    },
    "approval_request.decision_denied": {
        "approval_request_id": ID1,
        "kind": "powershell",
        "agent_id": ID2,
        "client_id": ID3,
        "site_id": ID1,
        "policy_id": ID2,
        "required_approvals": 2,
        "payload_keys": ["script"],
        "payload_sha256": "c" * 64,
        "status": "pending",
        "decision": "approve",
        "reason": "approval_self_not_permitted",
    },
    "approval_request.cancelled": {
        "approval_request_id": ID1,
        "kind": "powershell",
        "agent_id": ID2,
        "client_id": ID3,
        "site_id": ID1,
        "policy_id": ID2,
        "required_approvals": 2,
        "payload_keys": ["script"],
        "payload_sha256": "c" * 64,
        "status": "cancelled",
        "reason": SENTINEL,
        "cancelled_by_requester": True,
    },
    "approval_request.expired": {
        "approval_request_id": ID1,
        "kind": "powershell",
        "agent_id": ID2,
        "client_id": ID3,
        "site_id": ID1,
        "policy_id": ID2,
        "required_approvals": 2,
        "payload_keys": ["script"],
        "payload_sha256": "c" * 64,
        "status": "expired",
    },
    "approval_gate.allowed": {
        "kind": "powershell",
        "agent_id": ID2,
        "policy_id": ID1,
        "required_approvals": 2,
        "approval_request_id": ID3,
        "emergency_override_id": None,
        "reason": "approval_satisfied",
        "payload_sha256": "c" * 64,
        "approver_operator_ids": [ID1, ID2],
    },
    "approval_gate.denied": {
        "kind": "powershell",
        "agent_id": ID2,
        "policy_id": ID1,
        "required_approvals": 2,
        "approval_request_id": None,
        "emergency_override_id": None,
        "reason": "approval_required",
    },
    "emergency_override.activated": {
        "emergency_override_id": ID1,
        "kind": "powershell",
        "agent_id": ID2,
        "client_id": ID3,
        "site_id": ID1,
        "policy_id": ID2,
        "required_approvals": 2,
        "payload_keys": ["script"],
        "payload_sha256": "a" * 64,
        "status": "active",
        "justification": SENTINEL,
        "expires_at": "2026-10-21T10:15:00+00:00",
    },
    "emergency_override.denied": {
        "kind": "powershell",
        "agent_id": ID2,
        "policy_id": ID1,
        "reason": "emergency_override_not_permitted",
    },
    "emergency_override.notified": {
        "emergency_override_id": ID1,
        "kind": "powershell",
        "agent_id": ID2,
        "client_id": ID3,
        "site_id": ID1,
        "policy_id": ID2,
        "required_approvals": 2,
        "payload_keys": ["script"],
        "payload_sha256": "a" * 64,
        "status": "active",
        "recipient_count": 2,
    },
    "emergency_override.notification_failed": {
        "emergency_override_id": ID1,
        "kind": "powershell",
        "agent_id": ID2,
        "client_id": ID3,
        "site_id": ID1,
        "policy_id": ID2,
        "required_approvals": 2,
        "payload_keys": ["script"],
        "payload_sha256": "a" * 64,
        "status": "active",
        "recipient_count": 0,
        "error": "email_provider_unavailable",
    },
    "emergency_override.expired": {
        "emergency_override_id": ID1,
        "kind": "powershell",
        "agent_id": ID2,
        "client_id": ID3,
        "site_id": ID1,
        "policy_id": ID2,
        "required_approvals": 2,
        "payload_keys": ["script"],
        "payload_sha256": "a" * 64,
        "status": "active",
    },
    "emergency_override.revoked": {
        "emergency_override_id": ID1,
        "kind": "powershell",
        "agent_id": ID2,
        "client_id": ID3,
        "site_id": ID1,
        "policy_id": ID2,
        "required_approvals": 2,
        "payload_keys": ["script"],
        "payload_sha256": "a" * 64,
        "status": "active",
        "reason": SENTINEL,
        "revoked_by_activator": True,
    },
    "emergency_override.reviewed": {
        "emergency_override_id": ID1,
        "kind": "powershell",
        "agent_id": ID2,
        "client_id": ID3,
        "site_id": ID1,
        "policy_id": ID2,
        "required_approvals": 2,
        "payload_keys": ["script"],
        "payload_sha256": "a" * 64,
        "status": "active",
        "note": SENTINEL,
    },
    "scheduled_task.approval_refused": {
        "scheduled_task_id": ID1,
        "scheduled_task_name": SENTINEL,
        "kind": "powershell",
        "agent_id": ID2,
        "policy_id": ID3,
        "required_approvals": 2,
    },
    "scheduled_task.authorization_refused": {
        "scheduled_task_id": ID1,
        "agent_id": ID2,
        "kind": "powershell",
        "policy": "script_permission",
        "reason": "script_permission_missing",
    },
    "command.result_pending": {
        "command_id": ID3,
        "kind": "powershell",
        "agent_completed_at": "2026-07-23T00:00:00+00:00",
    },
    "event_log_query.dispatched": {
        "channel": "Security",
        "tier": "elevated",
        "time_window_seconds": 86400,
        "max_events": 100,
        "provider_filter": False,
        "level_filter": True,
        "event_id_filter": False,
        "paginated": True,
    },
    "command_detail.viewed": {"command_id": ID3, "status": "succeeded"},
    "command_detail.access_denied": {
        "command_id": ID3,
        "kind": "file_download",
        "operator_role": "readonly",
        "reason": "administrator_role_required",
    },
    "endpoint_detail.viewed": {
        "history_hours": 24,
        "history_limit": 144,
        "history_count": 12,
        "history_truncated": False,
        "script_execution_allowed": True,
    },
    "endpoint_list.viewed": {
        "client_id": None,
        "site_id": None,
        "status": None,
        "search": False,
        "sort": "last_seen",
        "direction": "desc",
        "page": 1,
        "page_size": 25,
        "result_count": 3,
    },
    "operator.script_permission_changed": {
        "operator_id": ID1,
        "operator_role": "operator",
        "previous_scope": None,
        "previous_scope_id": None,
        "new_scope": "site",
        "new_scope_id": ID2,
        "reason": SENTINEL,
    },
    "operator.script_permission_revoked": {
        "operator_id": ID1,
        "operator_role": "operator",
        "previous_scope": "site",
        "previous_scope_id": ID2,
        "reason": SENTINEL,
    },
    "operator.created": {
        "operator_id": ID1,
        "operator_role": "operator",
        "email": SENTINEL,
    },
    "operator.role_changed": {
        "operator_id": ID1,
        "previous_role": "operator",
        "new_role": "readonly",
        "script_permission_revoked": True,
        "reason": SENTINEL,
    },
    "operator.status_changed": {
        "operator_id": ID1,
        "previous_disabled": False,
        "new_disabled": True,
        "reason": SENTINEL,
    },
    "operator.tenant_membership_granted": {
        "operator_id": ID1,
        "client_id": ID2,
        "previous_role": None,
        "new_role": "client_operator",
        "reason": SENTINEL,
    },
    "operator.tenant_membership_revoked": {
        "operator_id": ID1,
        "client_id": ID2,
        "previous_role": "client_operator",
        "reason": SENTINEL,
    },
    "operator.platform_admin_changed": {
        "operator_id": ID1,
        "previous": False,
        "new": True,
        "reason": SENTINEL,
    },
    "relay_region.created": {"region_id": ID1, "code": "eu-west", "name": "EU West"},
    "relay_region.status_changed": {"region_id": ID1, "previous": "active", "current": "draining"},
    "relay.registered": {
        "relay_id": ID1,
        "region_id": ID2,
        "name": "euw1",
        "base_url": "https://euw1.relay.example",
        "pin_count": 1,
    },
    "relay.status_changed": {"relay_id": ID1, "previous": "pending", "current": "active"},
    "relay.key_registered": {
        "relay_id": ID1,
        "key_id": "euw1-k1",
        "public_key_sha256": "a" * 64,
        "not_after": "2027-01-01T00:00:00+00:00",
    },
    "relay.key_retired": {"relay_id": ID1, "key_id": "euw1-k1"},
    "relay.key_revoked": {"relay_id": ID1, "key_id": "euw1-k1", "reason": SENTINEL},
    "relay.forward_refused": {
        "relay_id": ID1,
        "key_id": "euw1-k1",
        "reason": "relay_replay",
        "path": "/api/v1/heartbeat",
        "suppressed_count": 0,
    },
    "tenant.region_policy_set": {
        "client_id": ID1,
        "region_id": ID2,
        "mode": "strict",
        "previous_region_id": "",
        "previous_mode": "none",
    },
    "tenant.retention_policy_set": {
        "client_id": ID1,
        "version": 2,
        "previous_version": 1,
        "categories": ["telemetry_days", "alert_days"],
        "values": [60, None],
        "previous_values": [30, 90],
    },
    "tenant.retention_policy_cleared": {
        "client_id": ID1,
        "version": 3,
        "previous_version": 2,
        "categories": ["telemetry_days", "alert_days"],
        "previous_values": [60, None],
    },
    "retention.purged": {
        "client_id": ID1,
        "category": "telemetry_days",
        "table": "heartbeats",
        "operation": "deleted",
        "cutoff": "2026-01-01T00:00:00+00:00",
        "keep_per_section": None,
        "policy_version": 2,
        "policy_source": "tenant",
        "rows": 10,
        "dependent_rows": 0,
        "ids_sha256": "a" * 64,
        "truncated": False,
    },
    "retention.purge_suspended": {
        "client_id": ID1,
        "reason": "tenant_legal_hold",
        "policy_version": 0,
    },
    "retention.purge_failed": {
        "client_id": ID1,
        "error_class": "OperationalError",
        "policy_version": 1,
    },
    "retention.sweep_completed": {
        "swept_at": "2026-01-01T00:00:00+00:00",
        "tenants": 2,
        "tenants_suspended": 0,
        "tenants_failed": 0,
        "heartbeats_deleted": 10,
        "command_outputs_cleared": 0,
        "command_records_deleted": 0,
        "inventory_snapshots_deleted": 0,
        "alerts_deleted": 0,
        "notifications_deleted": 0,
        "check_results_deleted": 0,
        "support_chat_conversations_deleted": 0,
        "relay_receipts_deleted": 0,
    },
    "agent.route_changed": {"previous": "origin", "current": ID1, "region": "eu-west"},
    "tenant.access_denied": {
        "operator_id": ID1,
        "resource": "command",
        "resource_id": ID2,
        "agent_id": ID2,
        "client_id": ID3,
    },
    "operator.tokens_revoked": {"operator_id": ID1, "by": "admin"},
    "operator.password_reset": {
        "operator_id": ID1,
        "sessions_revoked": 2,
        "mfa_reset": True,
        "credentials_revoked": 1,
        "recovery_codes_invalidated": 10,
        "by": "cli",
    },
    # --- Administrative sessions and break-glass (issue #69) ---
    "operator.session_started": {
        "operator_id": ID1,
        "session_id": ID2,
        "auth_methods": ["pwd", "webauthn"],
        "break_glass": False,
    },
    "operator.session_revoked": {
        "operator_id": ID1,
        "session_id": ID2,
        "by": "self",
        "reason": SENTINEL,
        "session_count": 3,
    },
    "break_glass.account_created": {
        "account_id": ID1,
        "operator_id": ID2,
        "label": SENTINEL,
        "credential_fingerprint": "f" * 32,
        "reason": SENTINEL,
    },
    "break_glass.credential_rotated": {
        "account_id": ID1,
        "label": SENTINEL,
        "previous_fingerprint": "a" * 32,
        "credential_fingerprint": "b" * 32,
        "reason": SENTINEL,
    },
    "break_glass.account_state_changed": {
        "account_id": ID1,
        "label": SENTINEL,
        "disabled": True,
        "reason": SENTINEL,
    },
    "break_glass.activated": {
        "account_id": ID1,
        "activation_id": ID2,
        "operator_id": ID3,
        "session_id": ID1,
        "label": SENTINEL,
        "credential_fingerprint": "c" * 32,
        "reason": SENTINEL,
    },
    "break_glass.activation_failed": {"reason": "invalid_credential"},
    "break_glass.activation_reviewed": {
        "activation_id": ID1,
        "account_id": ID2,
        "note": SENTINEL,
    },
    # --- Multi-factor authentication (issue #67) ---
    "mfa.second_factor_required": {
        "operator_id": ID1,
        "enrollment_required": False,
        "methods": ["webauthn", "recovery_code"],
    },
    "mfa.credential_registered": {
        "operator_id": ID1,
        "credential_id": ID2,
        "name": SENTINEL,
        "algorithm": -7,
        "aaguid": "00" * 16,
        "attestation_format": "none",
        "backup_eligible": False,
    },
    "mfa.credential_renamed": {
        "operator_id": ID1,
        "credential_id": ID2,
        "previous_name": SENTINEL,
        "new_name": SENTINEL,
    },
    "mfa.credential_revoked": {
        "operator_id": ID1,
        "credential_id": ID2,
        "name": SENTINEL,
        "reason": SENTINEL,
        "by": "self",
    },
    "mfa.authentication_failed": {
        "operator_id": ID1,
        "method": "webauthn",
        "reason": "origin_mismatch",
    },
    "mfa.authentication_succeeded": {
        "operator_id": ID1,
        "credential_id": ID2,
        "method": "webauthn",
        "purpose": "login",
    },
    "mfa.step_up_succeeded": {"operator_id": ID1, "credential_id": ID2},
    "mfa.recovery_codes_generated": {
        "operator_id": ID1,
        "batch_id": "b" * 32,
        "code_count": 10,
    },
    "mfa.recovery_code_used": {"operator_id": ID1, "codes_remaining": 9},
    "mfa.email_code_sent": {
        "operator_id": ID1,
        "purpose": "login",
        # Masked at the producer. The chain never carries a full address, and
        # never the code itself in any form.
        "destination": "o***@example.com",
    },
    "mfa.email_code_send_failed": {
        "operator_id": ID1,
        "purpose": "login",
        # A coded provider fault, never provider prose.
        "reason": "provider_unavailable",
    },
    "mfa.email_factor_verified": {
        "operator_id": ID1,
        "destination": "o***@example.com",
    },
    "mfa.email_factor_removed": {
        "operator_id": ID1,
        "reason": SENTINEL,
        "by": "self",
    },
    "mfa.reset": {
        "operator_id": ID1,
        "credentials_revoked": 2,
        "recovery_codes_invalidated": 10,
        "reason": SENTINEL,
        "by": "admin",
    },
    "scheduled_task.created": {
        "scheduled_task_id": ID1,
        "name": SENTINEL,
        "target_type": "agent",
        "target_id": ID2,
        "cron_expression": "0 * * * *",
        "timezone": "UTC",
        "next_run_at": "2026-08-08T12:00:00+00:00",
        "actor": "admin@example.com",
        "actor_user_id": ID3,
        "source_ip": "127.0.0.1",
        "user_agent": "Mozilla/5.0",
    },
    "scheduled_task.updated": {
        "scheduled_task_id": ID1,
        "name": SENTINEL,
        "enabled": True,
        "next_run_at": "2026-08-08T12:00:00+00:00",
        "payload_changed": True,
        "previous_payload_sha256": "a" * 64,
        "payload_sha256": "b" * 64,
        "actor": "admin@example.com",
        "actor_user_id": ID3,
        "source_ip": "127.0.0.1",
        "user_agent": "Mozilla/5.0",
    },
    "scheduled_task.deleted": {
        "scheduled_task_id": ID1,
        "name": SENTINEL,
        "target_type": "agent",
        "target_id": ID2,
        "actor": "admin@example.com",
        "actor_user_id": ID3,
        "source_ip": "127.0.0.1",
        "user_agent": "Mozilla/5.0",
    },
    "scheduled_task.toggled": {
        "scheduled_task_id": ID1,
        "name": SENTINEL,
        "enabled": False,
        "actor": "admin@example.com",
        "actor_user_id": ID3,
        "source_ip": "127.0.0.1",
        "user_agent": "Mozilla/5.0",
    },
    "scheduled_task.manually_triggered": {
        "scheduled_task_id": ID1,
        "name": SENTINEL,
        "dispatched_count": 1,
        "actor": "admin@example.com",
        "actor_user_id": ID3,
        "source_ip": "127.0.0.1",
        "user_agent": "Mozilla/5.0",
    },
    "scheduled_task.dispatched": {
        "scheduled_task_id": ID1,
        "scheduled_task_name": SENTINEL,
        "command_id": ID2,
        "kind": "powershell",
        "target_type": "agent",
        "target_id": ID3,
    },
    "scheduled_task.misfire_skipped": {
        "scheduled_task_id": ID1,
        "scheduled_task_name": SENTINEL,
        "scheduled_for": "2026-08-07T00:00:00+00:00",
        "detected_at": "2026-08-08T12:00:00+00:00",
    },
    "support_chat.opened": {
        "conversation_id": ID1,
        "opened_by": "end_user",
        "message_count": 0,
    },
    "support_chat.token_minted": {
        "conversation_id": ID1,
        "reason": "open",
        "token_expires_at": "2026-09-25T00:15:00+00:00",
        "message_count": 0,
    },
    "support_chat.notice_acknowledged": {
        "conversation_id": ID1,
        "notice_version": "1",
        "message_count": 0,
    },
    "support_chat.technician_joined": {"conversation_id": ID1, "message_count": 2},
    "support_chat.closed": {
        "conversation_id": ID1,
        "reason": "idle",
        "message_count": 2,
    },
    "ticket.created": {
        "ticket_id": ID1,
        "ticket_number": 7,
        "intake_id": ID2,
    },
    "meshcentral.launch_requested": {
        "launch_id": ID1,
        "agent_id": ID2,
        "meshcentral_node_id": "node//" + SENTINEL,
        "mapping_id": ID3,
    },
    "meshcentral.session_launched": {
        "launch_id": ID1,
        "agent_id": ID2,
        "meshcentral_node_id": "node//abc",
        "mapping_id": ID3,
        "expires_at": "2026-08-12T00:02:00+00:00",
        "meshcentral_session_ref": "share-abc123",
        "reason": SENTINEL,
    },
    "meshcentral.launch_denied": {
        "launch_id": None,
        "agent_id": ID2,
        "reason": "not_authorized",
        "policy": "script_permission",
        "trust_state": "active",
    },
    "meshcentral.launch_failed": {
        "launch_id": ID1,
        "agent_id": ID2,
        "meshcentral_node_id": "node//abc",
        "reason": "meshcentral_unavailable",
    },
    "meshcentral.session_closed": {
        "launch_id": ID1,
        "agent_id": ID2,
        "meshcentral_node_id": "node//abc",
        "status": "closed",
        "reason": SENTINEL,
    },
    "meshcentral.mapping_created": {
        "mapping_id": ID1,
        "agent_id": ID2,
        "meshcentral_node_id": "node//abc",
        "origin": "manual",
    },
    "meshcentral.mapping_deleted": {
        "mapping_id": ID1,
        "agent_id": ID2,
        "meshcentral_node_id": "node//abc",
    },
    "meshcentral.mapping_synced": {
        "reconciled": 3,
        "active": 2,
        "stale": 1,
        "unmapped": 0,
        "conflict": 0,
    },
    "meshcentral.mapping_stale": {
        "mapping_id": ID1,
        "agent_id": ID2,
        "meshcentral_node_id": "node//abc",
        "previous_state": "active",
        "state": "stale",
    },
}



def _source_audit_actions() -> tuple[set[str], int]:
    """Discover literal production producers and the one typed trust helper."""
    app_root = Path(__file__).resolve().parents[1] / "app"
    actions: set[str] = set()
    dynamic_record_calls = 0
    for path in app_root.rglob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            if (
                isinstance(node.func, ast.Attribute)
                and node.func.attr == "record"
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id == "audit"
            ):
                action_kw = next(
                    (kw.value for kw in node.keywords if kw.arg == "action"),
                    None,
                )
                if isinstance(action_kw, ast.Constant) and isinstance(
                    action_kw.value, str
                ):
                    actions.add(action_kw.value)
                else:
                    dynamic_record_calls += 1
            # TenantAccess.record(action, detail, ...) (issue #327).
            if (
                isinstance(node.func, ast.Attribute)
                and node.func.attr == "record"
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id == "access"
            ):
                action_arg = node.args[0] if node.args else next(
                    (kw.value for kw in node.keywords if kw.arg == "action"),
                    None,
                )
                if isinstance(action_arg, ast.Constant) and isinstance(
                    action_arg.value, str
                ):
                    actions.add(action_arg.value)
                else:
                    dynamic_record_calls += 1
            if (
                isinstance(node.func, ast.Name)
                and node.func.id == "_apply_trust_change"
            ):
                actions.update(
                    arg.value
                    for arg in node.args
                    if isinstance(arg, ast.Constant)
                    and isinstance(arg.value, str)
                    and arg.value.startswith("agent.")
                )
    return actions, dynamic_record_calls


def test_every_production_action_has_exact_schema_and_documentation():
    source_actions, dynamic_calls = _source_audit_actions()
    # _apply_trust_change(action=...), and TenantAccess.record forwarding its
    # caller's action to audit.record.
    # A new audit action is registered in three places; each message names one.
    assert dynamic_calls == 2
    assert source_actions == set(AUDIT_DETAIL_SCHEMAS), (
        "register each audit.record action in AUDIT_DETAIL_SCHEMAS "
        "(app/core/redaction.py), and drop schemas no producer uses"
    )
    assert set(PRODUCER_DETAILS) == set(AUDIT_DETAIL_SCHEMAS), (
        "add a sample detail for each schema to PRODUCER_DETAILS (this file)"
    )

    docs = (
        Path(__file__).resolve().parents[2] / "docs" / "AUDIT-EVENTS.md"
    ).read_text(encoding="utf-8")
    for action, schema in AUDIT_DETAIL_SCHEMAS.items():
        assert f"`{action}`" in docs, f"add a `{action}` row to docs/AUDIT-EVENTS.md"
        for field in schema.stored_fields:
            assert f"`{field}`" in docs, f"list `{field}` for `{action}` in docs/AUDIT-EVENTS.md"


@pytest.mark.asyncio
async def test_producers_cannot_persist_secrets_and_chain_anchor_verify(db):
    for action, detail in PRODUCER_DETAILS.items():
        # Every registered producer rejects field drift, including a deeply
        # nested sentinel smuggled under an innocuous top-level key.
        malformed = {
            **detail,
            "unclassified": {"nested": [{"credential": SENTINEL}]},
        }
        with pytest.raises(AuditDetailError, match="unexpected fields"):
            await audit.record(db, action=action, detail=malformed)
        await audit.record(db, action=action, detail=detail)
    await db.commit()

    rows = (
        await db.execute(select(AuditEvent).order_by(AuditEvent.seq))
    ).scalars().all()
    assert len(rows) == len(PRODUCER_DETAILS)
    assert [event.seq for event in rows] == list(
        range(1, len(PRODUCER_DETAILS) + 1)
    )
    for ev in rows:
        stored = json.dumps(ev.detail)
        assert SENTINEL not in stored, f"secret leaked in {ev.action}: {stored}"
        assert set(ev.detail) == AUDIT_DETAIL_SCHEMAS[ev.action].stored_fields

    ok, broken = await audit.verify_chain(db)
    assert ok, f"chain broke at {broken}"

    audit_anchor = await anchor.create_anchor(db)
    assert audit_anchor is not None
    await db.commit()
    intact, reason = await anchor.verify_anchor(db, audit_anchor)
    assert intact, reason


def test_accountable_fields_survive_and_free_text_is_digest_only():
    dispatched = sanitize_audit_detail(
        "command.dispatched",
        PRODUCER_DETAILS["command.dispatched"],
    )
    assert dispatched["command_id"] == ID3
    assert dispatched["nonce"] == "Zx9_ab-CD012345"
    assert dispatched["envelope_sha256"] == "b" * 64
    assert dispatched["signing_key_id"] == "key-1"

    enrolled = sanitize_audit_detail(
        "agent.enrolled",
        PRODUCER_DETAILS["agent.enrolled"],
    )
    assert "hostname" not in enrolled
    assert enrolled["hostname_bytes"] == len(SENTINEL.encode("utf-8"))
    assert len(enrolled["hostname_sha256"]) == 64
    assert SENTINEL not in json.dumps(enrolled)


@pytest.mark.parametrize(
    ("detail", "message"),
    [
        ({"last_seen_at": "now", "extra": 1}, "unexpected fields"),
        ({}, "missing fields"),
        ({1: "now"}, "keys must be strings"),
        ({"last_seen_at": {"nested": "value"}}, "nested object"),
        ({"last_seen_at": [SENTINEL, {"nested": "value"}]}, "scalar items"),
        ({"last_seen_at": b"raw"}, "may not contain bytes"),
        ({"last_seen_at": float("nan")}, "not finite"),
    ],
)
def test_audit_policy_rejects_malformed_detail(detail, message):
    with pytest.raises(AuditDetailError, match=message):
        sanitize_audit_detail("agent.offline", detail)


def test_audit_policy_rejects_unknown_action_and_oversized_value():
    with pytest.raises(AuditDetailError, match="unregistered audit action"):
        sanitize_audit_detail("future.unreviewed", {})
    with pytest.raises(AuditDetailError, match="too large"):
        sanitize_audit_detail("agent.offline", {"last_seen_at": "x" * 4097})
