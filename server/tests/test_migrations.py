# SPDX-License-Identifier: AGPL-3.0-only
"""Alembic baseline, forward-upgrade, and startup revision tests."""
from __future__ import annotations

import asyncio
import json
import os
import sqlite3
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from alembic.script import ScriptDirectory
from sqlalchemy import inspect, text
from sqlalchemy.ext.asyncio import create_async_engine

from app.core.schema_revision import (
    SchemaRevisionMismatch,
    ensure_schema_current,
    expected_schema_heads,
)
from scripts import adopt_v011_schema


SERVER_ROOT = Path(__file__).resolve().parents[1]


def migration_config(url: str) -> Config:
    config = Config(str(SERVER_ROOT / "alembic.ini"))
    config.set_main_option("sqlalchemy.url", url.replace("%", "%%"))
    config.attributes["prefer_configured_url"] = True
    return config


def sqlite_url(path: Path) -> str:
    return f"sqlite+aiosqlite:///{path.as_posix()}"


def test_assistant_migration_adds_bounded_private_history(tmp_path: Path):
    path = tmp_path / "assistant-migration.db"
    config = migration_config(sqlite_url(path))
    assert ScriptDirectory.from_config(config).get_heads() == ["0054"]
    command.upgrade(config, "0041")
    command.upgrade(config, "0042")
    with sqlite3.connect(path) as connection:
        columns = {row[1]: row[2] for row in connection.execute("PRAGMA table_info(assistant_runs)")}
        assert columns["body"] == "BLOB"
        assert set(columns) == {"id", "conversation_id", "request_id", "status", "created_at", "deadline", "body", "tool_count", "usage_tokens"}
        foreign_keys = list(connection.execute("PRAGMA foreign_key_list(assistant_conversations)"))
        assert {row[2] for row in foreign_keys} == {"operators", "clients"}
        assert all(row[6] == "CASCADE" for row in foreign_keys)
    command.downgrade(config, "0041")
    with sqlite3.connect(path) as connection:
        tables = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
        assert "approval_requests" in tables
        assert "operator_sessions" in tables
        assert "assistant_runs" not in tables
        assert "assistant_conversations" not in tables
    command.upgrade(config, "head")
    asyncio.run(_assert_current(sqlite_url(path)))


async def _assert_current(url: str) -> None:
    engine = create_async_engine(url)
    try:
        await ensure_schema_current(engine)
    finally:
        await engine.dispose()


def test_support_chat_migration_reverses_without_touching_existing_rows(tmp_path: Path):
    path = tmp_path / "support-migration.db"
    config = migration_config(sqlite_url(path))
    command.upgrade(config, "0043")
    # Stop at 0045: 0046 (emergency overrides) is forward-only, so the
    # downgrade below must start from the last reversible revision.
    command.upgrade(config, "0045")
    with sqlite3.connect(path) as connection:
        assert connection.execute("SELECT version_num FROM alembic_version").fetchone()[0] == "0045"
        columns = {r[1] for r in connection.execute("PRAGMA table_info(support_conversations)")}
        assert {"notice_version", "notice_acknowledged_at", "token_hash", "client_id"} <= columns
        indexes = {r[1] for r in connection.execute("PRAGMA index_list(support_conversations)")}
        assert {"ix_support_agent_status", "ix_support_client_status", "ix_support_status_closed_at"} <= indexes
    command.downgrade(config, "0044")
    with sqlite3.connect(path) as connection:
        indexes = {r[1] for r in connection.execute("PRAGMA index_list(support_conversations)")}
        assert "ix_support_status_closed_at" not in indexes
        assert "ix_support_agent_status" in indexes
    command.downgrade(config, "0043")
    with sqlite3.connect(path) as connection:
        tables = {r[0] for r in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        assert "support_messages" not in tables and "support_conversations" not in tables
        assert "agents" in tables and "assistant_conversations" in tables
    command.upgrade(config, "head")
    asyncio.run(_assert_current(sqlite_url(path)))


def test_fresh_database_upgrades_to_head(tmp_path: Path):
    url = sqlite_url(tmp_path / "fresh.db")
    command.upgrade(migration_config(url), "head")
    asyncio.run(_assert_current(url))

    with sqlite3.connect(tmp_path / "fresh.db") as connection:
        tables = {
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            )
        }
        command_columns = {
            row[1] for row in connection.execute("PRAGMA table_info(commands)")
        }
        operator_columns = {
            row[1] for row in connection.execute("PRAGMA table_info(operators)")
        }
        alert_columns = {
            row[1] for row in connection.execute("PRAGMA table_info(alerts)")
        }
        alert_event_columns = {
            row[1] for row in connection.execute("PRAGMA table_info(alert_events)")
        }
        email_delivery_columns = {
            row[1]
            for row in connection.execute(
                "PRAGMA table_info(alert_email_deliveries)"
            )
        }
        email_attempt_columns = {
            row[1]
            for row in connection.execute("PRAGMA table_info(alert_email_attempts)")
        }
        webhook_endpoint_columns = {
            row[1]
            for row in connection.execute("PRAGMA table_info(webhook_endpoints)")
        }
        webhook_secret_columns = {
            row[1]
            for row in connection.execute(
                "PRAGMA table_info(webhook_secret_versions)"
            )
        }
        webhook_delivery_columns = {
            row[1]
            for row in connection.execute(
                "PRAGMA table_info(alert_webhook_deliveries)"
            )
        }
        webhook_attempt_columns = {
            row[1]
            for row in connection.execute(
                "PRAGMA table_info(alert_webhook_attempts)"
            )
        }
        script_item_columns = {
            row[1]
            for row in connection.execute(
                "PRAGMA table_info(script_library_items)"
            )
        }
        script_version_columns = {
            row[1]
            for row in connection.execute("PRAGMA table_info(script_versions)")
        }
        script_review_columns = {
            row[1]
            for row in connection.execute(
                "PRAGMA table_info(script_version_reviews)"
            )
        }
        script_parameter_columns = {
            row[1]
            for row in connection.execute(
                "PRAGMA table_info(script_parameter_definitions)"
            )
        }
        script_parameter_set_columns = {
            row[1]
            for row in connection.execute(
                "PRAGMA table_info(script_parameter_value_sets)"
            )
        }
        indexes = {
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'index'"
            )
        }
    assert {
        "alembic_version",
        "agents",
        "commands",
        "audit_events",
        "monitoring_policies",
        "monitoring_policy_revisions",
        "maintenance_windows",
        "check_results",
        "alerts",
        "alert_events",
        "alert_observations",
        "alert_email_deliveries",
        "alert_email_attempts",
        "webhook_endpoints",
        "webhook_secret_versions",
        "alert_webhook_deliveries",
        "alert_webhook_attempts",
        "script_library_items",
        "script_versions",
        "script_version_reviews",
        "script_parameter_definitions",
        "script_parameter_value_sets",
    } <= tables
    assert "agent_completed_at" in command_columns
    assert {
        "script_execution_scope",
        "script_execution_scope_id",
        "is_platform_admin",
    } <= operator_columns
    assert "operator_client_memberships" in tables
    assert {
        "assigned_to_operator_id",
        "assigned_to_email",
        "acknowledged_at",
        "acknowledged_by",
        "version",
    } <= alert_columns
    assert {
        "alert_id",
        "generation",
        "event_type",
        "actor",
        "request_id",
        "created_at",
    } <= alert_event_columns
    assert {
        "alert_id", "alert_event_id", "recipient", "subject", "text_body",
        "html_body", "status", "attempt_count", "max_attempts",
        "next_attempt_at", "last_retry_request_id", "created_at",
    } <= email_delivery_columns
    assert {
        "delivery_id", "attempt_number", "status", "error_code", "created_at",
    } <= email_attempt_columns
    assert {
        "name", "url", "event_types", "enabled", "current_secret_version",
        "version", "deleted_at",
    } <= webhook_endpoint_columns
    assert {
        "endpoint_id", "version", "encrypted_secret", "retired_at",
    } <= webhook_secret_columns
    assert {
        "endpoint_id", "secret_version_id", "alert_id", "alert_event_id",
        "payload", "signature_timestamp", "status", "attempt_count",
        "last_retry_request_id",
    } <= webhook_delivery_columns
    assert {
        "delivery_id", "attempt_number", "status", "http_status",
        "error_code",
    } <= webhook_attempt_columns
    assert {
        "name", "normalized_name", "latest_version", "record_version",
        "deprecated_at", "last_deprecation_request_id",
        "deprecation_reason_sha256",
    } <= script_item_columns
    assert {
        "script_id", "version", "language", "content", "content_sha256",
        "content_bytes", "tags", "supported_platforms",
    } <= script_version_columns
    assert {
        "script_version_id", "state", "reviewed_by", "reason_sha256",
        "reason_bytes",
    } <= script_review_columns
    assert {
        "script_version_id", "position", "key", "label", "kind", "required",
        "has_default", "default_value", "choices",
    } <= script_parameter_columns
    assert {
        "script_version_id", "request_id", "encrypted_values",
        "values_fingerprint", "provided_keys", "defaulted_keys", "secret_keys",
        "expires_at",
    } <= script_parameter_set_columns
    assert {
        "ux_clients_name_normalized",
        "ux_sites_client_name_normalized",
        "ux_monitoring_policies_scope_name_normalized",
    } <= indexes


def test_cli_prefers_dotenv_database_over_alembic_sample_url(tmp_path: Path):
    """The checked-in rmm:rmm URL is documentation, never a runtime default."""
    db_path = tmp_path / "dotenv.db"
    (tmp_path / ".env").write_text(
        f"DATABASE_URL={sqlite_url(db_path)}\n",
        encoding="utf-8",
    )
    environment = os.environ.copy()
    environment.pop("ALEMBIC_DATABASE_URL", None)
    environment.pop("DATABASE_URL", None)
    environment["PYTHONPATH"] = os.pathsep.join(
        filter(None, (str(SERVER_ROOT), environment.get("PYTHONPATH")))
    )

    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "alembic",
            "-c",
            str(SERVER_ROOT / "alembic.ini"),
            "upgrade",
            "head",
        ],
        cwd=tmp_path,
        env=environment,
        capture_output=True,
        text=True,
        timeout=60,
    )

    assert result.returncode == 0, result.stderr
    with sqlite3.connect(db_path) as connection:
        revision = connection.execute(
            "SELECT version_num FROM alembic_version"
        ).fetchone()
    expected_head = ScriptDirectory.from_config(
        Config(str(SERVER_ROOT / "alembic.ini"))
    ).get_current_head()
    assert revision == (expected_head,)


def test_forward_repair_restores_schema_skipped_by_incorrect_stamp(tmp_path: Path):
    db_path = tmp_path / "stamped-debug.db"
    config = migration_config(sqlite_url(db_path))
    command.upgrade(config, "0001")

    now = "2026-07-18T12:00:00+00:00"
    with sqlite3.connect(db_path) as connection:
        connection.execute(
            "INSERT INTO clients (id, name, created_at) VALUES (?, ?, ?)",
            ("client-1", "Preserved client", now),
        )
        connection.execute(
            "INSERT INTO sites (id, client_id, name, created_at) VALUES (?, ?, ?, ?)",
            ("site-1", "client-1", "HQ", now),
        )
        connection.execute(
            """INSERT INTO agents
               (id, site_id, token_hash, hostname, os, os_version,
                agent_version, status, enrolled_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                "agent-1",
                "site-1",
                "hash",
                "PC1",
                "windows",
                "11",
                "0.1",
                "pending",
                now,
            ),
        )
        connection.execute(
            """INSERT INTO commands
               (id, agent_id, kind, payload, signature, status, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (
                "command-1",
                "agent-1",
                "shell",
                "{}",
                "legacy-sig",
                "queued",
                now,
            ),
        )
        connection.execute(
            """INSERT INTO audit_events
               (id, ts, ts_iso, actor, action, detail, prev_hash, event_hash)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                "audit-1",
                now,
                now,
                "system",
                "legacy.event",
                "{}",
                "0" * 64,
                "1" * 64,
            ),
        )
        connection.commit()

    # Reproduce the historical mistake: the revision marker moved to the
    # enrollment revision while schema changes 0002-0011 never ran.
    command.stamp(config, "0011")
    command.upgrade(config, "head")
    asyncio.run(_assert_current(sqlite_url(db_path)))

    with sqlite3.connect(db_path) as connection:
        agent_columns = {
            row[1] for row in connection.execute("PRAGMA table_info(agents)")
        }
        command_columns = {
            row[1] for row in connection.execute("PRAGMA table_info(commands)")
        }
        audit_columns = {
            row[1]
            for row in connection.execute("PRAGMA table_info(audit_events)")
        }
        tables = {
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            )
        }
        indexes = {
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'index'"
            )
        }
        agent_state = connection.execute(
            "SELECT command_envelope_versions, trust_state "
            "FROM agents WHERE id = 'agent-1'"
        ).fetchone()
        command_state = connection.execute(
            "SELECT envelope_version, status FROM commands WHERE id = 'command-1'"
        ).fetchone()
        audit_state = connection.execute(
            "SELECT seq, hash_schema FROM audit_events WHERE id = 'audit-1'"
        ).fetchone()

    assert {
        "command_envelope_versions",
        "trust_state",
        "trust_state_reason",
        "trust_state_changed_at",
        "trust_state_changed_by",
        "credential_fingerprint",
        "credential_issued_at",
        "credential_expires_at",
        "name",
        "architecture",
        "environment",
        "labels",
        "owner_user_id",
        "enrolled_by_token_id",
        "ip_address",
        "revoked_at",
    } <= agent_columns
    assert {
        "envelope_version",
        "schema_version",
        "issued_at",
        "nonce",
        "signing_key_id",
        "stdout_truncated",
        "stderr_truncated",
        "stdout_total_bytes",
        "stderr_total_bytes",
        "agent_completed_at",
    } <= command_columns
    assert {
        "seq",
        "hash_schema",
        "actor_user_id",
        "enrollment_token_id",
        "organization_id",
        "source_ip",
        "user_agent",
    } <= audit_columns
    assert "anchor_publications" in tables
    # MeshCentral remote-desktop mapping + launch tables (issue #62, rev 0036).
    assert "meshcentral_mappings" in tables
    assert "meshcentral_launches" in tables
    assert {"ux_commands_agent_nonce", "ux_audit_events_seq"} <= indexes
    assert json.loads(agent_state[0]) == []
    assert agent_state[1] == "active"
    assert command_state == ("legacy-unversioned", "expired")
    assert audit_state == (1, 1)


def test_exact_unversioned_v011_schema_is_adopted_and_upgraded(tmp_path: Path):
    db_path = tmp_path / "v011.db"
    url = sqlite_url(db_path)
    config = migration_config(url)
    command.upgrade(config, "0001")

    now = "2026-07-27T12:00:00+00:00"
    with sqlite3.connect(db_path) as connection:
        connection.execute("DROP TABLE alembic_version")
        connection.execute(
            "INSERT INTO clients (id, name, created_at) VALUES (?, ?, ?)",
            ("client-v011", "v0.1.1 client", now),
        )
        connection.execute(
            "INSERT INTO sites (id, client_id, name, created_at) VALUES (?, ?, ?, ?)",
            ("site-v011", "client-v011", "Legacy site", now),
        )
        connection.execute(
            """INSERT INTO agents
               (id, site_id, token_hash, hostname, os, os_version,
                agent_version, status, enrolled_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                "agent-v011",
                "site-v011",
                "legacy-hash",
                "LEGACY-PC",
                "windows",
                "11",
                "0.1.1",
                "online",
                now,
            ),
        )
        connection.commit()

    assert (
        adopt_v011_schema.run(
            url,
            stamp=True,
            allow_test_dialect=True,
        )
        == 0
    )
    command.upgrade(config, "head")
    asyncio.run(_assert_current(url))

    with sqlite3.connect(db_path) as connection:
        row = connection.execute(
            "SELECT hostname, agent_version, trust_state "
            "FROM agents WHERE id = 'agent-v011'"
        ).fetchone()
        revision = connection.execute(
            "SELECT version_num FROM alembic_version"
        ).fetchone()
    assert row == ("LEGACY-PC", "0.1.1", "active")
    # Derived rather than hardcoded: the point of the assertion is that an
    # adopted legacy database lands on the *current* head, not on one specific
    # revision number that every later migration would have to come edit.
    assert revision == expected_schema_heads()


def test_normalized_name_migration_refuses_ambiguous_existing_rows(tmp_path: Path):
    db_path = tmp_path / "duplicate-names.db"
    config = migration_config(sqlite_url(db_path))
    command.upgrade(config, "0012")
    now = "2026-07-29T12:00:00+00:00"
    with sqlite3.connect(db_path) as connection:
        connection.executemany(
            "INSERT INTO clients (id, name, created_at) VALUES (?, ?, ?)",
            [
                ("client-a", "North Clinic", now),
                ("client-b", " north clinic ", now),
            ],
        )
        connection.commit()

    with pytest.raises(RuntimeError, match="duplicate client group"):
        command.upgrade(config, "head")


def test_v011_adoption_rejects_schema_drift_without_stamping(tmp_path: Path):
    db_path = tmp_path / "drifted-v011.db"
    url = sqlite_url(db_path)
    config = migration_config(url)
    command.upgrade(config, "0001")
    with sqlite3.connect(db_path) as connection:
        connection.execute("DROP TABLE alembic_version")
        connection.execute(
            "ALTER TABLE agents ADD COLUMN unreviewed_secret TEXT"
        )
        connection.commit()

    assert (
        adopt_v011_schema.run(
            url,
            stamp=True,
            allow_test_dialect=True,
        )
        == 1
    )
    with sqlite3.connect(db_path) as connection:
        tables = {
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            )
        }
    assert "alembic_version" not in tables


def test_upgrade_from_baseline_preserves_rows_and_expires_legacy_queue(tmp_path: Path):
    db_path = tmp_path / "upgrade.db"
    url = sqlite_url(db_path)
    config = migration_config(url)
    command.upgrade(config, "0001")

    now = "2026-07-18T12:00:00+00:00"
    with sqlite3.connect(db_path) as connection:
        connection.execute(
            "INSERT INTO clients (id, name, created_at) VALUES (?, ?, ?)",
            ("client-1", "Preserved client", now),
        )
        connection.execute(
            "INSERT INTO sites (id, client_id, name, created_at) VALUES (?, ?, ?, ?)",
            ("site-1", "client-1", "HQ", now),
        )
        connection.execute(
            """INSERT INTO agents
               (id, site_id, token_hash, hostname, os, os_version,
                agent_version, status, enrolled_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            ("agent-1", "site-1", "hash", "PC1", "windows", "11", "0.1", "pending", now),
        )
        connection.execute(
            """INSERT INTO commands
               (id, agent_id, kind, payload, signature, status, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            ("command-1", "agent-1", "shell", "{}", "legacy-sig", "queued", now),
        )
        connection.commit()

    command.upgrade(config, "head")

    with sqlite3.connect(db_path) as connection:
        client_name = connection.execute(
            "SELECT name FROM clients WHERE id = 'client-1'"
        ).fetchone()[0]
        versions_raw = connection.execute(
            "SELECT command_envelope_versions FROM agents WHERE id = 'agent-1'"
        ).fetchone()[0]
        envelope_version, status, schema_version, issued_at, nonce = connection.execute(
            "SELECT envelope_version, status, schema_version, issued_at, nonce "
            "FROM commands WHERE id = 'command-1'"
        ).fetchone()

    assert client_name == "Preserved client"
    assert json.loads(versions_raw) == []
    assert envelope_version == "legacy-unversioned"
    assert status == "expired"
    assert schema_version is None
    assert issued_at is None
    assert nonce is None


def test_command_v2_nonce_is_unique_per_agent(tmp_path: Path):
    db_path = tmp_path / "nonce.db"
    config = migration_config(sqlite_url(db_path))
    command.upgrade(config, "head")

    now = "2026-07-18T12:00:00+00:00"
    with sqlite3.connect(db_path) as connection:
        connection.execute(
            "INSERT INTO clients (id, name, created_at) VALUES (?, ?, ?)",
            ("client-1", "Client", now),
        )
        connection.execute(
            "INSERT INTO sites (id, client_id, name, created_at) VALUES (?, ?, ?, ?)",
            ("site-1", "client-1", "HQ", now),
        )
        for agent_id in ("agent-1", "agent-2"):
            connection.execute(
                """INSERT INTO agents
                   (id, site_id, token_hash, hostname, os, os_version,
                    agent_version, status, enrolled_at, command_envelope_versions)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (agent_id, "site-1", agent_id, agent_id, "windows", "11", "0.2", "online", now, '["command-v2"]'),
            )
        command_values = (
            "shell", "{}", "sig", "command-v2", 1, now, "same_nonce_value_1234567890", "queued", now, now
        )
        connection.execute(
            """INSERT INTO commands
               (id, agent_id, kind, payload, signature, envelope_version,
                schema_version, issued_at, nonce, status, created_at, expires_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            ("command-1", "agent-1", *command_values),
        )
        connection.commit()
        with pytest.raises(sqlite3.IntegrityError):
            connection.execute(
                """INSERT INTO commands
                   (id, agent_id, kind, payload, signature, envelope_version,
                    schema_version, issued_at, nonce, status, created_at, expires_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                ("command-2", "agent-1", *command_values),
            )
        connection.rollback()

        # The same nonce on a different agent is not a replay in that agent's scope.
        connection.execute(
            """INSERT INTO commands
               (id, agent_id, kind, payload, signature, envelope_version,
                schema_version, issued_at, nonce, status, created_at, expires_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            ("command-3", "agent-2", *command_values),
        )


def test_downgrade_policy_is_forward_only(tmp_path: Path):
    url = sqlite_url(tmp_path / "forward-only.db")
    config = migration_config(url)
    command.upgrade(config, "head")
    with pytest.raises(RuntimeError, match="forward-only"):
        command.downgrade(config, "0001")


def test_result_pending_status_is_supported_after_upgrade(tmp_path: Path):
    db_path = tmp_path / "result-pending.db"
    config = migration_config(sqlite_url(db_path))
    command.upgrade(config, "head")

    now = "2026-07-26T12:00:00+00:00"
    with sqlite3.connect(db_path) as connection:
        connection.execute(
            "INSERT INTO clients (id, name, created_at) VALUES (?, ?, ?)",
            ("client-r", "Client", now),
        )
        connection.execute(
            "INSERT INTO sites (id, client_id, name, created_at) VALUES (?, ?, ?, ?)",
            ("site-r", "client-r", "HQ", now),
        )
        connection.execute(
            """INSERT INTO agents
               (id, site_id, token_hash, hostname, os, os_version,
                agent_version, status, enrolled_at, command_envelope_versions,
                trust_state)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                "agent-r",
                "site-r",
                "hash-r",
                "PC",
                "windows",
                "11",
                "0.3",
                "online",
                now,
                '["command-v3"]',
                "active",
            ),
        )
        connection.execute(
            """INSERT INTO commands
               (id, agent_id, kind, payload, signature, envelope_version,
                status, created_at, agent_completed_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                "command-r",
                "agent-r",
                "shell",
                "{}",
                "sig",
                "command-v3",
                "result_pending",
                now,
                now,
            ),
        )
        status_value, completed = connection.execute(
            "SELECT status, agent_completed_at FROM commands WHERE id = 'command-r'"
        ).fetchone()
    assert status_value == "result_pending"
    assert completed is not None


def test_script_permission_is_default_deny_after_upgrade(tmp_path: Path):
    db_path = tmp_path / "script-permission.db"
    command.upgrade(migration_config(sqlite_url(db_path)), "head")

    now = "2026-07-27T12:00:00+00:00"
    with sqlite3.connect(db_path) as connection:
        connection.execute(
            """INSERT INTO operators
               (id, email, password_hash, role, disabled, token_generation, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (
                "operator-script",
                "script@nodelink.test",
                "hash",
                "operator",
                0,
                0,
                now,
            ),
        )
        initial = connection.execute(
            """SELECT script_execution_scope, script_execution_scope_id
               FROM operators WHERE id = 'operator-script'"""
        ).fetchone()
        connection.execute(
            """UPDATE operators
               SET script_execution_scope = 'site',
                   script_execution_scope_id = 'site-1'
               WHERE id = 'operator-script'"""
        )
        granted = connection.execute(
            """SELECT script_execution_scope, script_execution_scope_id
               FROM operators WHERE id = 'operator-script'"""
        ).fetchone()
    assert initial == (None, None)
    assert granted == ("site", "site-1")


def test_0037_backfill_preserves_access_and_promotes_admins(tmp_path: Path):
    """Upgrading across 0037 must preserve every operator's prior visibility.

    Pre-tenancy admins become platform admins; each existing operator/readonly
    gets a membership to every existing client with the equivalent client role;
    and audit events resolve their client through agent -> site -> client.
    New clients created after upgrade are not auto-granted (default deny).
    """
    db_path = tmp_path / "backfill.db"
    url = sqlite_url(db_path)
    config = migration_config(url)
    command.upgrade(config, "0036")

    now = "2026-08-18T12:00:00+00:00"
    with sqlite3.connect(db_path) as connection:
        connection.executemany(
            "INSERT INTO clients (id, name, created_at) VALUES (?, ?, ?)",
            [("client-a", "Alpha", now), ("client-b", "Bravo", now)],
        )
        connection.execute(
            "INSERT INTO sites (id, client_id, name, created_at) VALUES (?, ?, ?, ?)",
            ("site-a", "client-a", "A-HQ", now),
        )
        connection.execute(
            """INSERT INTO agents
               (id, site_id, token_hash, hostname, os, os_version,
                agent_version, status, enrolled_at, trust_state)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            ("agent-a", "site-a", "h", "A1", "windows", "11", "0.3", "online", now, "active"),
        )
        connection.executemany(
            """INSERT INTO operators
               (id, email, password_hash, role, disabled, token_generation, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            [
                ("op-admin", "admin@t", "h", "admin", 0, 0, now),
                ("op-tech", "tech@t", "h", "operator", 0, 0, now),
                ("op-view", "view@t", "h", "readonly", 0, 0, now),
            ],
        )
        # An audit event with a resolvable agent, and a system event without one.
        connection.executemany(
            """INSERT INTO audit_events
               (id, ts, ts_iso, actor, action, agent_id, detail, prev_hash, event_hash)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            [
                ("ev-agent", now, now, "system", "x", "agent-a", "{}", "0" * 64, "1" * 64),
                ("ev-system", now, now, "system", "y", None, "{}", "1" * 64, "2" * 64),
            ],
        )
        connection.commit()

    command.upgrade(config, "head")

    with sqlite3.connect(db_path) as connection:
        admin_flag = connection.execute(
            "SELECT is_platform_admin FROM operators WHERE id = 'op-admin'"
        ).fetchone()[0]
        tech_flag = connection.execute(
            "SELECT is_platform_admin FROM operators WHERE id = 'op-tech'"
        ).fetchone()[0]
        memberships = {
            (row[0], row[1], row[2])
            for row in connection.execute(
                "SELECT operator_id, client_id, role FROM operator_client_memberships"
            )
        }
        agent_event_org = connection.execute(
            "SELECT organization_id FROM audit_events WHERE id = 'ev-agent'"
        ).fetchone()[0]
        system_event_org = connection.execute(
            "SELECT organization_id FROM audit_events WHERE id = 'ev-system'"
        ).fetchone()[0]

    # Admin promoted to platform admin; non-admins are not.
    assert admin_flag == 1
    assert tech_flag == 0
    # The admin crosses tenants via the flag, so it gets no per-client rows.
    assert not any(op == "op-admin" for op, _, _ in memberships)
    # operator/readonly each get a membership to BOTH clients, equivalent role.
    assert memberships == {
        ("op-tech", "client-a", "client_operator"),
        ("op-tech", "client-b", "client_operator"),
        ("op-view", "client-a", "client_readonly"),
        ("op-view", "client-b", "client_readonly"),
    }
    # Audit anchoring: agent event resolved to its client; system event stays NULL.
    assert agent_event_org == "client-a"
    assert system_event_org is None


def test_unversioned_database_fails_startup_revision_check(tmp_path: Path):
    url = sqlite_url(tmp_path / "unversioned.db")
    with pytest.raises(SchemaRevisionMismatch, match="current=unversioned"):
        asyncio.run(_assert_current(url))


def test_behind_and_unknown_future_revisions_fail_startup_check(tmp_path: Path):
    db_path = tmp_path / "mismatch.db"
    url = sqlite_url(db_path)
    config = migration_config(url)
    command.upgrade(config, "0001")
    with pytest.raises(SchemaRevisionMismatch, match="current=0001"):
        asyncio.run(_assert_current(url))

    with sqlite3.connect(db_path) as connection:
        connection.execute(
            "UPDATE alembic_version SET version_num = 'future-revision'"
        )
        connection.commit()
    with pytest.raises(SchemaRevisionMismatch, match="current=future-revision"):
        asyncio.run(_assert_current(url))


@pytest.mark.skipif(
    not os.getenv("TEST_POSTGRES_URL"),
    reason="TEST_POSTGRES_URL is only configured for the disposable CI database",
)
def test_fresh_postgresql_install_reaches_head():
    url = os.environ["TEST_POSTGRES_URL"]

    async def assert_empty() -> None:
        engine = create_async_engine(url)
        try:
            async with engine.connect() as connection:
                tables = await connection.run_sync(
                    lambda sync_connection: inspect(sync_connection).get_table_names()
                )
            assert tables == [], "TEST_POSTGRES_URL must point to an empty disposable database"
        finally:
            await engine.dispose()

    asyncio.run(assert_empty())
    command.upgrade(migration_config(url), "head")
    asyncio.run(_assert_current(url))


def test_emergency_override_migration_is_additive_and_forward_only(tmp_path: Path):
    """0046 (issue #65): new table, two nullable/defaulted columns, no downgrade."""
    path = tmp_path / "override-migration.db"
    config = migration_config(sqlite_url(path))
    command.upgrade(config, "0045")
    with sqlite3.connect(path) as connection:
        connection.execute(
            "INSERT INTO approval_policies (id, name, scope, scope_id, command_kinds, "
            "required_approvals, request_ttl_seconds, enabled, created_at) "
            "VALUES ('p1', 'strict', 'global', NULL, '[\"powershell\"]', 2, 3600, 1, '2026-10-21')"
        )
        connection.commit()
    command.upgrade(config, "0046")
    with sqlite3.connect(path) as connection:
        assert connection.execute("SELECT version_num FROM alembic_version").fetchone()[0] == "0046"
        tables = {r[0] for r in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        assert "emergency_overrides" in tables
        # An existing policy is not made overridable by applying the revision.
        row = connection.execute(
            "SELECT emergency_override_allowed FROM approval_policies WHERE id = 'p1'"
        ).fetchone()
        assert row[0] == 0
        command_columns = {r[1] for r in connection.execute("PRAGMA table_info(commands)")}
        assert "emergency_override_id" in command_columns
        indexes = {r[1] for r in connection.execute("PRAGMA index_list(emergency_overrides)")}
        assert {"ix_emergency_overrides_client_status", "ix_emergency_overrides_unreviewed"} <= indexes
    with pytest.raises(RuntimeError, match="forward-only"):
        command.downgrade(config, "0045")
    command.upgrade(config, "head")
    asyncio.run(_assert_current(sqlite_url(path)))


def test_evidence_vault_migration_is_additive_with_a_single_active_hold_per_scope(
    tmp_path: Path,
):
    """0047 (issue #81): two new tables, idempotency + one-active-hold indexes."""
    path = tmp_path / "evidence-vault-migration.db"
    config = migration_config(sqlite_url(path))
    command.upgrade(config, "0046")
    command.upgrade(config, "0047")
    with sqlite3.connect(path) as connection:
        assert connection.execute("SELECT version_num FROM alembic_version").fetchone()[0] == "0047"
        tables = {r[0] for r in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        assert {"evidence_vault_records", "evidence_legal_holds"} <= tables
        insert = (
            "INSERT INTO evidence_legal_holds (id, client_id, record_id, scope_key, status, "
            "reason, placed_by_email, placed_at) VALUES (?, 'c1', NULL, '*', ?, 'r', 'a@x', '2026-10-21')"
        )
        connection.execute(insert, ("h1", "active"))
        # A released hold on the same scope never blocks a new active one ...
        connection.execute(insert, ("h0", "released"))
        # ... but a second active hold on the same scope is refused by the index.
        with pytest.raises(sqlite3.IntegrityError):
            connection.execute(insert, ("h2", "active"))
    with pytest.raises(RuntimeError, match="forward-only"):
        command.downgrade(config, "0046")
    command.upgrade(config, "head")
    asyncio.run(_assert_current(sqlite_url(path)))


def test_multi_region_relay_migration_is_additive_and_forward_only(tmp_path: Path):
    """0048 (issue #87): new relay tables plus a nullable agent column."""
    path = tmp_path / "relay-migration.db"
    config = migration_config(sqlite_url(path))
    command.upgrade(config, "0047")
    with sqlite3.connect(path) as connection:
        connection.execute("INSERT INTO clients (id, name, created_at) VALUES ('c1', 'Acme', '2026-10-21')")
        connection.execute(
            "INSERT INTO sites (id, client_id, name, created_at) VALUES ('s1', 'c1', 'HQ', '2026-10-21')"
        )
        connection.execute(
            "INSERT INTO agents (id, site_id, token_hash, hostname, os, os_version, "
            "agent_version, status, enrolled_at) "
            "VALUES ('a1', 's1', 'h', 'pc', 'windows', '11', '0.1.0', 'online', '2026-10-21')"
        )
        connection.commit()
    command.upgrade(config, "0048")
    with sqlite3.connect(path) as connection:
        tables = {r[0] for r in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        assert {
            "relay_regions",
            "relays",
            "relay_keys",
            "tenant_region_policies",
            "relay_forward_receipts",
        } <= tables
        # Existing agents keep working: the route column starts empty.
        assert connection.execute("SELECT relay_route FROM agents WHERE id = 'a1'").fetchone()[0] is None
        receipt_indexes = {
            r[1] for r in connection.execute("PRAGMA index_list(relay_forward_receipts)")
        }
        assert {
            "ix_relay_forward_receipts_received",
            "ix_relay_forward_receipts_agent",
        } <= receipt_indexes
        unique = [
            r for r in connection.execute("PRAGMA index_list(relay_forward_receipts)") if r[2] == 1
        ]
        assert any(
            [c[2] for c in connection.execute(f"PRAGMA index_info({r[1]})")] == ["relay_id", "nonce"]
            for r in unique
        )
    with pytest.raises(RuntimeError, match="forward-only"):
        command.downgrade(config, "0047")
    command.upgrade(config, "head")
    asyncio.run(_assert_current(sqlite_url(path)))


def test_community_package_migration_is_additive_and_forward_only(tmp_path: Path):
    """0050 (issue #74): community registry tables plus nullable provenance."""
    path = tmp_path / "community-migration.db"
    config = migration_config(sqlite_url(path))
    command.upgrade(config, "0049")
    with sqlite3.connect(path) as connection:
        connection.execute(
            "INSERT INTO script_library_items (id, name, normalized_name, latest_version, "
            "record_version, created_by, created_at, updated_at) VALUES "
            "('s1', 'Local', 'local', 1, 1, 'a@x', '2026-11-10', '2026-11-10')"
        )
        connection.execute(
            "INSERT INTO script_versions (id, script_id, version, language, content, "
            "content_sha256, content_bytes, tags, supported_platforms, created_by, created_at) "
            "VALUES ('v1', 's1', 1, 'shell', 'echo', ?, 4, '[]', '[\"linux\"]', 'a@x', '2026-11-10')",
            ("0" * 64,),
        )
        connection.commit()
    command.upgrade(config, "0050")
    with sqlite3.connect(path) as connection:
        assert connection.execute("SELECT version_num FROM alembic_version").fetchone()[0] == "0050"
        tables = {r[0] for r in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        assert {
            "community_publishers",
            "community_publisher_keys",
            "community_packages",
            "community_package_versions",
            "community_package_moderations",
            "community_installs",
        } <= tables
        # Existing library versions keep working: provenance starts empty.
        assert connection.execute(
            "SELECT community_package_version_id FROM script_versions WHERE id = 'v1'"
        ).fetchone()[0] is None
        connection.execute(
            "INSERT INTO community_publishers (id, slug, display_name, status, created_by, created_at) "
            "VALUES ('p1', 'acme', 'Acme', 'active', 'a@x', '2026-11-10')"
        )
        with pytest.raises(sqlite3.IntegrityError):
            connection.execute(
                "INSERT INTO community_publishers (id, slug, display_name, status, created_by, created_at) "
                "VALUES ('p2', 'acme', 'Dup', 'active', 'a@x', '2026-11-10')"
            )
        with pytest.raises(sqlite3.IntegrityError):
            connection.execute(
                "INSERT INTO community_publishers (id, slug, display_name, status, created_by, created_at) "
                "VALUES ('p3', 'other', 'Bad', 'trusted', 'a@x', '2026-11-10')"
            )
    with pytest.raises(RuntimeError, match="forward-only"):
        command.downgrade(config, "0049")
    command.upgrade(config, "head")
    asyncio.run(_assert_current(sqlite_url(path)))


def test_tenant_retention_migration_is_additive_and_forward_only(tmp_path: Path):
    """0049 (issue #88): optional per-tenant overrides; no row means inherit."""
    path = tmp_path / "retention-migration.db"
    config = migration_config(sqlite_url(path))
    command.upgrade(config, "0048")
    with sqlite3.connect(path) as connection:
        connection.execute("INSERT INTO clients (id, name, created_at) VALUES ('c1', 'Acme', '2026-11-10')")
        connection.commit()
    command.upgrade(config, "0049")
    with sqlite3.connect(path) as connection:
        assert connection.execute("SELECT version_num FROM alembic_version").fetchone()[0] == "0049"
        columns = {r[1]: r for r in connection.execute("PRAGMA table_info(tenant_retention_policies)")}
        assert set(columns) == {
            "client_id", "telemetry_days", "command_output_days", "command_record_days",
            "inventory_history_per_section", "alert_days", "notification_days",
            "evidence_default_days", "version", "set_by", "updated_at",
        }
        # Every override is nullable (NULL = inherit); the version is not.
        for name in ("telemetry_days", "alert_days", "evidence_default_days"):
            assert columns[name][3] == 0
        assert columns["version"][3] == 1
        foreign_keys = list(connection.execute("PRAGMA foreign_key_list(tenant_retention_policies)"))
        assert [(r[2], r[6]) for r in foreign_keys] == [("clients", "CASCADE")]
        # No backfill: existing tenants inherit the platform defaults.
        assert connection.execute("SELECT count(*) FROM tenant_retention_policies").fetchone()[0] == 0
        alert_indexes = {r[1] for r in connection.execute("PRAGMA index_list(alerts)")}
        assert "ix_alerts_state_resolved" in alert_indexes
    with pytest.raises(RuntimeError, match="forward-only"):
        command.downgrade(config, "0048")
    command.upgrade(config, "head")
    asyncio.run(_assert_current(sqlite_url(path)))


# --------------------------------------------------------------------------- #
# Dialect-parametrized migration checks (issue #286)
# --------------------------------------------------------------------------- #
@pytest.fixture(
    params=["sqlite", pytest.param("postgresql", marks=pytest.mark.postgres)]
)
def empty_database_url(request, tmp_path: Path) -> str:
    """An empty database on each dialect; PostgreSQL only with TEST_POSTGRES_URL."""
    if request.param == "sqlite":
        return sqlite_url(tmp_path / "empty.db")
    return request.getfixturevalue("pg_database_factory")()


def _execute(url: str, statements: list[tuple[str, dict]]) -> None:
    async def run() -> None:
        engine = create_async_engine(url)
        try:
            async with engine.begin() as connection:
                for sql, params in statements:
                    await connection.execute(text(sql), params)
        finally:
            await engine.dispose()

    asyncio.run(run())


def _scalars(url: str, *queries: str) -> tuple:
    async def run() -> tuple:
        engine = create_async_engine(url)
        try:
            async with engine.connect() as connection:
                return tuple([await connection.scalar(text(query)) for query in queries])
        finally:
            await engine.dispose()

    return asyncio.run(run())


_SEED_TIME = datetime(2026, 7, 29, 12, 0, tzinfo=timezone.utc)
_INSERT_CLIENT = "INSERT INTO clients (id, name, created_at) VALUES (:id, :name, :now)"
_INSERT_SITE = (
    "INSERT INTO sites (id, client_id, name, created_at) "
    "VALUES (:id, :client_id, :name, :now)"
)


@pytest.mark.parametrize(
    "site_names",
    [
        ("HQ", " hq "),  # equal only after lower(trim())
        ("Branch", "Branch"),  # exact duplicates
    ],
)
def test_normalized_name_migration_refuses_duplicate_site_names(
    empty_database_url: str, site_names: tuple[str, str]
):
    config = migration_config(empty_database_url)
    command.upgrade(config, "0012")
    _execute(
        empty_database_url,
        [
            (_INSERT_CLIENT, {"id": "client-a", "name": "North Clinic", "now": _SEED_TIME}),
            (_INSERT_CLIENT, {"id": "client-b", "name": "South Clinic", "now": _SEED_TIME}),
            (_INSERT_SITE, {"id": "site-1", "client_id": "client-a", "name": site_names[0], "now": _SEED_TIME}),
            (_INSERT_SITE, {"id": "site-2", "client_id": "client-a", "name": site_names[1], "now": _SEED_TIME}),
            # The same name under another client is not ambiguous and is not counted.
            (_INSERT_SITE, {"id": "site-3", "client_id": "client-b", "name": site_names[0], "now": _SEED_TIME}),
        ],
    )

    with pytest.raises(
        RuntimeError, match=r"0 duplicate client group\(s\), 1 duplicate site group\(s\)"
    ):
        command.upgrade(config, "head")

    # The refusal leaves the database at 0012 with every row intact.
    assert _scalars(
        empty_database_url,
        "SELECT version_num FROM alembic_version",
        "SELECT count(*) FROM sites",
    ) == ("0012", 3)


def test_normalized_name_migration_refuses_duplicate_client_names_on_each_dialect(
    empty_database_url: str,
):
    config = migration_config(empty_database_url)
    command.upgrade(config, "0012")
    _execute(
        empty_database_url,
        [
            (_INSERT_CLIENT, {"id": "client-a", "name": "North Clinic", "now": _SEED_TIME}),
            (_INSERT_CLIENT, {"id": "client-b", "name": " north clinic ", "now": _SEED_TIME}),
        ],
    )
    with pytest.raises(
        RuntimeError, match=r"1 duplicate client group\(s\), 0 duplicate site group\(s\)"
    ):
        command.upgrade(config, "head")


def _index_shape(url: str) -> dict[str, set[tuple[tuple[str, ...], bool]]]:
    """Per table: every indexed column set and whether it is unique.

    Names are ignored and a UNIQUE constraint counts the same as a unique
    index: drift in semantics is what matters, and the ORM and the migrations
    legitimately spell some of these differently. A non-unique index over a
    column set that is also unique adds nothing and is dropped. Expression
    indexes compare by PostgreSQL's canonical expression text; SQLite cannot
    reflect them, so only the PostgreSQL run covers them.
    """

    def reflect(sync_connection):
        inspector = inspect(sync_connection)
        shape = {}
        for table in inspector.get_table_names():
            if table == "alembic_version":
                continue
            entries = set()
            for index in inspector.get_indexes(table):
                expressions = index.get("expressions") or index["column_names"]
                entries.add(
                    (tuple(str(item) for item in expressions), bool(index["unique"]))
                )
            for constraint in inspector.get_unique_constraints(table):
                entries.add((tuple(constraint["column_names"]), True))
            unique_sets = {columns for columns, unique in entries if unique}
            shape[table] = {
                (columns, unique)
                for columns, unique in entries
                if unique or columns not in unique_sets
            }
        return shape

    async def run():
        engine = create_async_engine(url)
        try:
            async with engine.connect() as connection:
                return await connection.run_sync(reflect)
        finally:
            await engine.dispose()

    return asyncio.run(run())


@pytest.fixture(
    params=["sqlite", pytest.param("postgresql", marks=pytest.mark.postgres)]
)
def database_pair(request, tmp_path: Path) -> tuple[str, str]:
    if request.param == "sqlite":
        return sqlite_url(tmp_path / "migrated.db"), sqlite_url(tmp_path / "orm.db")
    factory = request.getfixturevalue("pg_database_factory")
    return factory(), factory()


# SQLite cannot reflect expression indexes; PostgreSQL compares them.
@pytest.mark.filterwarnings(
    "ignore:Skipped unsupported reflection of expression-based index"
)
def test_orm_metadata_matches_alembic_head_indexes(database_pair: tuple[str, str]):
    """Tests build their schema with ``create_all``; production runs alembic.

    A unique index that exists only in a migration (``ux_commands_agent_nonce``
    did) is a guarantee no create_all-based test ever exercises, and an index
    that exists only on the model never reaches production.
    """
    import app.models.models  # noqa: F401  (registers every table)
    from app.core.database import Base

    migrated_url, orm_url = database_pair
    command.upgrade(migration_config(migrated_url), "head")

    async def create_all() -> None:
        engine = create_async_engine(orm_url)
        try:
            async with engine.begin() as connection:
                await connection.run_sync(Base.metadata.create_all)
        finally:
            await engine.dispose()

    asyncio.run(create_all())
    migrated, orm = _index_shape(migrated_url), _index_shape(orm_url)

    assert sorted(migrated) == sorted(orm)
    drift = {
        table: {
            "alembic_only": sorted(migrated[table] - orm[table]),
            "orm_only": sorted(orm[table] - migrated[table]),
        }
        for table in migrated
        if migrated[table] != orm[table]
    }
    assert drift == {}


@pytest.mark.postgres
def test_every_model_column_binds_against_the_migrated_postgresql_schema(pg_database_url: str):
    """Writes bind each value with the model's column type; asyncpg casts it.

    SQLite ignores those casts, so a model whose column type disagrees with
    what the migration built passes every SQLite test and fails on PostgreSQL.
    scheduled_tasks did: the model cast to ``scheduletargettype``, a type no
    migration created, and every schedule creation in production was a 500.
    Comparing each column with a NULL bound by its model type makes PostgreSQL
    resolve the same cast and operator a write would, with no rows needed.
    """
    import app.models.models  # noqa: F401  (registers every table)
    from sqlalchemy import JSON, bindparam, select
    from sqlalchemy.exc import DBAPIError

    from app.core.database import Base

    command.upgrade(migration_config(pg_database_url), "head")

    async def probe() -> list[str]:
        failures: list[str] = []
        engine = create_async_engine(pg_database_url)
        try:
            async with engine.connect() as connection, connection.begin():
                for table in Base.metadata.sorted_tables:
                    for column in table.columns:
                        # PostgreSQL ``json`` has no equality operator to probe with.
                        if isinstance(column.type, JSON):
                            continue
                        statement = select(column).where(
                            column == bindparam("value", None, type_=column.type)
                        ).limit(0)
                        # A failed statement aborts the transaction; the
                        # savepoint keeps the remaining probes running.
                        try:
                            async with connection.begin_nested():
                                await connection.execute(statement)
                        except DBAPIError as exc:
                            failures.append(f"{table.name}.{column.name}: {str(exc.orig).splitlines()[0]}")
        finally:
            await engine.dispose()
        return failures

    failures = asyncio.run(probe())
    assert not failures, "\n".join(failures)


def test_public_api_token_migration_is_additive_and_forward_only(tmp_path: Path):
    """0051 (issue #72): API token and idempotency tables, nothing else."""
    path = tmp_path / "public-api-migration.db"
    config = migration_config(sqlite_url(path))
    command.upgrade(config, "0050")
    with sqlite3.connect(path) as connection:
        before = {r[0] for r in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    command.upgrade(config, "0051")
    with sqlite3.connect(path) as connection:
        assert connection.execute("SELECT version_num FROM alembic_version").fetchone()[0] == "0051"
        after = {r[0] for r in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        assert after - before == {"api_tokens", "api_idempotency_keys"}
        connection.execute(
            "INSERT INTO operators (id, email, password_hash, role, is_platform_admin, "
            "disabled, token_generation, created_at) VALUES "
            "('o1', 'a@x', 'h', 'admin', 0, 0, 0, '2026-11-12')"
        )
        connection.execute(
            "INSERT INTO clients (id, name, created_at) VALUES ('c1', 'C', '2026-11-12')"
        )
        insert = (
            "INSERT INTO api_tokens (id, operator_id, client_id, name, prefix, token_hash, "
            "role_ceiling, client_role_ceiling, operator_token_generation, created_at, "
            "expires_at) VALUES (?, 'o1', 'c1', 'n', 'nlk_x', ?, ?, ?, 0, "
            "'2026-11-12', '2026-12-12')"
        )
        connection.execute(insert, ("t1", "a" * 64, "readonly", "client_readonly"))
        with pytest.raises(sqlite3.IntegrityError):  # token hash is unique
            connection.execute(insert, ("t2", "a" * 64, "readonly", "client_readonly"))
        with pytest.raises(sqlite3.IntegrityError):  # role ceiling is constrained
            connection.execute(insert, ("t3", "b" * 64, "root", "client_readonly"))
        key = (
            "INSERT INTO api_idempotency_keys (id, principal, idempotency_key, method, "
            "route, request_sha256, created_at, expires_at) VALUES "
            "(?, 'api_token:t1', 'k', 'POST', '/r', ?, '2026-11-12', '2026-11-13')"
        )
        connection.execute(key, ("i1", "0" * 64))
        with pytest.raises(sqlite3.IntegrityError):  # one reservation per key
            connection.execute(key, ("i2", "1" * 64))
    with pytest.raises(RuntimeError, match="forward-only"):
        command.downgrade(config, "0050")


def test_support_tickets_migration_is_additive_and_forward_only(tmp_path: Path):
    """0052 (issue #350): ticket intake and ticket tables, nothing else."""
    path = tmp_path / "support-tickets-migration.db"
    config = migration_config(sqlite_url(path))
    command.upgrade(config, "0051")
    with sqlite3.connect(path) as connection:
        before = {r[0] for r in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    command.upgrade(config, "0052")
    with sqlite3.connect(path) as connection:
        assert connection.execute("SELECT version_num FROM alembic_version").fetchone()[0] == "0052"
        after = {r[0] for r in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        assert after - before == {"ticket_intakes", "tickets"}
        connection.execute("INSERT INTO clients (id, name, created_at) VALUES ('c1', 'C', '2026-11-28')")
        insert = (
            "INSERT INTO tickets (id, client_id, number, status, priority, subject, description, "
            "hostname, os, agent_version, created_at) VALUES "
            "(?, 'c1', 1, 'open', 'normal', 's', 'd', 'h', 'o', 'v', '2026-11-28')"
        )
        connection.execute(insert, ("t1",))
        with pytest.raises(sqlite3.IntegrityError):  # one number per tenant
            connection.execute(insert, ("t2",))
    with pytest.raises(RuntimeError, match="forward-only"):
        command.downgrade(config, "0051")


def test_ticket_support_conversation_link_migration_is_additive(tmp_path: Path):
    """0053 (issue #353): one nullable column linking a ticket to a support chat."""
    path = tmp_path / "ticket-chat-link-migration.db"
    config = migration_config(sqlite_url(path))
    command.upgrade(config, "0052")
    with sqlite3.connect(path) as connection:
        before = {row[1] for row in connection.execute("PRAGMA table_info(tickets)")}
    command.upgrade(config, "0053")
    with sqlite3.connect(path) as connection:
        columns = {row[1]: row for row in connection.execute("PRAGMA table_info(tickets)")}
        assert set(columns) - before == {"support_conversation_id"}
        assert columns["support_conversation_id"][3] == 0  # nullable
        links = {(row[2], row[3], row[6]) for row in connection.execute("PRAGMA foreign_key_list(tickets)")}
        assert ("support_conversations", "support_conversation_id", "SET NULL") in links
    with pytest.raises(RuntimeError, match="forward-only"):
        command.downgrade(config, "0052")


def test_wake_requests_migration_is_additive(tmp_path: Path):
    """0054 (issue #369): one new table for wake requests, nothing else touched."""
    path = tmp_path / "wake-requests-migration.db"
    config = migration_config(sqlite_url(path))
    command.upgrade(config, "0053")
    with sqlite3.connect(path) as connection:
        before = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    command.upgrade(config, "0054")
    with sqlite3.connect(path) as connection:
        after = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        assert after - before == {"wake_requests"}
        links = {(row[2], row[3], row[6]) for row in connection.execute("PRAGMA foreign_key_list(wake_requests)")}
        assert ("agents", "target_agent_id", "CASCADE") in links
        assert ("operators", "requested_by_operator_id", "SET NULL") in links
    with pytest.raises(RuntimeError, match="forward-only"):
        command.downgrade(config, "0053")


def test_every_native_enum_a_model_binds_is_created_by_a_migration():
    """On Postgres, SQLAlchemy casts a native-enum bind to its type name. A
    model declaring a native enum over a column a migration made VARCHAR
    fails every insert with "type does not exist"; SQLite never notices."""
    import re

    from sqlalchemy import Enum

    from app.models.models import Base

    migrations = "\n".join(
        path.read_text(encoding="utf-8")
        for path in (Path(__file__).resolve().parents[1] / "alembic" / "versions").glob("*.py")
    ).lower()
    missing = [
        f"{table.name}.{column.name} ({column.type.name})"
        for table in Base.metadata.sorted_tables
        for column in table.columns
        if isinstance(column.type, Enum)
        and column.type.native_enum
        and not re.search(rf"""name\s*=\s*["']{re.escape(column.type.name.lower())}["']""", migrations)
    ]
    assert missing == [], "declare these native_enum=False or create the type in a migration"
