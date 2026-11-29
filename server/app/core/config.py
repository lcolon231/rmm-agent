# SPDX-License-Identifier: AGPL-3.0-only
"""Application configuration loaded from environment variables."""
from functools import lru_cache

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class DatabaseConfigurationError(RuntimeError):
    """Raised when DATABASE_URL cannot select a supported database driver."""


def normalize_database_url(database_url: str) -> str:
    """Return a SQLAlchemy async URL without exposing credentials in errors."""
    value = database_url.strip()
    if value.startswith("postgresql+asyncpg://"):
        return value
    if value.startswith("postgresql://"):
        return value.replace("postgresql://", "postgresql+asyncpg://", 1)
    if value.startswith("postgres://"):
        return value.replace("postgres://", "postgresql+asyncpg://", 1)
    if value.startswith("sqlite+aiosqlite://"):
        return value

    if value.startswith(("http://", "https://")):
        raise DatabaseConfigurationError(
            "DATABASE_URL must be a PostgreSQL connection string, not a "
            "Supabase project/API URL. In Supabase, open Connect, copy the "
            "Session pooler connection string, and store it in Render as "
            "DATABASE_URL."
        )
    raise DatabaseConfigurationError(
        "DATABASE_URL must use postgresql+asyncpg://, postgresql://, or "
        "postgres://. sqlite+aiosqlite:// is supported only for development "
        "and tests."
    )


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env", env_file_encoding="utf-8", extra="ignore"
    )

    # --- Core ---
    app_name: str = "NodeLink RMM"
    environment: str = "development"
    debug: bool = True
    # Log every SQL statement. Separate from DEBUG so local runs stay readable.
    sql_echo: bool = False

    # Optional read-only assistant. Credentials never belong in dashboard config.
    assistant_enabled: bool = False
    assistant_provider: str = "openai"
    assistant_model: str = ""
    assistant_api_key: SecretStr | None = None
    assistant_history_key: SecretStr | None = None  # base64url 32-byte AES-GCM
    assistant_pilot_operator_ids: str = ""  # comma-separated; empty = all authenticated

    # Public HTTPS base URL clients use to reach this deployment (through the
    # TLS-terminating proxy), e.g. https://rmm.example.com. Required in
    # production, where it must be https://.
    public_base_url: str | None = None

    # Whether to trust X-Forwarded-For from the immediate upstream when
    # deriving the client IP (rate limiting, audit). Enable ONLY when uvicorn
    # is reachable exclusively through the trusted proxy — with this on, a
    # directly-reachable app port lets any caller spoof their address.
    trust_proxy_headers: bool = False

    # --- Database ---
    # Example: postgresql+asyncpg://rmm:rmm@localhost:5432/rmm
    database_url: str = "postgresql+asyncpg://rmm:rmm@localhost:5432/rmm"

    # --- Security ---
    # Used to sign server-issued JWTs (dashboard sessions + agent command tokens).
    # Generate with: python -c "import secrets; print(secrets.token_urlsafe(48))"
    secret_key: str = "CHANGE_ME_IN_PRODUCTION"
    jwt_algorithm: str = "HS256"
    access_token_expire_minutes: int = 60

    # --- Public API (issue #72) ---
    # Tenant-scoped API tokens for the versioned public surface. A token's
    # lifetime is mandatory and bounded; the dashboard keeps using JWTs.
    api_token_default_ttl_days: int = 30
    api_token_max_ttl_days: int = 90
    api_token_max_active_per_operator: int = 20
    # Per-token request budgets (sliding 60 s window, per process). Mutating
    # requests count against both budgets.
    public_api_rate_limit_per_minute: int = 120
    public_api_mutating_rate_limit_per_minute: int = 30
    # How long a completed Idempotency-Key reservation replays its response.
    idempotency_key_ttl_hours: int = 24
    # Serve /docs, /redoc and /openapi.json. Off in production unless opted in;
    # the reviewed contract is the committed docs/api/openapi-v1.json.
    expose_openapi: bool = False

    # Failed logins allowed per (client IP, email) within the window before
    # further attempts are rejected with 429.
    login_max_failures: int = 5
    login_window_seconds: int = 300
    # Enrollment attempts (successful or failed) allowed per source IP in the
    # process-local window. Multi-worker deployments require the shared limiter
    # tracked in docs/agent-enrollment/open-issues.md.
    enrollment_rate_limit_attempts: int = 10
    enrollment_rate_limit_window_seconds: int = 60
    enrollment_token_default_expiry_hours: int = 24
    enrollment_token_max_expiry_days: int = 30
    enrollment_token_max_uses: int = 100

    # Agent credential lifetime and loss-safe renewal (issue #125). An enrolled
    # agent holds a bearer credential with a finite lifetime and renews it before
    # expiry. On renewal the just-superseded credential stays valid for a bounded
    # overlap window so a lost renewal response cannot strand a healthy endpoint:
    # the agent keeps working on the old credential and simply retries. Keep the
    # overlap well below the lifetime — it only needs to cover a renewal retry.
    agent_credential_lifetime_seconds: int = 86_400  # 24h
    agent_credential_overlap_seconds: int = 600  # 10 min
    # An endpoint powered off across the normal lifetime may reattach with the
    # still-current expired bearer for this long. Zero disables reattach. The
    # hard ceiling prevents a configuration typo from making recovery
    # effectively unbounded; 30 days covers ordinary extended shutdowns.
    agent_credential_reattach_window_seconds: int = Field(
        default=2_592_000, ge=0, le=31_536_000
    )

    # --- Administrative session management (issue #69) ---
    # Sessions are tracked server side so they can be inventoried and revoked
    # individually. Two independent ceilings bound one:
    #   absolute -> a hard wall set at sign-in that refresh can never move, so a
    #               session cannot be renewed indefinitely.
    #   idle     -> ends a session that stops being used, which is what limits
    #               the value of an unattended logged-in browser.
    admin_session_absolute_lifetime_seconds: int = 28_800  # 8h
    admin_session_idle_timeout_seconds: int = 1_800  # 30 min
    # `last_seen_at` is only written when the stored value is already older than
    # this, so idle tracking costs a bounded number of writes rather than one
    # per request. Keep it well below the idle timeout or the timeout becomes
    # imprecise in the operator's favour.
    admin_session_last_seen_write_interval_seconds: int = 60
    # Ceiling on concurrent live sessions per operator. Reaching it ends the
    # oldest rather than refusing the new sign-in: locking someone out of their
    # own account is a worse failure than closing a stale tab.
    admin_session_max_concurrent: int = 10
    # Sessions minted before this feature carry no `sid`. They are accepted
    # until they expire on their own so upgrading does not sign the whole fleet
    # out, but they are unmanaged: absent from the inventory and revocable only
    # in bulk. Set false to refuse them outright and force re-authentication.
    admin_session_accept_legacy_tokens: bool = True

    # --- Break-glass emergency access (issue #69) ---
    # Break-glass deliberately bypasses MFA -- it is the escape hatch for the
    # case where MFA itself is what locked the operator out -- so its blast
    # radius is bounded by time and by noise rather than by another factor.
    break_glass_enabled: bool = True
    # Break-glass sessions get their own, much shorter absolute lifetime.
    break_glass_session_lifetime_seconds: int = 3_600  # 1h
    # Activation attempts allowed per source IP in the window. Tighter than
    # login: this endpoint is unauthenticated by necessity and guards the most
    # privileged credential in the deployment.
    break_glass_max_attempts: int = 5
    break_glass_window_seconds: int = 900

    # --- Multi-factor authentication (issue #67) ---
    # Enforcement is a three-position lever, and the three positions exist so a
    # fleet can be migrated without locking anyone out:
    #   off      -> MFA endpoints refuse; login is password-only. The rollback
    #               position: flipping back here restores password-only login
    #               without touching the schema or deleting a credential.
    #   optional -> operators may enrol, and anyone who HAS a credential must
    #               use it. This is the staging position: enrolment happens
    #               under real enforcement for the enrolled, with no lockout
    #               risk for the not-yet-enrolled.
    #   required -> operators at or above mfa_required_minimum_role must hold a
    #               credential. An unenrolled operator can still authenticate
    #               with a password but receives a session restricted to
    #               enrolment, so the requirement cannot strand them.
    mfa_enforcement: str = "optional"  # off | optional | required
    # Which roles the "required" mode applies to, by privilege floor. Admins are
    # the default because they are the accounts whose compromise is unbounded.
    mfa_required_minimum_role: str = "admin"  # readonly | operator | admin
    # WebAuthn Relying Party ID: the registrable domain credentials are scoped
    # to. Unset derives it from public_base_url's host, which is what a single
    # deployment wants. Set it explicitly only to scope credentials to a parent
    # domain. It cannot be changed without invalidating every credential
    # registered under the old value, so it is treated as immutable in practice.
    mfa_rp_id: str | None = None
    # Human-readable RP name shown in the browser's authenticator prompt.
    mfa_rp_name: str | None = None  # defaults to app_name
    # Exact origins accepted in clientDataJSON, comma-separated. Unset derives
    # the single origin from public_base_url. This is the phishing-resistance
    # boundary: every entry here is a site allowed to complete a ceremony, so it
    # is an exact-match allow-list with no wildcards.
    mfa_allowed_origins: str = ""
    # A challenge is single-use and expires this quickly. Long enough for a user
    # to find a security key, short enough to bound a stolen challenge.
    mfa_challenge_ttl_seconds: int = 300
    # Lifetime of the restricted token issued after a correct password but
    # before the second factor. Only the MFA completion endpoints accept it.
    mfa_pending_token_ttl_seconds: int = 600
    # How recently a session must have proven possession of an authenticator to
    # perform a step-up-gated operation. Past this, the operation is refused
    # until the session re-asserts.
    mfa_step_up_max_age_seconds: int = 900
    # Recovery codes minted per batch. Generating a batch invalidates the last.
    mfa_recovery_code_count: int = 10
    # Ceiling on registered authenticators per operator, so enrolment cannot be
    # used to grow a table without bound.
    mfa_max_credentials_per_operator: int = 10
    # Failed second-factor attempts allowed per (client IP, operator) in the
    # window. Shares the process-local limiter caveat documented in ratelimit.py.
    mfa_max_failures: int = 5
    mfa_window_seconds: int = 300
    # Require the authenticator to report user verification (PIN/biometric), not
    # merely user presence. This is what makes the factor two-factor on its own.
    mfa_require_user_verification: bool = True

    # --- Email one-time-code second factor (issue #226) ---
    # An emailed code is NOT phishing-resistant. WebAuthn resists phishing
    # because the browser binds the assertion to an origin; a code read off a
    # screen and typed into a look-alike page carries no such binding. This
    # lever therefore decides what the weaker factor is *allowed to do*, and the
    # three positions are the three defensible answers:
    #   off            -> email is never a factor. The default, and the position
    #                     a deployment that has issued keys to everyone should
    #                     stay in. Enrolment and login by email both refuse.
    #   fallback_only  -> email is a login factor ONLY for an operator with no
    #                     active authenticator. An operator who holds a key must
    #                     still use it, so enabling this cannot downgrade an
    #                     already-protected account; it only covers people who
    #                     would otherwise have no second factor at all.
    #   always         -> email is offered alongside WebAuthn to everyone. This
    #                     reduces every account to the weaker factor, including
    #                     accounts that hold a key, because an attacker can
    #                     simply phish the code and never touch the
    #                     authenticator. Choose it knowingly or not at all.
    # No position lets an email code satisfy step-up. That gate gets the same
    # treatment as recovery codes, for the same reason: device revocation,
    # recovery-code minting, and operator administration must not be reachable
    # by phishing six digits.
    mfa_email_code_policy: str = "off"  # off | fallback_only | always
    # Digits per code. Six is the familiar format, and its 10^6 space is only
    # safe because mfa_email_code_max_attempts and the send limiter below bound
    # guessing to single digits of attempts per code and per window. Raise this
    # before relaxing either of those.
    mfa_email_code_length: int = 6
    # A code lives this long. Long enough to survive ordinary mail latency,
    # short enough that a code sitting in a mailbox is not a standing credential.
    mfa_email_code_ttl_seconds: int = 600  # 10m
    # Verification attempts allowed against a single code before it is burned.
    # This, not the code's entropy, is what makes six digits defensible.
    mfa_email_code_max_attempts: int = 5
    # Codes that may be *sent* per operator, and per source IP, in the window.
    # Send is rate limited separately from verify: they are different abuses
    # (mailbox flooding versus guessing) and sharing a budget would let either
    # one exhaust the other. Shares the process-local limiter caveat in
    # ratelimit.py.
    mfa_email_send_max_per_window: int = 3
    mfa_email_send_window_seconds: int = 900

    # --- Personalized agent installer downloads (issue #9) ---
    # Path to the pre-built, signed stock Windows installer the server bundles
    # into a personalized download. The server never rebuilds or re-signs it — it
    # ships the verified artifact as-is and only adds a sidecar token file. Unset
    # disables the feature (the download endpoint returns 503).
    installer_artifact_path: str | None = None
    # Optional expected SHA-256 (hex) of the artifact. When set, a mismatch fails
    # closed so a tampered stock installer is never distributed.
    installer_artifact_sha256: str | None = None
    # Human-facing version label recorded with each download for audit/lineage.
    installer_artifact_version: str = "unknown"
    # Lifetime of the short-lived, single-use enrollment token minted into a
    # personalized download. Kept small so a leaked package expires quickly.
    installer_token_ttl_seconds: int = 3_600  # 1h

    # Ed25519 private key (PEM) used to SIGN commands sent to agents.
    # Agents hold the matching public key and verify every command before executing.
    # Generate a keypair with the helper in scripts/gen_command_keys.py
    command_signing_key_path: str = "command_signing_key.pem"
    # Stable identifier for the single-key fallback. For staged rotation,
    # point this at a JSON registry containing active/overlap/retired keys.
    command_signing_key_id: str = "default"
    command_signing_keyring_path: str | None = None

    # --- Agent policy ---
    heartbeat_interval_seconds: int = 60
    # Endpoint is flagged offline after this many missed heartbeats.
    offline_after_missed: int = 3

    # --- Wake-on-LAN (issue #369) ---
    # How many same-site wake proxies one wake is sent from, so a proxy on the
    # wrong segment does not make the wake fail.
    wake_proxy_count: int = 3
    # A pending wake with no heartbeat from its target after this long reads
    # as no_response.
    wake_no_response_seconds: int = 300

    # --- Command concurrency and admission ---
    # Admission control: the maximum number of *outstanding* commands (queued,
    # dispatched, running, or result-pending — anything not in a terminal
    # state) an agent may have at once. Dispatching past this is refused, so an
    # operator or a bug
    # cannot pile unbounded work on one endpoint.
    max_outstanding_commands_per_agent: int = 100
    # Delivery pacing: the most commands handed to an agent in a single
    # heartbeat. The agent executes one at a time (its concurrency contract),
    # so a large backlog drains over several beats instead of arriving at once.
    max_commands_per_heartbeat: int = 10
    # A dispatched command is eligible for safe re-delivery after this lease.
    # New agents durably reserve before execution, so re-delivery repairs a
    # lost heartbeat response or stop-before-start without duplicate execution.
    command_redelivery_seconds: int = 120

    # --- Interactive shell sessions (issue #61) ---
    # Server-authoritative bounds for a live shell session. The absolute
    # lifetime caps total duration; the idle timeout ends a session with no I/O.
    # The output cap bounds total streamed bytes (fail closed on exceed). At most
    # one active session per agent is admitted. The poll timeout bounds how long
    # a long-poll waits for a frame before returning empty. While a session is
    # still pending, the output long-poll uses the shorter pending timeout so an
    # operator's view reflects the agent attaching within about a second rather
    # than waiting a full poll timeout for a frame that cannot arrive yet.
    shell_session_max_lifetime_seconds: int = 1800
    shell_session_idle_timeout_seconds: int = 300
    shell_session_output_byte_limit: int = 1024 * 1024
    shell_session_max_concurrent_per_agent: int = 1
    shell_session_poll_timeout_seconds: int = 25
    shell_session_pending_poll_timeout_seconds: float = 1.0
    shell_session_max_frame_bytes: int = 16 * 1024
    shell_session_relay_buffer_bytes: int = 128 * 1024
    shell_session_input_buffer_bytes: int = 64 * 1024
    shell_session_relay_max_frames: int = 128

    # --- MeshCentral remote desktop integration (issue #62) ---
    # MeshCentral is a separate security and operational boundary. NodeLink only
    # authorizes, identity-maps, and audits a session *launch*; it mints a
    # short-lived, single-device access URL through MeshCentral's own API and
    # never proxies the desktop stream. "disabled" is the fail-closed default;
    # every launch is refused while disabled. The admin credential is
    # environment-only and is never persisted or returned by any API or audit
    # detail. The login-material encryption key is a base64url-encoded 32-byte
    # AES-GCM key used only if minted material must briefly survive a retry; a
    # launch that needs it fails closed when it is absent or malformed.
    meshcentral_provider: str = "disabled"  # disabled | enabled
    meshcentral_base_url: str | None = None  # https:// MeshCentral server
    meshcentral_admin_token: str | None = None  # env-only, never persisted
    meshcentral_admin_username: str | None = None  # env-only, never persisted
    meshcentral_login_cookie_encryption_key: str | None = None  # base64url 32B
    meshcentral_tls_pin_sha256: str | None = None  # optional cert/SPKI pin
    meshcentral_login_ttl_seconds: int = Field(default=120, ge=30, le=600)
    meshcentral_request_timeout_seconds: int = Field(default=10, ge=1, le=30)
    meshcentral_dns_timeout_seconds: int = Field(default=5, ge=1, le=30)
    meshcentral_mapping_sync_interval_seconds: int = Field(
        default=900, ge=60, le=86_400
    )
    meshcentral_mapping_stale_after_seconds: int = Field(
        default=86_400, ge=300, le=604_800
    )
    meshcentral_max_launches_per_operator_per_minute: int = Field(
        default=5, ge=1, le=60
    )

    @property
    def offline_threshold_seconds(self) -> int:
        return self.heartbeat_interval_seconds * self.offline_after_missed

    # --- External audit-anchor publication (issue #76) ---
    # Backend that publishes anchor Merkle roots to an external immutable
    # destination. "none" disables publication (a loud warning is logged in
    # production). "filesystem" writes to an append-only directory (real
    # immutability only on a WORM/object-lock mount). "s3" writes to an
    # S3-compatible bucket with Object Lock.
    anchor_publish_backend: str = "none"  # none | filesystem | s3
    # How often the scheduler creates a new anchor (if events accrued) and
    # publishes any unpublished ones.
    anchor_publish_interval_seconds: int = 3600
    # Warn when the oldest unpublished anchor is older than this — the window
    # during which a database-owning attacker could rewrite history unnoticed.
    anchor_publish_lag_alert_seconds: int = 7200

    # filesystem backend
    anchor_publish_dir: str = "/var/lib/nodelink/anchors"

    # s3 backend (credentials come from the standard AWS chain — env,
    # instance profile, etc. — never from settings, never stored in receipts)
    anchor_s3_bucket: str | None = None
    anchor_s3_prefix: str = "nodelink/anchors"
    anchor_s3_region: str | None = None
    anchor_s3_endpoint_url: str | None = None  # set for MinIO/Backblaze/etc.
    # Object Lock retention applied to each published object. GOVERNANCE lets a
    # privileged user bypass with a special permission; COMPLIANCE cannot be
    # bypassed by anyone until the window elapses. Days = 0 disables setting
    # retention (bucket-default or none).
    anchor_s3_object_lock_mode: str = "COMPLIANCE"  # GOVERNANCE | COMPLIANCE
    anchor_s3_retain_days: int = 3650

    # --- Immutable evidence vault (issue #81) ---
    # Where signed evidence packages (which embed the anchor receipts) are
    # retained. "none" disables the vault: store requests fail with an explicit
    # unsupported state. "filesystem" is application-enforced only (real WORM
    # needs a WORM mount). "s3" writes to an Object Lock bucket, so retention
    # and legal hold are enforced by the storage itself, not just NodeLink.
    evidence_vault_backend: str = "none"  # none | filesystem | s3
    evidence_vault_dir: str = "/var/lib/nodelink/evidence-vault"
    evidence_vault_s3_bucket: str | None = None
    evidence_vault_s3_prefix: str = "nodelink/evidence"
    evidence_vault_s3_region: str | None = None
    evidence_vault_s3_endpoint_url: str | None = None
    evidence_vault_s3_object_lock_mode: str = "COMPLIANCE"  # GOVERNANCE | COMPLIANCE
    # Minimum retention applied to every stored package. A store request may
    # ask for longer (up to evidence_vault_max_retention_days), never shorter.
    evidence_vault_retention_days: int = 2555
    evidence_vault_max_retention_days: int = 36500
    # Background re-verification of stored objects and legal-hold reconciliation.
    evidence_vault_verify_interval_seconds: int = 86400
    evidence_vault_verify_batch_size: int = 100

    # --- Storage growth / retention (issue #114) ---
    # Telemetry (heartbeats) is high-volume, non-compliance data. Rows older
    # than this are pruned. 0 disables pruning (unbounded — not recommended).
    telemetry_retention_days: int = 30
    # Captured command stdout/stderr can be the largest single data class. Past
    # this age the *text* is cleared from terminal commands while the row and
    # its accountability metadata (exit code, truncation totals) — and the audit
    # events — are kept. 0 disables clearing. Audit events, anchors, and anchor
    # receipts are NEVER pruned, so chain/anchor verification is unaffected.
    command_output_retention_days: int = 90
    # How many historical snapshots to keep per (agent, section). The newest is
    # never pruned regardless of this value: it is the endpoint's current
    # reported state, not history, and deleting it would make a managed machine
    # look like it had never reported. 0 disables inventory pruning.
    inventory_history_per_section: int = 50
    # Phase-1 monitoring bounds (issue #41). Schema validation applies the
    # hard per-policy/check limits; these settings cap deployment-wide growth
    # and the retained result history for each endpoint/check pair.
    monitoring_max_policies: int = 500
    monitoring_max_checks_per_policy: int = 100
    monitoring_check_interval_min_seconds: int = 30
    monitoring_check_interval_max_seconds: int = 86_400
    check_result_history_per_key: int = 100
    monitoring_max_maintenance_windows: int = 500

    # --- Patch installation and reboot policy (issue #53) ---
    # Defaults applied when a patch policy revision leaves them unset. Reboot
    # stays fail-safe (never) at the policy level; these bound the values a
    # policy may carry.
    patch_install_default_max_attempts: int = 2
    patch_reboot_default_delay_seconds: int = 300

    # --- Patch compliance reporting (issue #54) ---
    # A scan older than this is reported "stale". The scope size is capped so a
    # single report cannot iterate an unbounded fleet; history is bounded to the
    # retained snapshots.
    patch_compliance_stale_after_hours: int = 24
    patch_compliance_max_endpoints: int = 5000
    patch_compliance_history_limit: int = 50

    # --- Alert email delivery (issue #45) ---
    # "disabled" is the safe default. "resend" uses the HTTPS Email API;
    # credentials remain environment-only and are never persisted or returned.
    email_alert_provider: str = "disabled"  # disabled | resend
    email_alert_resend_api_key: str | None = None
    email_alert_sender: str | None = None
    # Comma-separated, deployment-owned distribution list (maximum 50).
    email_alert_recipients: str = ""
    # Optional dashboard origin used for alert links in messages. When absent,
    # messages contain the alert id but no clickable link.
    email_alert_dashboard_base_url: str | None = None
    email_alert_poll_interval_seconds: int = 15
    email_alert_batch_size: int = 25
    email_alert_max_attempts: int = 5
    email_alert_backoff_base_seconds: int = 30
    email_alert_backoff_max_seconds: int = 3600
    email_alert_claim_timeout_seconds: int = 300
    email_alert_request_timeout_seconds: int = 10

    # --- Signed webhook delivery (issue #46) ---
    # Base64url-encoded 32-byte AES-GCM key used only to encrypt endpoint
    # signing secrets at rest. Endpoint creation and rotation fail closed when
    # it is absent or malformed; the value is never returned or persisted.
    webhook_secret_encryption_key: str | None = None
    webhook_poll_interval_seconds: int = Field(default=15, ge=1, le=3600)
    webhook_batch_size: int = Field(default=25, ge=1, le=100)
    webhook_max_attempts: int = Field(default=5, ge=1, le=20)
    webhook_backoff_base_seconds: int = Field(default=30, ge=1, le=3600)
    webhook_backoff_max_seconds: int = Field(default=3600, ge=1, le=86_400)
    webhook_claim_timeout_seconds: int = Field(default=300, ge=30, le=3600)
    webhook_request_timeout_seconds: int = Field(default=10, ge=1, le=30)
    webhook_dns_timeout_seconds: int = Field(default=5, ge=1, le=30)
    webhook_max_endpoints: int = Field(default=50, ge=1, le=100)

    # --- Immutable script library (issue #47) ---
    script_library_max_items: int = Field(default=1_000, ge=1, le=10_000)
    script_library_max_versions_per_script: int = Field(
        default=100, ge=1, le=1_000
    )
    script_library_max_content_bytes: int = Field(
        default=57_344, ge=1_024, le=57_344
    )

    # --- Moderated community script repository (issue #74) ---
    community_max_publishers: int = Field(default=200, ge=1, le=10_000)
    community_max_keys_per_publisher: int = Field(default=5, ge=1, le=20)
    community_max_packages: int = Field(default=2_000, ge=1, le=20_000)
    community_max_versions_per_package: int = Field(default=100, ge=1, le=1_000)
    # Separate 32-byte AES-GCM key for expiring per-run parameter values. It
    # must remain stable while prepared value sets may still be consumed.
    script_parameter_encryption_key: str | None = None
    script_parameter_value_ttl_seconds: int = Field(
        default=86_400, ge=300, le=604_800
    )
    script_parameter_max_values_bytes: int = Field(
        default=32_768, ge=1_024, le=65_536
    )
    script_parameter_max_sets_per_version: int = Field(
        default=10_000, ge=1, le=100_000
    )

    # Endpoint support chat. The browser origin is required before enabling it.
    support_chat_base_url: str | None = None
    support_chat_max_message_bytes: int = Field(default=4096, ge=1, le=4096)
    support_chat_max_messages: int = Field(default=500, ge=1, le=500)
    support_chat_max_open_per_agent: int = Field(default=1, ge=1, le=1)
    support_chat_token_ttl_seconds: int = Field(default=900, ge=60, le=900)
    support_chat_retention_days: int = Field(default=30, ge=0)
    support_chat_notice_version: str = "1"

    # Endpoint support tickets (issue #350). The end-user form is served at the
    # support chat origin (support_chat_base_url). Each cap may be lowered, not raised.
    support_ticket_intake_ttl_seconds: int = Field(default=900, ge=60, le=3600)
    support_ticket_max_subject_bytes: int = Field(default=200, ge=1, le=200)
    support_ticket_max_description_bytes: int = Field(default=4096, ge=1, le=4096)
    support_ticket_max_open_per_agent: int = Field(default=5, ge=1, le=5)
    support_ticket_max_intakes_per_hour: int = Field(default=5, ge=1, le=5)

    # --- Multi-region relays (issue #87) ---
    # Off by default: while disabled, any request carrying relay forwarding
    # headers is refused (fail closed) and heartbeats carry no routing manifest,
    # so agents keep polling the origin exactly as before.
    relay_routing_enabled: bool = False
    # Accepted difference between the relay's signed timestamp and server time.
    relay_clock_skew_seconds: int = Field(default=120, ge=5, le=600)
    # Store-and-forward bound: a relay may hold an agent request at most this
    # long (signed queued_at -> server receipt) before the server refuses it.
    relay_max_forward_age_seconds: int = Field(default=300, ge=10, le=3600)
    relay_max_forward_body_bytes: int = Field(
        default=1_048_576, ge=4_096, le=8_388_608
    )
    relay_route_manifest_ttl_seconds: int = Field(default=3600, ge=300, le=86_400)
    relay_max_routes: int = Field(default=8, ge=1, le=16)
    # Forward receipts are the replay guard; they must outlive the accepted
    # skew + forward age window, which the minimum of one day guarantees.
    relay_receipt_retention_days: int = Field(default=7, ge=1, le=365)

    # --- Tenant-specific retention (issue #88) ---
    # Platform defaults for the classes #88 brings under retention. 0 keeps the
    # data forever, which is what every deployment did before #88, so these are
    # inert until an operator opts in. Command records are terminal command rows
    # (scheduled task runs are command rows, so this is also task history);
    # alerts are *resolved* alerts with their events and observations;
    # notifications are terminal email/webhook deliveries and their attempts.
    command_record_retention_days: int = Field(default=0, ge=0)
    alert_retention_days: int = Field(default=0, ge=0)
    notification_retention_days: int = Field(default=0, ge=0)
    # Platform floors: no tenant override (and no positive platform default)
    # may be shorter. The command-record floor stays well past any command's
    # signed validity window so a deleted row never matters for replay review.
    retention_min_telemetry_days: int = Field(default=1, ge=1)
    retention_min_command_output_days: int = Field(default=1, ge=1)
    retention_min_command_record_days: int = Field(default=30, ge=1)
    retention_min_inventory_history_per_section: int = Field(default=1, ge=1)
    retention_min_alert_days: int = Field(default=30, ge=1)
    retention_min_notification_days: int = Field(default=7, ge=1)
    # Platform ceilings on tenant overrides (storage bound). 0 means no ceiling;
    # a tenant may then also choose 0 ("keep forever").
    retention_max_telemetry_days: int = Field(default=3650, ge=0)
    retention_max_command_output_days: int = Field(default=3650, ge=0)
    retention_max_command_record_days: int = Field(default=3650, ge=0)
    retention_max_inventory_history_per_section: int = Field(default=1000, ge=0)
    retention_max_alert_days: int = Field(default=3650, ge=0)
    retention_max_notification_days: int = Field(default=3650, ge=0)
    # Each tenant/category deletes in id-ordered batches of this size, and at
    # most retention_max_rows_per_sweep rows per sweep; the rest waits for the
    # next sweep, so one tenant's backlog cannot hold a transaction open.
    retention_batch_size: int = Field(default=5000, ge=1, le=50_000)
    retention_max_rows_per_sweep: int = Field(default=1_000_000, ge=1)

    # How often the retention sweep runs.
    retention_sweep_interval_seconds: int = 86_400  # daily
    # Filesystem path whose free space is reported/alerted in /storage/status
    # (server host disk backing logs, backups, and — for local DBs — data).
    retention_disk_path: str = "/"

    # Observability thresholds: a breach sets an alert flag in /storage/status
    # and logs a warning from the retention sweeper. They do not delete data.
    heartbeat_backlog_alert: int = 5_000_000    # total heartbeat rows
    command_backlog_alert: int = 1_000_000      # total command rows
    disk_free_alert_bytes: int = 1_073_741_824  # 1 GiB free remaining


@lru_cache
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
