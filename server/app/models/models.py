# SPDX-License-Identifier: AGPL-3.0-only
"""ORM models for NodeLink RMM.

Entity overview:

    Client         a customer org (e.g. "Bayshore Family Practice")
      └─ Site      a physical/logical location under a client
           └─ EnrollmentToken   one-time token used to enroll agents at a site
           └─ Agent             an enrolled endpoint
                └─ Heartbeat     periodic telemetry sample
                └─ Command       a queued/executed instruction
                └─ AuditEvent    append-only record of anything meaningful
"""
from __future__ import annotations

import enum
import uuid
from datetime import datetime, timezone

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    Enum,
    Float,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
    String,
    Text,
    UniqueConstraint,
    JSON,
    func,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.database import Base


def _uuid() -> str:
    return str(uuid.uuid4())


def _now() -> datetime:
    return datetime.now(timezone.utc)


class SupportConversationStatus(str, enum.Enum):
    open = "open"
    closed = "closed"


class SupportParty(str, enum.Enum):
    end_user = "end_user"
    technician = "technician"


class SupportConversation(Base):
    __tablename__ = "support_conversations"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    agent_id: Mapped[str] = mapped_column(ForeignKey("agents.id", ondelete="CASCADE"))
    client_id: Mapped[str] = mapped_column(ForeignKey("clients.id", ondelete="CASCADE"))
    status: Mapped[SupportConversationStatus] = mapped_column(Enum(SupportConversationStatus, native_enum=False), default=SupportConversationStatus.open)
    opened_by: Mapped[SupportParty] = mapped_column(Enum(SupportParty, native_enum=False), default=SupportParty.end_user)
    subject: Mapped[str | None] = mapped_column(String(120))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    last_message_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    closed_by_operator_id: Mapped[str | None] = mapped_column(ForeignKey("operators.id", ondelete="SET NULL"))
    token_hash: Mapped[str] = mapped_column(String(64))
    token_expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    notice_version: Mapped[str | None] = mapped_column(String(32))
    notice_acknowledged_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    __table_args__ = (
        Index("ix_support_agent_status", "agent_id", "status"),
        Index("ix_support_client_status", "client_id", "status"),
        # Serves retention (status = closed AND closed_at < cutoff) without
        # scanning conversations per agent.
        Index("ix_support_status_closed_at", "status", "closed_at"),
    )


class SupportMessage(Base):
    __tablename__ = "support_messages"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    conversation_id: Mapped[str] = mapped_column(ForeignKey("support_conversations.id", ondelete="CASCADE"))
    seq: Mapped[int] = mapped_column(Integer)
    sender: Mapped[SupportParty] = mapped_column(Enum(SupportParty, native_enum=False))
    operator_id: Mapped[str | None] = mapped_column(ForeignKey("operators.id", ondelete="SET NULL"))
    body: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    read_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    __table_args__ = (UniqueConstraint("conversation_id", "seq", name="uq_support_message_seq"),)


class TicketStatus(str, enum.Enum):
    open = "open"
    in_progress = "in_progress"
    resolved = "resolved"
    closed = "closed"


# Statuses that count against support_ticket_max_open_per_agent.
TICKET_ACTIVE_STATUSES = (TicketStatus.open, TicketStatus.in_progress)


class TicketPriority(str, enum.Enum):
    low = "low"
    normal = "normal"
    high = "high"
    urgent = "urgent"


class TicketIntake(Base):
    """A single-use credential an agent mints so the end user can submit one ticket.

    Only the SHA-256 of the intake token is stored. Submitting spends it
    (``spent_at`` set, hash cleared); rows are also what the hourly per-endpoint
    intake bound counts.
    """

    __tablename__ = "ticket_intakes"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    agent_id: Mapped[str] = mapped_column(ForeignKey("agents.id", ondelete="CASCADE"))
    client_id: Mapped[str] = mapped_column(ForeignKey("clients.id", ondelete="CASCADE"))
    token_hash: Mapped[str] = mapped_column(String(64))
    token_expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    # The Windows user the tray reports; NULL until the tray supplies it.
    submitter_username: Mapped[str | None] = mapped_column(String(256))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    spent_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    __table_args__ = (Index("ix_ticket_intakes_agent_created", "agent_id", "created_at"),)


class Ticket(Base):
    """A request an end user submitted from an endpoint (see GLOSSARY.md)."""

    __tablename__ = "tickets"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    client_id: Mapped[str] = mapped_column(ForeignKey("clients.id", ondelete="CASCADE"))
    # Kept when the endpoint is deleted; the context snapshot still names it.
    agent_id: Mapped[str | None] = mapped_column(ForeignKey("agents.id", ondelete="SET NULL"))
    # Numbered per tenant, so a ticket number discloses nothing about other tenants.
    number: Mapped[int] = mapped_column(Integer)
    status: Mapped[TicketStatus] = mapped_column(Enum(TicketStatus, native_enum=False), default=TicketStatus.open)
    priority: Mapped[TicketPriority] = mapped_column(Enum(TicketPriority, native_enum=False), default=TicketPriority.normal)
    category: Mapped[str | None] = mapped_column(String(64))
    assignee_operator_id: Mapped[str | None] = mapped_column(ForeignKey("operators.id", ondelete="SET NULL"))
    # Scrubbed text only (redaction.scrub_text).
    subject: Mapped[str] = mapped_column(String(255))
    description: Mapped[str] = mapped_column(Text)
    submitter_username: Mapped[str | None] = mapped_column(String(256))
    # Context snapshot at submission.
    hostname: Mapped[str] = mapped_column(String(255), default="")
    os: Mapped[str] = mapped_column(String(201), default="")
    agent_version: Mapped[str] = mapped_column(String(50), default="")
    last_heartbeat_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    # First time an operator opened the ticket; NULL drives the new-ticket badge.
    viewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # The support chat last started from this ticket (issue #353). Cleared when
    # chat retention prunes the conversation.
    support_conversation_id: Mapped[str | None] = mapped_column(ForeignKey("support_conversations.id", ondelete="SET NULL"))
    __table_args__ = (
        UniqueConstraint("client_id", "number", name="uq_ticket_client_number"),
        Index("ix_tickets_client_status", "client_id", "status"),
        Index("ix_tickets_agent_status", "agent_id", "status"),
    )


class OperatorRole(str, enum.Enum):
    """What a human operator may do. Ordered from least to most privilege.

    readonly  -> can view clients, sites, agents, command history, audit
    operator  -> everything readonly can, plus provisioning and dispatching
    admin     -> everything, plus managing other operators
    """
    readonly = "readonly"
    operator = "operator"
    admin = "admin"


class ScriptExecutionScope(str, enum.Enum):
    """The single explicit arbitrary-script boundary granted to an operator."""

    global_ = "global"
    site = "site"
    agent = "agent"


class ClientRole(str, enum.Enum):
    """Per-client (tenant) role granted through OperatorClientMembership (#66).

    Mirrors the global OperatorRole tiers, scoped to one client:
    client_readonly -> view that client's sites, agents, history, audit
    client_operator -> everything readonly can, plus provisioning/dispatch
    client_admin    -> everything, within that client
    """

    client_admin = "client_admin"
    client_operator = "client_operator"
    client_readonly = "client_readonly"


class AgentStatus(str, enum.Enum):
    pending = "pending"      # enrolled, no heartbeat yet
    online = "online"
    offline = "offline"


class AgentTrustState(str, enum.Enum):
    """Whether the server still trusts an agent's credentials. Deliberately
    separate from AgentStatus: online/offline says whether the machine is
    reachable, trust says whether we will act on its behalf at all.

    active      -> normal operation
    quarantined -> authenticates, but receives no commands and may not submit
                   results; reversible by an operator
    revoked     -> credentials fail authentication entirely; terminal — the
                   machine must re-enroll under a new identity
    """
    active = "active"
    quarantined = "quarantined"
    revoked = "revoked"


class EnrollmentTokenStatus(str, enum.Enum):
    active = "active"
    used = "used"
    expired = "expired"
    revoked = "revoked"


class CommandKind(str, enum.Enum):
    powershell = "powershell"
    shell = "shell"
    collect_inventory = "collect_inventory"
    # Typed Windows Update scan (issue #51). Like collect_inventory it is a
    # read-only, bounded typed operation, not arbitrary script execution: it
    # triggers an on-demand scan whose normalized result lands in the
    # windows_updates inventory section.
    scan_updates = "scan_updates"
    # Selective Windows Update installation typed operation.
    install_updates = "install_updates"
    # Capability-gated remediation operations (issue #59). These are typed,
    # policy-bounded commands; they never accept script text.
    file_upload = "file_upload"
    file_download = "file_download"
    registry_read = "registry_read"
    registry_write = "registry_write"
    registry_delete = "registry_delete"
    remediation_rollback = "remediation_rollback"
    # Capability-gated, policy-bound endpoint power operations (issue #60).
    reboot = "reboot"
    shutdown = "shutdown"
    cancel_power_action = "cancel_power_action"
    # Capability-gated, bounded Windows event log query (issue #58). Metadata
    # only: the agent returns structured <System> fields, never message text or
    # EventData, so no PHI-bearing free text crosses the wire or is stored.
    query_event_log = "query_event_log"
    # Package-provider operations (issue #55). scan_packages is a read-only typed
    # discovery whose result lands in the installed_packages inventory section;
    # install_packages installs/upgrades an explicit, bounded set of packages via
    # winget (default) or the opt-in, capability-gated chocolatey provider.
    scan_packages = "scan_packages"
    install_packages = "install_packages"
    # MSI/EXE software deployment (issue #56): authenticated HTTPS download,
    # SHA-256 (and optional Authenticode) verification, bounded install with an
    # argument policy and timeout, exit-code mapping, and reboot policy.
    deploy_software = "deploy_software"
    # Windows service and process management operations (issue #57).
    list_services = "list_services"
    control_service = "control_service"
    list_processes = "list_processes"
    terminate_process = "terminate_process"
    # Signed, staged agent self-update and rollback (issue #63). The signed
    # payload carries the published release metadata: version, channel, platform,
    # artifact URL/digest/size, and the anti-rollback floor. The agent verifies
    # the artifact against that signed digest, replaces itself atomically,
    # restarts, health-checks the new build, and restores the retained previous
    # build automatically when the check fails. Neither kind carries script text.
    agent_self_update = "agent_self_update"
    agent_update_rollback = "agent_update_rollback"
    # Wake-on-LAN through a same-site wake proxy (issue #369). The command goes
    # to the *proxy*, never the sleeping target: its signed payload is the
    # target's MAC list, and the proxy only ever broadcasts magic packets for
    # those MACs. Dispatched by the wake endpoint, not the generic one.
    wake_on_lan = "wake_on_lan"


class CommandStatus(str, enum.Enum):
    queued = "queued"
    dispatched = "dispatched"
    running = "running"
    result_pending = "result_pending"
    succeeded = "succeeded"
    failed = "failed"
    expired = "expired"


class ShellSessionStatus(str, enum.Enum):
    """Lifecycle of an interactive shell session (issue #61).

    pending    -> authorized and created; the agent has not yet attached
    active     -> the agent attached; streaming I/O may flow
    closed     -> ended normally by the operator or agent
    denied     -> refused at open time (kept only when a row is persisted)
    timed_out  -> ended by the server on idle or absolute-lifetime expiry
    failed     -> ended on a transport/limit fault (fail closed)

    Terminal states are closed, denied, timed_out, and failed.
    """

    pending = "pending"
    active = "active"
    closed = "closed"
    denied = "denied"
    timed_out = "timed_out"
    failed = "failed"


class MeshMappingState(str, enum.Enum):
    """Whether a NodeLink agent's mapping to a MeshCentral node is usable (#62).

    active   -> the node exists in MeshCentral and was seen recently; launches
                may proceed if authorization also holds
    stale    -> the mapping has not been reconciled within the staleness window,
                or the node was not present in the last device-list sync; a
                launch is refused (fail closed) until reconciliation refreshes it
    unmapped -> the node was explicitly removed from MeshCentral; launches refuse
    conflict -> more than one agent claims the same MeshCentral node id; refuse
    """

    active = "active"
    stale = "stale"
    unmapped = "unmapped"
    conflict = "conflict"


class MeshMappingOrigin(str, enum.Enum):
    """How a mapping was created. v1 supports manual admin mapping only;
    reconciliation never creates active mappings, it only ages/refreshes them."""

    manual = "manual"
    reconciled = "reconciled"


class MeshLaunchStatus(str, enum.Enum):
    """Lifecycle of a MeshCentral remote-desktop launch record (#62).

    requested  -> authorized launch inserted, before minting access
    authorized -> MeshCentral minted a scoped, short-lived access URL
    denied     -> refused at the API boundary (authz/mapping/provider)
    failed     -> MeshCentral was unavailable or rejected the mint (fail closed)
    closed     -> operator ended the NodeLink-side record (best-effort revoke)
    """

    requested = "requested"
    authorized = "authorized"
    denied = "denied"
    failed = "failed"
    closed = "closed"


class ScheduleTargetType(str, enum.Enum):
    agent = "agent"
    site = "site"


class ScheduleConcurrencyPolicy(str, enum.Enum):
    skip = "skip"
    queue = "queue"
    allow = "allow"


class ScheduleMisfirePolicy(str, enum.Enum):
    run_once = "run_once"
    skip = "skip"


class MonitoringScope(str, enum.Enum):
    """Where a monitoring policy or maintenance window applies (issue #41).

    Ordered least- to most-specific. Effective policy for an agent merges the
    applicable levels with most-specific-wins, so a per-agent policy overrides
    the site, client, and global ones for the same check. A client level is
    included beyond ``ScriptExecutionScope`` because MSPs manage monitoring at
    the customer boundary, not only per site.
    """

    global_ = "global"
    client = "client"
    site = "site"
    agent = "agent"


class CheckType(str, enum.Enum):
    """The check kinds a policy may configure and #42 evaluates."""

    offline = "offline"
    cpu = "cpu"
    memory = "memory"
    disk = "disk"
    service = "service"
    reboot_pending = "reboot_pending"
    uptime = "uptime"
    patch_age = "patch_age"


class CheckResultStatus(str, enum.Enum):
    """Evaluation outcome for one check on one agent.

    ``unknown`` is distinct from ``ok``: it means the check could not be
    evaluated (the agent did not report, or the metric was unavailable), which
    a technician must be able to tell apart from a passing check.
    """

    ok = "ok"
    warning = "warning"
    critical = "critical"
    unknown = "unknown"


class AlertState(str, enum.Enum):
    """Lifecycle state for one deduplicated monitoring alert.

    #43 drives ``open`` and automatic ``resolved`` transitions. The
    ``acknowledged`` value is reserved for #44's role-gated technician action
    so mixed server versions share one stable database contract.
    """

    open = "open"
    acknowledged = "acknowledged"
    resolved = "resolved"


class AlertEventType(str, enum.Enum):
    """Immutable lifecycle transitions and technician actions (#44)."""

    state_imported = "state_imported"
    opened = "opened"
    reopened = "reopened"
    acknowledged = "acknowledged"
    assigned = "assigned"
    commented = "commented"
    manual_resolution = "manual_resolution"
    automatic_recovery = "automatic_recovery"
    policy_revised = "policy_revised"
    policy_deleted = "policy_deleted"
    policy_superseded = "policy_superseded"


class EmailDeliveryStatus(str, enum.Enum):
    """Durable state for one alert email recipient (#45)."""

    pending = "pending"
    sending = "sending"
    retrying = "retrying"
    sent = "sent"
    failed = "failed"
    suppressed = "suppressed"


class EmailAttemptStatus(str, enum.Enum):
    """Immutable outcome for one provider call."""

    sending = "sending"
    sent = "sent"
    retrying = "retrying"
    failed = "failed"


class WebhookDeliveryStatus(str, enum.Enum):
    """Durable state for one signed webhook event delivery (#46)."""

    pending = "pending"
    sending = "sending"
    retrying = "retrying"
    delivered = "delivered"
    failed = "failed"
    suppressed = "suppressed"


class WebhookAttemptStatus(str, enum.Enum):
    """Immutable outcome for one pinned webhook HTTP request."""

    sending = "sending"
    delivered = "delivered"
    retrying = "retrying"
    failed = "failed"


class ScriptLanguage(str, enum.Enum):
    """Script interpreters supported by the Milestone 1 library."""

    powershell = "powershell"
    shell = "shell"


class ScriptReviewState(str, enum.Enum):
    """Final review decisions. No row means the version is still a draft."""

    approved = "approved"
    rejected = "rejected"


class ScriptParameterKind(str, enum.Enum):
    """Supported immutable script parameter definition kinds (issue #48)."""

    string = "string"
    number = "number"
    boolean = "boolean"
    choice = "choice"
    secret = "secret"


class AssistantConversation(Base):
    __tablename__ = "assistant_conversations"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    operator_id: Mapped[str] = mapped_column(ForeignKey("operators.id", ondelete="CASCADE"), index=True)
    client_id: Mapped[str] = mapped_column(ForeignKey("clients.id", ondelete="CASCADE"), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)


class AssistantRun(Base):
    __tablename__ = "assistant_runs"
    __table_args__ = (UniqueConstraint("conversation_id", "request_id", name="uq_assistant_request"),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    conversation_id: Mapped[str] = mapped_column(ForeignKey("assistant_conversations.id", ondelete="CASCADE"), index=True)
    request_id: Mapped[str] = mapped_column(String(36))
    status: Mapped[str] = mapped_column(String(20), default="running")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, index=True)
    deadline: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    body: Mapped[bytes] = mapped_column(LargeBinary)  # AES-GCM, never plaintext
    tool_count: Mapped[int] = mapped_column(Integer, default=0)
    usage_tokens: Mapped[int] = mapped_column(Integer, default=0)


class Client(Base):
    __tablename__ = "clients"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)

    sites: Mapped[list["Site"]] = relationship(
        back_populates="client", cascade="all, delete-orphan"
    )


class Operator(Base):
    """A human user of the RMM. Distinct from an Agent (a machine)."""
    __tablename__ = "operators"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    email: Mapped[str] = mapped_column(String(320), unique=True, index=True, nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    role: Mapped[OperatorRole] = mapped_column(
        Enum(OperatorRole), default=OperatorRole.readonly, nullable=False
    )
    # Deployment-wide superuser (issue #66). A platform admin sees and
    # administers every client/tenant and manages operator-client memberships;
    # it is the only principal that crosses the tenant boundary. Everyone else is
    # authorized per client through OperatorClientMembership (default deny).
    is_platform_admin: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default="0", nullable=False
    )
    # Arbitrary PowerShell/shell execution is independently default-denied,
    # including for admins. A non-NULL scope is an explicit permission grant;
    # scope_id is required for site/agent scopes and NULL for global.
    script_execution_scope: Mapped[ScriptExecutionScope | None] = mapped_column(
        # ``values_callable`` keeps the stored labels on the enum *values*
        # ("global"), matching the Postgres type created in migration 0010.
        # Without it SQLAlchemy persists the member *names*, and the global
        # scope would be written as "global_", which the type rejects.
        Enum(
            ScriptExecutionScope,
            values_callable=lambda enum_type: [item.value for item in enum_type],
        ),
        nullable=True,
    )
    script_execution_scope_id: Mapped[str | None] = mapped_column(
        String(36), nullable=True
    )
    disabled: Mapped[bool] = mapped_column(Boolean, default=False)
    # Monotonic token version. Every JWT carries the generation it was minted
    # under; bumping this immediately invalidates all outstanding tokens for
    # this operator (logout-everywhere / revocation after a suspected leak).
    token_generation: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    # When this operator last generated a recovery-code batch (issue #67).
    # Enrollment state itself is not duplicated here — it is derived from the
    # operator's un-revoked webauthn_credentials rows, so there is exactly one
    # source of truth for "does this person have a second factor".
    mfa_recovery_codes_generated_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True)
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)

    webauthn_credentials: Mapped[list["WebAuthnCredential"]] = relationship(
        back_populates="operator", cascade="all, delete-orphan"
    )
    client_memberships: Mapped[list["OperatorClientMembership"]] = relationship(
        back_populates="operator", cascade="all, delete-orphan"
    )
    sessions: Mapped[list["OperatorSession"]] = relationship(
        back_populates="operator", cascade="all, delete-orphan"
    )


class OperatorClientMembership(Base):
    """A grant of one role over one client/tenant (issue #66).

    Tenant authorization is default deny: an operator can see and act on a client
    only through a membership here, or by being a platform admin. Granting or
    revoking a membership is audited and bumps the operator's ``token_generation``
    so outstanding tokens are immediately re-evaluated. Client-level for v1; the
    existing ``script_execution_scope`` still narrows command targets within a
    client the operator already belongs to.
    """

    __tablename__ = "operator_client_memberships"
    __table_args__ = (
        # One role per (operator, client). Re-granting replaces the row.
        UniqueConstraint(
            "operator_id", "client_id", name="uq_operator_client_membership"
        ),
        Index("ix_operator_client_memberships_operator", "operator_id"),
        Index("ix_operator_client_memberships_client", "client_id"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    operator_id: Mapped[str] = mapped_column(
        ForeignKey("operators.id", ondelete="CASCADE"), nullable=False
    )
    client_id: Mapped[str] = mapped_column(
        ForeignKey("clients.id", ondelete="CASCADE"), nullable=False
    )
    role: Mapped[ClientRole] = mapped_column(Enum(ClientRole), nullable=False)
    # Accountability for the grant: the acting platform admin's email and the
    # mandatory reason recorded when the membership was created.
    granted_by: Mapped[str | None] = mapped_column(String(320))
    reason: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_now, nullable=False
    )

    operator: Mapped["Operator"] = relationship(back_populates="client_memberships")
    client: Mapped["Client"] = relationship()


class Site(Base):
    __tablename__ = "sites"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    client_id: Mapped[str] = mapped_column(
        ForeignKey("clients.id", ondelete="CASCADE"), nullable=False
    )
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)

    client: Mapped["Client"] = relationship(back_populates="sites")
    agents: Mapped[list["Agent"]] = relationship(
        back_populates="site", cascade="all, delete-orphan"
    )
    enrollment_tokens: Mapped[list["EnrollmentToken"]] = relationship(
        back_populates="site", cascade="all, delete-orphan"
    )


Index(
    "ux_clients_name_normalized",
    func.lower(func.trim(Client.name)),
    unique=True,
)
Index(
    "ux_sites_client_name_normalized",
    Site.client_id,
    func.lower(func.trim(Site.name)),
    unique=True,
)


class EnrollmentToken(Base):
    """One-time (or limited-use) token that lets an installer enroll agents at a
    specific site. We store only the hash; the plaintext is shown once at
    creation and handed to the installer."""
    __tablename__ = "enrollment_tokens"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    site_id: Mapped[str] = mapped_column(
        ForeignKey("sites.id", ondelete="CASCADE"), nullable=False
    )
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    # Non-secret support identifier. This is deliberately only the first few
    # characters of the random token and is safe to show in masked list views.
    token_prefix: Mapped[str] = mapped_column(String(12), default="", nullable=False)
    name: Mapped[str] = mapped_column(String(200), default="Enrollment token", nullable=False)
    description: Mapped[str | None] = mapped_column(Text)
    label: Mapped[str | None] = mapped_column(String(200))
    assigned_user_id: Mapped[str | None] = mapped_column(
        ForeignKey("operators.id", ondelete="SET NULL"), index=True
    )
    environment: Mapped[str | None] = mapped_column(String(100))
    hostname_restriction: Mapped[str | None] = mapped_column(String(255))
    agent_name_restriction: Mapped[str | None] = mapped_column(String(255))
    labels: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    max_uses: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    uses: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    revoked: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    created_by_id: Mapped[str | None] = mapped_column(
        ForeignKey("operators.id", ondelete="SET NULL"), index=True
    )
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoked_by_id: Mapped[str | None] = mapped_column(
        ForeignKey("operators.id", ondelete="SET NULL"), index=True
    )
    notes: Mapped[str | None] = mapped_column(Text)

    site: Mapped["Site"] = relationship(back_populates="enrollment_tokens")
    assigned_user: Mapped["Operator | None"] = relationship(
        foreign_keys=[assigned_user_id]
    )
    created_by: Mapped["Operator | None"] = relationship(
        foreign_keys=[created_by_id]
    )
    revoked_by: Mapped["Operator | None"] = relationship(
        foreign_keys=[revoked_by_id]
    )

    @property
    def status(self) -> EnrollmentTokenStatus:
        if self.revoked or self.revoked_at is not None:
            return EnrollmentTokenStatus.revoked
        if self.expires_at is None:
            # Legacy tokens without an expiry fail closed.
            return EnrollmentTokenStatus.expired
        exp = self.expires_at
        if exp.tzinfo is None:
            exp = exp.replace(tzinfo=timezone.utc)
        if exp <= datetime.now(timezone.utc):
            return EnrollmentTokenStatus.expired
        if self.uses >= self.max_uses:
            return EnrollmentTokenStatus.used
        return EnrollmentTokenStatus.active

    @property
    def is_usable(self) -> bool:
        return self.status == EnrollmentTokenStatus.active


class InstallerDownload(Base):
    """Audit/retention record for one personalized installer download (issue #9).

    A technician downloads a site-scoped package that bundles the stock signed
    installer with a short-lived, single-use enrollment token. Only metadata is
    stored here: the token's secret lives (hashed) on the linked EnrollmentToken,
    never on this row. The record supports the download audit trail, expiry/
    revocation display, and retention cleanup.
    """
    __tablename__ = "installer_downloads"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    site_id: Mapped[str] = mapped_column(
        ForeignKey("sites.id", ondelete="CASCADE"), nullable=False, index=True
    )
    # The single-use token minted into this package. SET NULL keeps the download
    # record if the token row is ever pruned.
    enrollment_token_id: Mapped[str | None] = mapped_column(
        ForeignKey("enrollment_tokens.id", ondelete="SET NULL"), index=True
    )
    created_by_id: Mapped[str | None] = mapped_column(
        ForeignKey("operators.id", ondelete="SET NULL"), index=True
    )
    created_by_email: Mapped[str | None] = mapped_column(String(320))
    # Which stock artifact was shipped, and its verified digest — evidence the
    # download carried a known, untampered installer.
    artifact_version: Mapped[str] = mapped_column(String(100), default="", nullable=False)
    artifact_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    token_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


class Agent(Base):
    __tablename__ = "agents"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    site_id: Mapped[str] = mapped_column(
        ForeignKey("sites.id", ondelete="CASCADE"), nullable=False
    )
    # SHA-256 of the agent's long-lived bearer token.
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    credential_fingerprint: Mapped[str | None] = mapped_column(String(64), index=True)
    credential_issued_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    credential_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # Loss-safe rotation overlap (issue #125). On renewal the just-superseded
    # bearer moves here and stays valid until previous_token_expires_at, a
    # bounded window, so a dropped renewal response never strands the agent —
    # it keeps authenticating on the old credential and retries.
    previous_token_hash: Mapped[str | None] = mapped_column(String(64), index=True)
    previous_token_expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True)
    )
    # Monotonic rotation counter (lineage/audit) and the last rotation nonce, so
    # a verbatim renewal replay (same nonce) is rejected while a genuine retry
    # with a fresh nonce is not.
    credential_generation: Mapped[int] = mapped_column(
        Integer, default=1, server_default="1", nullable=False
    )
    last_rotation_nonce: Mapped[str | None] = mapped_column(String(64))
    last_renewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    name: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    hostname: Mapped[str] = mapped_column(String(255), default="")
    os: Mapped[str] = mapped_column(String(100), default="")
    os_version: Mapped[str] = mapped_column(String(100), default="")
    agent_version: Mapped[str] = mapped_column(String(50), default="")
    architecture: Mapped[str] = mapped_column(String(100), default="", nullable=False)
    environment: Mapped[str | None] = mapped_column(String(100))
    labels: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    owner_user_id: Mapped[str | None] = mapped_column(
        ForeignKey("operators.id", ondelete="SET NULL"), index=True
    )
    enrolled_by_token_id: Mapped[str | None] = mapped_column(
        ForeignKey("enrollment_tokens.id", ondelete="SET NULL"), index=True
    )
    ip_address: Mapped[str | None] = mapped_column(String(64))
    # Versions this agent most recently advertised. Empty means commands fail
    # closed until a compatible agent checks in.
    command_envelope_versions: Mapped[list[str]] = mapped_column(
        JSON, default=list, nullable=False
    )
    # Optional feature capabilities this agent most recently advertised (issue
    # #61), e.g. "shell-session-v2". NULL/empty means the agent predates or does
    # not support the capability, so features that require it fail closed as
    # "unsupported" rather than being offered.
    supported_capabilities: Mapped[list[str] | None] = mapped_column(JSON)
    # Release channel this endpoint reported following (issue #63). NULL means
    # the endpoint predates self-update or has not reported one, so it is only
    # ever targeted by a stable-channel release.
    update_channel: Mapped[str | None] = mapped_column(String(16))
    # Ingress path of the most recent accepted check-in (issue #87): a relay id,
    # or "origin" for a direct request. NULL until the first beat after the
    # relay-routing revision. Server-observed, never agent-reported.
    relay_route: Mapped[str | None] = mapped_column(String(36))

    status: Mapped[AgentStatus] = mapped_column(
        Enum(AgentStatus), default=AgentStatus.pending
    )
    trust_state: Mapped[AgentTrustState] = mapped_column(
        Enum(AgentTrustState), default=AgentTrustState.active, nullable=False
    )
    trust_state_reason: Mapped[str | None] = mapped_column(Text)
    trust_state_changed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True)
    )
    trust_state_changed_by: Mapped[str | None] = mapped_column(String(320))
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    enrolled_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    # Latest inventory snapshot (hardware + installed software), stored as JSON.
    inventory: Mapped[dict | None] = mapped_column(JSON)

    site: Mapped["Site"] = relationship(back_populates="agents")
    owner_user: Mapped["Operator | None"] = relationship(foreign_keys=[owner_user_id])
    enrolled_by_token: Mapped["EnrollmentToken | None"] = relationship(
        foreign_keys=[enrolled_by_token_id]
    )
    heartbeats: Mapped[list["Heartbeat"]] = relationship(
        back_populates="agent", cascade="all, delete-orphan"
    )
    commands: Mapped[list["Command"]] = relationship(
        back_populates="agent", cascade="all, delete-orphan"
    )


class Heartbeat(Base):
    __tablename__ = "heartbeats"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    agent_id: Mapped[str] = mapped_column(
        ForeignKey("agents.id", ondelete="CASCADE"), nullable=False, index=True
    )
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, index=True)

    cpu_percent: Mapped[float] = mapped_column(Float, default=0.0)
    mem_percent: Mapped[float] = mapped_column(Float, default=0.0)
    disk_percent: Mapped[float] = mapped_column(Float, default=0.0)
    uptime_seconds: Mapped[int] = mapped_column(Integer, default=0)
    logged_in_user: Mapped[str | None] = mapped_column(String(255))

    agent: Mapped["Agent"] = relationship(back_populates="heartbeats")


class Command(Base):
    __tablename__ = "commands"
    __table_args__ = (
        # Global task-run history (issue #50) orders newest-first across every
        # endpoint and filters by created_at range; index the sort/range key.
        Index("ix_commands_created_at", "created_at"),
        # Replay protection: a signed nonce is single-use per agent (alembic
        # 0003/0012). Declared here too so create_all-based tests enforce it.
        Index("ux_commands_agent_nonce", "agent_id", "nonce", unique=True),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    agent_id: Mapped[str] = mapped_column(
        ForeignKey("agents.id", ondelete="CASCADE"), nullable=False, index=True
    )
    kind: Mapped[CommandKind] = mapped_column(Enum(CommandKind), nullable=False)
    payload: Mapped[dict] = mapped_column(JSON, default=dict)
    envelope_version: Mapped[str] = mapped_column(String(32), nullable=False)
    schema_version: Mapped[int | None] = mapped_column(Integer)
    issued_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    nonce: Mapped[str | None] = mapped_column(String(64))
    signing_key_id: Mapped[str | None] = mapped_column(String(64))
    # Base64 Ed25519 signature over the canonical command bytes.
    signature: Mapped[str] = mapped_column(Text, default="")

    status: Mapped[CommandStatus] = mapped_column(
        Enum(CommandStatus), default=CommandStatus.queued, index=True
    )
    exit_code: Mapped[int | None] = mapped_column(Integer)
    # SENSITIVE (issue #112): captured command output can contain endpoint
    # secrets. It is classified sensitive data: only ever returned through the
    # role-gated, audited command-detail read (command_detail.viewed), never
    # copied into audit-event detail, logs, or diagnostics. Do not add it to an
    # audit `detail`, a log line, or an error message.
    stdout: Mapped[str | None] = mapped_column(Text)
    stderr: Mapped[str | None] = mapped_column(Text)
    # Truncation evidence from the agent's bounded capture. NULL means the
    # result predates output limits (or none was reported) — unknown, not
    # "complete". The totals are the byte counts the child actually produced.
    stdout_truncated: Mapped[bool | None] = mapped_column(Boolean)
    stderr_truncated: Mapped[bool | None] = mapped_column(Boolean)
    stdout_total_bytes: Mapped[int | None] = mapped_column(BigInteger)
    stderr_total_bytes: Mapped[int | None] = mapped_column(BigInteger)

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    dispatched_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # Agent-local completion time reported from the durable result outbox.
    # completed_at remains the server acknowledgement/persistence time.
    agent_completed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True)
    )
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    # Run provenance (issue #50). Answers "who ran what, from where" on the run
    # row itself, not just in the tamper-evident audit log. All nullable so the
    # column set is backfill-free: NULL means "not recorded" (e.g. historic rows
    # or ad-hoc commands with no library origin), never a positive claim.
    #
    # The operator who dispatched the run. actor_email is denormalized for
    # display; actor_operator_id is the durable link (SET NULL if the operator is
    # later removed, so the run record survives).
    actor_email: Mapped[str | None] = mapped_column(String(320))
    actor_operator_id: Mapped[str | None] = mapped_column(
        ForeignKey("operators.id", ondelete="SET NULL"), index=True
    )
    # Script-library origin, when the run came from a reviewed script version and
    # (optionally) a captured parameter value set. RESTRICT would block deleting
    # referenced versions; the library keeps versions immutable, so a plain FK is
    # enough and SET NULL preserves the run if a value set is ever purged.
    script_version_id: Mapped[str | None] = mapped_column(
        ForeignKey("script_versions.id", ondelete="SET NULL"), index=True
    )
    script_parameter_value_set_id: Mapped[str | None] = mapped_column(
        ForeignKey("script_parameter_value_sets.id", ondelete="SET NULL")
    )
    # Link to the command.dispatched audit event so a run points back at its
    # place in the hash chain. SET NULL keeps the run if audit is ever pruned.
    dispatch_audit_event_id: Mapped[str | None] = mapped_column(
        ForeignKey("audit_events.id", ondelete="SET NULL")
    )
    # The approval this run spent, when policy required one (issue #64). This is
    # the execution binding recorded on the run itself: it answers "who else
    # authorized this, and against which reviewed payload" without reconstructing
    # it from the audit chain. NULL means no policy required approval — never a
    # claim that approval was waived. SET NULL rather than CASCADE so purging
    # approval history can never quietly delete command records.
    approval_request_id: Mapped[str | None] = mapped_column(
        ForeignKey("approval_requests.id", ondelete="SET NULL"), index=True
    )
    # Execution binding for a justified emergency override (#65): the run
    # carries which exception record authorized it in place of an approval.
    # Same NULL semantics and SET NULL rationale as ``approval_request_id``.
    emergency_override_id: Mapped[str | None] = mapped_column(
        ForeignKey("emergency_overrides.id", ondelete="SET NULL"), index=True
    )
    # Forward-compat lifecycle/lineage for recurring scheduling (#49) and retries.
    # No producer populates these yet; they land now so scheduling/retry work
    # needs no second migration. planned_at is the scheduled fire time; attempt
    # numbers a run within its retry lineage; parent_command_id chains a retry to
    # the run it superseded.
    planned_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    attempt: Mapped[int] = mapped_column(
        Integer, default=1, server_default="1", nullable=False
    )
    parent_command_id: Mapped[str | None] = mapped_column(
        ForeignKey("commands.id", ondelete="SET NULL")
    )

    agent: Mapped["Agent"] = relationship(back_populates="commands")


class ShellSession(Base):
    """An authorized, bounded, audited interactive shell session (issue #61).

    This row persists lifecycle and bounds/evidence — never streamed input or
    output bytes, which are sensitive exactly like ``Command.stdout``/``stderr``
    and use a bounded in-memory relay. It is the durable record an operator and the
    audit log point at: who opened it, against which agent, under what limits,
    and how it ended.
    """

    __tablename__ = "shell_sessions"
    __table_args__ = (
        Index("ix_shell_sessions_agent_status", "agent_id", "status"),
        Index("ix_shell_sessions_created_at", "created_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    agent_id: Mapped[str] = mapped_column(
        ForeignKey("agents.id", ondelete="CASCADE"), nullable=False, index=True
    )
    # The operator who opened the session. actor_email is denormalized for
    # display; operator_id is the durable link (SET NULL if the operator is
    # later removed, so the session record survives).
    operator_id: Mapped[str | None] = mapped_column(
        ForeignKey("operators.id", ondelete="SET NULL"), index=True
    )
    actor_email: Mapped[str | None] = mapped_column(String(320))

    status: Mapped[ShellSessionStatus] = mapped_column(
        Enum(ShellSessionStatus),
        default=ShellSessionStatus.pending,
        nullable=False,
        index=True,
    )
    # The negotiated agent capability that authorized this session, e.g.
    # "shell-session-v2"; recorded so a later protocol revision stays auditable.
    capability_version: Mapped[str | None] = mapped_column(String(64))
    close_reason: Mapped[str | None] = mapped_column(String(64))

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_now, nullable=False
    )
    activated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_activity_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # Server-authoritative deadlines. absolute_deadline caps total lifetime;
    # idle_deadline is pushed forward on each I/O frame and caps inactivity.
    absolute_deadline: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    idle_deadline: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    # Bounds and running evidence (byte/frame counters, sequence high-water
    # marks). No I/O payloads are ever stored here.
    output_bytes_limit: Mapped[int | None] = mapped_column(BigInteger)
    output_bytes_total: Mapped[int] = mapped_column(
        BigInteger, default=0, server_default="0", nullable=False
    )
    frames_out: Mapped[int] = mapped_column(
        BigInteger, default=0, server_default="0", nullable=False
    )
    frames_in: Mapped[int] = mapped_column(
        BigInteger, default=0, server_default="0", nullable=False
    )
    client_last_seq: Mapped[int] = mapped_column(
        BigInteger, default=0, server_default="0", nullable=False
    )
    agent_last_seq: Mapped[int] = mapped_column(
        BigInteger, default=0, server_default="0", nullable=False
    )

    agent: Mapped["Agent"] = relationship()


class AgentMeshMapping(Base):
    """Maps a NodeLink agent to its MeshCentral node (issue #62).

    MeshCentral is a separate trust boundary. This row is the identity bridge
    NodeLink authorizes a launch against; it stores no MeshCentral credentials,
    login cookies, or session payloads — only the opaque node/mesh identifiers
    and reconciliation freshness. v1 mappings are created manually by an admin;
    reconciliation only ages a mapping to ``stale``/``unmapped``/``conflict`` and
    never creates an ``active`` mapping on its own.
    """

    __tablename__ = "meshcentral_mappings"
    __table_args__ = (
        # One mapping per agent. A node may transiently appear under two agents
        # during a rename; that is surfaced as ``conflict`` rather than silently
        # picking one, so a launch fails closed until an admin resolves it.
        UniqueConstraint("agent_id", name="uq_meshcentral_mappings_agent"),
        Index("ix_meshcentral_mappings_node", "meshcentral_node_id"),
        Index("ix_meshcentral_mappings_agent_state", "agent_id", "state"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    agent_id: Mapped[str] = mapped_column(
        ForeignKey("agents.id", ondelete="CASCADE"), nullable=False, index=True
    )
    meshcentral_node_id: Mapped[str] = mapped_column(String(128), nullable=False)
    meshcentral_mesh_id: Mapped[str | None] = mapped_column(String(128))
    state: Mapped[MeshMappingState] = mapped_column(
        Enum(MeshMappingState),
        default=MeshMappingState.active,
        nullable=False,
    )
    origin: Mapped[MeshMappingOrigin] = mapped_column(
        Enum(MeshMappingOrigin), default=MeshMappingOrigin.manual, nullable=False
    )
    # Operator email that created a manual mapping; kept for accountability.
    created_by: Mapped[str | None] = mapped_column(String(320))
    # When reconciliation last confirmed the node; drives the staleness window.
    last_synced_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # MeshCentral's last-connect time for the node, if reported by the sync.
    last_seen_in_mesh_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True)
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_now, nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_now, onupdate=_now, nullable=False
    )

    agent: Mapped["Agent"] = relationship()


class MeshLaunchRecord(Base):
    """Durable audit metadata for a MeshCentral remote-desktop launch (issue #62).

    Like ``ShellSession`` this row stores lifecycle and evidence only. It never
    holds the minted login URL, cookie, or MeshCentral admin credential — those
    are returned once to the authorized operator and never persisted. NodeLink's
    audit chain covers the *launch decision*, not MeshCentral's in-session
    activity, which stays under MeshCentral's own logs.
    """

    __tablename__ = "meshcentral_launches"
    __table_args__ = (
        Index("ix_meshcentral_launches_agent_created", "agent_id", "created_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    agent_id: Mapped[str] = mapped_column(
        ForeignKey("agents.id", ondelete="CASCADE"), nullable=False, index=True
    )
    mapping_id: Mapped[str | None] = mapped_column(
        ForeignKey("meshcentral_mappings.id", ondelete="SET NULL")
    )
    operator_id: Mapped[str | None] = mapped_column(
        ForeignKey("operators.id", ondelete="SET NULL"), index=True
    )
    actor_email: Mapped[str | None] = mapped_column(String(320))
    # Denormalized so the record survives mapping deletion.
    meshcentral_node_id: Mapped[str | None] = mapped_column(String(128))
    status: Mapped[MeshLaunchStatus] = mapped_column(
        Enum(MeshLaunchStatus),
        default=MeshLaunchStatus.requested,
        nullable=False,
        index=True,
    )
    denied_reason: Mapped[str | None] = mapped_column(String(64))
    # Minted access TTL. The login material itself is NEVER stored here.
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # Opaque, non-secret handle MeshCentral returns for correlation, if any.
    meshcentral_session_ref: Mapped[str | None] = mapped_column(String(128))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_now, nullable=False
    )
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    agent: Mapped["Agent"] = relationship()


class AuditEvent(Base):
    """Append-only audit record. Never updated or deleted in normal operation.

    `prev_hash` + `event_hash` form a hash chain per the threat model: each
    event commits to the previous one, so any tampering downstream is
    detectable. This is the on-ramp to the external anchoring layer described
    in docs/threat-model.md.
    """
    __tablename__ = "audit_events"
    __table_args__ = (
        # Tenant-filtered audit-timeline reads (alembic 0037).
        Index("ix_audit_events_org_ts", "organization_id", "ts", "id"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    # Strictly monotonic position in the chain, assigned in a serialized
    # append (1, 2, 3, ... with no gaps). This — not the wall-clock ts — is
    # the canonical order for verification and anchoring; a unique constraint
    # makes a lost append race an error instead of a silent fork.
    seq: Mapped[int | None] = mapped_column(BigInteger, unique=True, index=True)
    # Hash schema 1 = legacy (seq not bound into event_hash, assigned by
    # backfill); 2 = seq is part of the hashed document. Once the chain
    # contains a schema-2 event, schema-1 events may not follow.
    hash_schema: Mapped[int] = mapped_column(Integer, default=2, nullable=False)
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, index=True)
    # Canonical ISO-8601 string actually used to compute event_hash. Storing it
    # explicitly makes verification independent of how the DB round-trips
    # timezone-aware datetimes.
    ts_iso: Mapped[str] = mapped_column(String(40), default="")
    actor: Mapped[str] = mapped_column(String(255), default="system")
    actor_user_id: Mapped[str | None] = mapped_column(String(36), index=True)
    action: Mapped[str] = mapped_column(String(100), nullable=False)
    agent_id: Mapped[str | None] = mapped_column(String(36), index=True)
    enrollment_token_id: Mapped[str | None] = mapped_column(String(36), index=True)
    organization_id: Mapped[str | None] = mapped_column(String(36), index=True)
    source_ip: Mapped[str | None] = mapped_column(String(64))
    user_agent: Mapped[str | None] = mapped_column(String(500))
    detail: Mapped[dict] = mapped_column(JSON, default=dict)

    prev_hash: Mapped[str] = mapped_column(String(64), default="")
    event_hash: Mapped[str] = mapped_column(String(64), default="", index=True)


class AuditAnchor(Base):
    """A Merkle commitment over a prefix of the audit chain.

    Each anchor covers the first `event_count` events in (ts, id) order and
    stores the Merkle root of their `event_hash` values. The root is the unit
    of EXTERNAL anchoring: publish it to an append-only medium outside this
    system (transparency log, on-chain, even a signed email thread). An anchor
    row in this database proves nothing by itself against an attacker who owns
    the database — its value comes from the copies that exist elsewhere.
    """
    __tablename__ = "audit_anchors"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    # How many events (in ascending seq order from the start of the chain) this
    # anchor covers, and the last covered event for a cheap consistency check.
    event_count: Mapped[int] = mapped_column(Integer, nullable=False)
    last_event_id: Mapped[str] = mapped_column(String(36), nullable=False)
    merkle_root: Mapped[str] = mapped_column(String(64), nullable=False)

    publications: Mapped[list["AnchorPublication"]] = relationship(
        back_populates="anchor", cascade="all, delete-orphan"
    )


class AnchorPublication(Base):
    """Record of publishing one anchor's Merkle root to one external immutable
    destination — the thing that makes the root un-rewritable by an attacker
    who owns this database.

    `receipt` is the destination's proof of publication (an S3 object
    version-id + ETag, a transparency-log inclusion proof, etc.), stored as
    JSON with NO credentials in it. `receipt_sha256` is a hash over the
    canonical receipt so a later tamper with the stored receipt is detectable.
    A row is unique per (anchor, backend): re-publishing after a crash writes
    the same deterministic destination key and reconciles onto this row rather
    than forking.
    """
    __tablename__ = "anchor_publications"
    __table_args__ = (
        UniqueConstraint("anchor_id", "backend", name="ux_anchor_publication_backend"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    anchor_id: Mapped[str] = mapped_column(
        ForeignKey("audit_anchors.id", ondelete="CASCADE"), nullable=False, index=True
    )
    backend: Mapped[str] = mapped_column(String(32), nullable=False)
    # pending -> published; a failed attempt stays pending (with last_error set)
    # so the scheduler retries it.
    status: Mapped[str] = mapped_column(String(16), default="pending", nullable=False)
    uri: Mapped[str | None] = mapped_column(String(1024))
    receipt: Mapped[dict | None] = mapped_column(JSON)
    receipt_sha256: Mapped[str | None] = mapped_column(String(64))
    attempts: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    last_error: Mapped[str | None] = mapped_column(String(500))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    anchor: Mapped["AuditAnchor"] = relationship(back_populates="publications")


class AgentInventorySnapshot(Base):
    """One collected inventory section for one agent (issue #35).

    Rows are append-only and inserted only when a section's ``content_hash``
    changes, so the table is simultaneously the current state (the newest row
    per ``(agent_id, section)``) and the change history that #40 renders as
    diffs. Storing one row per section — rather than one document per agent —
    means later inventory classes are new ``section`` values, not migrations.
    """

    __tablename__ = "agent_inventory_snapshots"
    __table_args__ = (
        Index(
            "ix_agent_inventory_agent_section_received",
            "agent_id",
            "section",
            "received_at",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    agent_id: Mapped[str] = mapped_column(
        ForeignKey("agents.id", ondelete="CASCADE"), nullable=False, index=True
    )
    section: Mapped[str] = mapped_column(String(32), nullable=False)
    # 32 rather than 16: "permission_denied" is 17 characters. SQLite ignores
    # VARCHAR length, so an under-sized column here fails only on PostgreSQL.
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    schema_version: Mapped[int] = mapped_column(Integer, nullable=False)
    # SHA-256 over the canonical section payload. Dedup key and the value the
    # agent compares against to decide whether a resend is worth the bytes.
    content_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    byte_size: Mapped[int] = mapped_column(Integer, nullable=False)
    payload: Mapped[dict] = mapped_column(JSON, nullable=False)
    # When the endpoint collected it, versus when we received it. A large gap
    # means a queued or clock-skewed endpoint, which a technician needs to see
    # before trusting the values.
    collected_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    received_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_now, nullable=False, index=True
    )

    agent: Mapped["Agent"] = relationship()


# --------------------------------------------------------------------------- #
# Monitoring (issue #41)
# --------------------------------------------------------------------------- #
class MonitoringPolicy(Base):
    """A named set of monitoring checks bound to a scope (issue #41).

    The row is the stable *identity* — name, scope, enabled flag. Its check
    content is held in append-only :class:`MonitoringPolicyRevision` rows, so a
    policy's history is preserved and every edit is an auditable new version.
    ``scope_id`` is the id of the client/site/agent the policy targets, and is
    NULL for a global policy, mirroring ``Operator.script_execution_scope_id``.
    """

    __tablename__ = "monitoring_policies"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    scope: Mapped[MonitoringScope] = mapped_column(
        Enum(MonitoringScope, values_callable=lambda enum_type: [item.value for item in enum_type]),
        nullable=False,
    )
    # NULL only for the global scope. Not a hard FK: it addresses one of three
    # different tables (clients/sites/agents) depending on scope, and the scope
    # column is what disambiguates which. Referential integrity is enforced in
    # the API when a policy is created.
    scope_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)

    revisions: Mapped[list["MonitoringPolicyRevision"]] = relationship(
        back_populates="policy", cascade="all, delete-orphan"
    )


# One policy name per scope target, case- and whitespace-insensitive, matching
# the client/site normalization rule. Standard SQL treats NULL scope_ids as
# distinct, so this index does not by itself block duplicate *global* names; the
# API enforces duplicate-name rejection for every scope (this index is
# defense-in-depth for the client/site/agent cases).
Index(
    "ux_monitoring_policies_scope_name_normalized",
    MonitoringPolicy.scope,
    MonitoringPolicy.scope_id,
    func.lower(func.trim(MonitoringPolicy.name)),
    unique=True,
)


class MonitoringPolicyRevision(Base):
    """One immutable version of a policy's check set (issue #41).

    Appended on every edit; the current revision is the highest ``version`` for
    a policy. ``checks`` is a bounded, schema-validated JSON list (validated by
    ``app/schemas/monitoring.py`` before storage), so adding a new check type is
    a schema change, not a migration.
    """

    __tablename__ = "monitoring_policy_revisions"
    __table_args__ = (
        UniqueConstraint(
            "policy_id", "version", name="ux_monitoring_policy_revision_version"
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    policy_id: Mapped[str] = mapped_column(
        ForeignKey("monitoring_policies.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    checks: Mapped[list] = mapped_column(JSON, nullable=False)
    change_note: Mapped[str | None] = mapped_column(Text)
    # Operator email, for provenance in the revision history. Kept denormalized
    # so a deleted operator does not erase who last changed a live policy.
    created_by: Mapped[str | None] = mapped_column(String(320))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)

    policy: Mapped["MonitoringPolicy"] = relationship(back_populates="revisions")


class MaintenanceWindow(Base):
    """A scoped time span during which alerting is suppressed (issue #41).

    #41 defines the model and its authorized CRUD; the suppression *enforcement*
    during alert evaluation is #43/#44. Scope/scope_id follow the same rule as
    :class:`MonitoringPolicy`.
    """

    __tablename__ = "maintenance_windows"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    scope: Mapped[MonitoringScope] = mapped_column(
        Enum(MonitoringScope, values_callable=lambda enum_type: [item.value for item in enum_type]),
        nullable=False,
    )
    scope_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    starts_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    ends_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_by: Mapped[str | None] = mapped_column(String(320))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    # Optional weekly recurrence (issue #52). When ``recurrence`` is NULL the
    # window is a single absolute span from ``starts_at`` to ``ends_at`` (the
    # original #41 behavior). When set, ``starts_at``/``ends_at`` bound the
    # overall validity and ``recurrence`` = {"days": [0-6], "start": "HH:MM",
    # "duration_minutes": int} selects the active sub-spans, evaluated in
    # ``timezone`` so DST transitions are handled correctly.
    timezone: Mapped[str] = mapped_column(String(64), nullable=False, default="UTC")
    recurrence: Mapped[dict | None] = mapped_column(JSON, nullable=True)


class PatchApprovalPolicy(Base):
    """A named set of Windows Update approval rules bound to a scope (issue #52).

    Mirrors :class:`MonitoringPolicy`: the row is the stable identity (name,
    scope, enabled) and its rule content lives in append-only
    :class:`PatchApprovalPolicyRevision` rows so every edit is an auditable
    version. ``scope_id`` is NULL only for the global scope and is not a hard FK
    for the same polymorphic reason as monitoring policies.
    """

    __tablename__ = "patch_approval_policies"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    scope: Mapped[MonitoringScope] = mapped_column(
        Enum(MonitoringScope, values_callable=lambda enum_type: [item.value for item in enum_type]),
        nullable=False,
    )
    scope_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)

    revisions: Mapped[list["PatchApprovalPolicyRevision"]] = relationship(
        back_populates="policy", cascade="all, delete-orphan"
    )


# One patch policy name per scope target, case- and whitespace-insensitive.
# Same defense-in-depth rationale as the monitoring policy index; the API
# enforces duplicate-name rejection for every scope including global.
Index(
    "ux_patch_approval_policies_scope_name_normalized",
    PatchApprovalPolicy.scope,
    PatchApprovalPolicy.scope_id,
    func.lower(func.trim(PatchApprovalPolicy.name)),
    unique=True,
)


class PatchApprovalPolicyRevision(Base):
    """One immutable version of a patch policy's rule set (issue #52).

    ``rules`` is a bounded, schema-validated JSON list of ordered first-match
    approve/deny/defer rules; ``default_action`` is applied to updates no rule
    matches, and ``require_maintenance_window`` gates install dispatch on an
    active maintenance window. All are validated by ``app/schemas/patch_policies``
    before storage, so extending the rule vocabulary is a schema change.
    """

    __tablename__ = "patch_approval_policy_revisions"
    __table_args__ = (
        UniqueConstraint(
            "policy_id", "version", name="ux_patch_approval_policy_revision_version"
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    policy_id: Mapped[str] = mapped_column(
        ForeignKey("patch_approval_policies.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    rules: Mapped[list] = mapped_column(JSON, nullable=False)
    default_action: Mapped[str] = mapped_column(String(16), nullable=False, default="deny")
    require_maintenance_window: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False
    )
    # Post-install reboot policy (issue #53). ``never`` (default, fail-safe) leaves
    # a required reboot to the operator; ``if_required``/``forced`` inject signed
    # reboot evidence into the install payload so the endpoint reboots after
    # installing, deferring when a user is present unless ``reboot_requires_no_user``
    # is false. ``max_install_attempts`` bounds the agent's per-update retry.
    reboot_policy: Mapped[str] = mapped_column(String(16), nullable=False, default="never")
    reboot_delay_seconds: Mapped[int] = mapped_column(Integer, nullable=False, default=300)
    reboot_requires_no_user: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True
    )
    max_install_attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=2)
    change_note: Mapped[str | None] = mapped_column(Text)
    created_by: Mapped[str | None] = mapped_column(String(320))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)

    policy: Mapped["PatchApprovalPolicy"] = relationship(back_populates="revisions")


class CheckResult(Base):
    """One check evaluation for one agent (issue #41).

    #42's authenticated agent ingestion and server-owned offline evaluation
    write through the #41 storage seam. Rows are append-only and retained
    newest-N per ``(agent_id,
    check_key)``, mirroring inventory-snapshot retention.
    """

    __tablename__ = "check_results"
    __table_args__ = (
        Index(
            "ix_check_results_agent_key_received",
            "agent_id",
            "check_key",
            "received_at",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    agent_id: Mapped[str] = mapped_column(
        ForeignKey("agents.id", ondelete="CASCADE"), nullable=False, index=True
    )
    # The policy/revision the evaluation was made against, for provenance. Not a
    # hard FK to the revision so pruning old revisions never orphans results.
    policy_id: Mapped[str | None] = mapped_column(String(36))
    policy_revision_id: Mapped[str | None] = mapped_column(String(36))
    # Stable key of the check within the effective policy.
    check_key: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[CheckResultStatus] = mapped_column(
        Enum(
            CheckResultStatus,
            values_callable=lambda enum_type: [item.value for item in enum_type],
        ),
        nullable=False,
    )
    value: Mapped[float | None] = mapped_column(Float)
    detail: Mapped[dict | None] = mapped_column(JSON)
    evaluated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    received_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_now, nullable=False, index=True
    )

    agent: Mapped["Agent"] = relationship()


class Alert(Base):
    """Current state of one policy/endpoint/check alert identity (#43).

    A row is reused across automatic recovery and retrigger cycles. This keeps
    one logical alert per identity while ``generation`` and the current/lifetime
    occurrence counters preserve incident boundaries. Policy ids are retained
    as provenance rather than foreign keys so deleting a policy cannot erase
    its operational evidence.
    """

    __tablename__ = "alerts"
    __table_args__ = (
        UniqueConstraint(
            "agent_id", "policy_id", "check_key", name="ux_alert_identity"
        ),
        Index("ix_alerts_state_last_observed", "state", "last_observed_at"),
        Index("ix_alerts_agent_state", "agent_id", "state"),
        # Tenant retention (#88) selects resolved alerts by resolution age.
        Index("ix_alerts_state_resolved", "state", "resolved_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    agent_id: Mapped[str] = mapped_column(
        ForeignKey("agents.id", ondelete="CASCADE"), nullable=False
    )
    policy_id: Mapped[str] = mapped_column(String(36), nullable=False)
    policy_revision_id: Mapped[str] = mapped_column(String(36), nullable=False)
    check_key: Mapped[str] = mapped_column(String(64), nullable=False)
    state: Mapped[AlertState] = mapped_column(
        Enum(AlertState, values_callable=lambda enum_type: [item.value for item in enum_type]),
        nullable=False,
    )
    last_result_status: Mapped[CheckResultStatus] = mapped_column(
        Enum(
            CheckResultStatus,
            values_callable=lambda enum_type: [item.value for item in enum_type],
        ),
        nullable=False,
    )
    occurrence_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    total_occurrence_count: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0
    )
    generation: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    first_opened_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    opened_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_observed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_evaluated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_result_id: Mapped[str | None] = mapped_column(String(36))
    last_value: Mapped[float | None] = mapped_column(Float)
    resolution_reason: Mapped[str | None] = mapped_column(String(64))
    assigned_to_operator_id: Mapped[str | None] = mapped_column(
        ForeignKey("operators.id", ondelete="SET NULL"), index=True
    )
    assigned_to_email: Mapped[str | None] = mapped_column(String(320))
    acknowledged_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    acknowledged_by: Mapped[str | None] = mapped_column(String(320))
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    suppression_window_id: Mapped[str | None] = mapped_column(String(36))
    suppressed_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_now, nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_now, nullable=False
    )

    agent: Mapped["Agent"] = relationship()


class AlertEvent(Base):
    """Append-only operational history for one alert lifecycle (#44)."""

    __tablename__ = "alert_events"
    __table_args__ = (
        UniqueConstraint("alert_id", "request_id", name="ux_alert_event_request"),
        UniqueConstraint(
            "alert_id", "source_result_id", name="ux_alert_event_source_result"
        ),
        Index("ix_alert_events_alert_created", "alert_id", "created_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    alert_id: Mapped[str] = mapped_column(
        ForeignKey("alerts.id", ondelete="CASCADE"), nullable=False
    )
    generation: Mapped[int] = mapped_column(Integer, nullable=False)
    event_type: Mapped[AlertEventType] = mapped_column(
        Enum(
            AlertEventType,
            values_callable=lambda enum_type: [item.value for item in enum_type],
        ),
        nullable=False,
    )
    from_state: Mapped[AlertState | None] = mapped_column(
        Enum(
            AlertState,
            values_callable=lambda enum_type: [item.value for item in enum_type],
        )
    )
    to_state: Mapped[AlertState | None] = mapped_column(
        Enum(
            AlertState,
            values_callable=lambda enum_type: [item.value for item in enum_type],
        )
    )
    actor: Mapped[str] = mapped_column(String(320), nullable=False)
    actor_user_id: Mapped[str | None] = mapped_column(String(36))
    comment: Mapped[str | None] = mapped_column(Text)
    comment_redacted: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False
    )
    assigned_to_operator_id: Mapped[str | None] = mapped_column(String(36))
    assigned_to_email: Mapped[str | None] = mapped_column(String(320))
    source_result_id: Mapped[str | None] = mapped_column(String(36))
    request_id: Mapped[str | None] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_now, nullable=False
    )


class AlertEmailDelivery(Base):
    """One durable, idempotent alert-transition email per recipient (#45)."""

    __tablename__ = "alert_email_deliveries"
    __table_args__ = (
        UniqueConstraint(
            "alert_event_id", "recipient", name="ux_alert_email_event_recipient"
        ),
        Index(
            "ix_alert_email_due", "status", "next_attempt_at", "created_at"
        ),
        Index(
            "ix_alert_email_alert_created", "alert_id", "created_at"
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    alert_id: Mapped[str] = mapped_column(
        ForeignKey("alerts.id", ondelete="CASCADE"), nullable=False
    )
    alert_event_id: Mapped[str] = mapped_column(
        ForeignKey("alert_events.id", ondelete="CASCADE"), nullable=False
    )
    generation: Mapped[int] = mapped_column(Integer, nullable=False)
    event_type: Mapped[AlertEventType] = mapped_column(
        Enum(
            AlertEventType,
            values_callable=lambda enum_type: [item.value for item in enum_type],
        ),
        nullable=False,
    )
    recipient: Mapped[str] = mapped_column(String(320), nullable=False)
    subject: Mapped[str] = mapped_column(String(500), nullable=False)
    text_body: Mapped[str] = mapped_column(Text, nullable=False)
    html_body: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[EmailDeliveryStatus] = mapped_column(
        Enum(
            EmailDeliveryStatus,
            values_callable=lambda enum_type: [item.value for item in enum_type],
        ),
        nullable=False,
        default=EmailDeliveryStatus.pending,
    )
    attempt_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    max_attempts: Mapped[int] = mapped_column(Integer, nullable=False)
    next_attempt_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_now
    )
    claimed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    provider_message_id: Mapped[str | None] = mapped_column(String(255))
    last_error_code: Mapped[str | None] = mapped_column(String(100))
    last_retry_request_id: Mapped[str | None] = mapped_column(String(64))
    sent_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_now, nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_now, nullable=False
    )


class AlertEmailAttempt(Base):
    """Append-only provider-attempt history without response bodies or secrets."""

    __tablename__ = "alert_email_attempts"
    __table_args__ = (
        UniqueConstraint(
            "delivery_id", "attempt_number", name="ux_alert_email_attempt_number"
        ),
        Index("ix_alert_email_attempt_delivery", "delivery_id", "created_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    delivery_id: Mapped[str] = mapped_column(
        ForeignKey("alert_email_deliveries.id", ondelete="CASCADE"), nullable=False
    )
    attempt_number: Mapped[int] = mapped_column(Integer, nullable=False)
    status: Mapped[EmailAttemptStatus] = mapped_column(
        Enum(
            EmailAttemptStatus,
            values_callable=lambda enum_type: [item.value for item in enum_type],
        ),
        nullable=False,
    )
    provider_message_id: Mapped[str | None] = mapped_column(String(255))
    error_code: Mapped[str | None] = mapped_column(String(100))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_now, nullable=False
    )
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class ScriptLibraryItem(Base):
    """Stable script identity whose content lives in immutable versions."""

    __tablename__ = "script_library_items"
    __table_args__ = (
        UniqueConstraint("normalized_name", name="ux_script_library_normalized_name"),
        CheckConstraint("latest_version >= 1", name="ck_script_library_latest_version"),
        CheckConstraint("record_version >= 1", name="ck_script_library_record_version"),
        Index("ix_script_library_deprecated_created", "deprecated_at", "created_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    normalized_name: Mapped[str] = mapped_column(String(200), nullable=False)
    latest_version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    record_version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    created_by: Mapped[str] = mapped_column(String(320), nullable=False)
    deprecated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    deprecated_by: Mapped[str | None] = mapped_column(String(320))
    last_deprecation_request_id: Mapped[str | None] = mapped_column(String(64))
    deprecation_reason_sha256: Mapped[str | None] = mapped_column(String(64))
    deprecation_reason_bytes: Mapped[int | None] = mapped_column(Integer)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_now, nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_now, nullable=False
    )


class ScriptVersion(Base):
    """Append-only script content and compatibility metadata."""

    __tablename__ = "script_versions"
    __table_args__ = (
        UniqueConstraint("script_id", "version", name="ux_script_version_number"),
        CheckConstraint("version >= 1", name="ck_script_version_number"),
        CheckConstraint(
            "content_bytes BETWEEN 1 AND 57344", name="ck_script_version_content_bytes"
        ),
        CheckConstraint(
            "length(content_sha256) = 64", name="ck_script_version_digest_length"
        ),
        Index("ix_script_version_script_created", "script_id", "created_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    script_id: Mapped[str] = mapped_column(
        ForeignKey("script_library_items.id", ondelete="RESTRICT"), nullable=False
    )
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    language: Mapped[ScriptLanguage] = mapped_column(
        Enum(
            ScriptLanguage,
            values_callable=lambda enum_type: [item.value for item in enum_type],
        ),
        nullable=False,
    )
    content: Mapped[str] = mapped_column(Text, nullable=False)
    content_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    content_bytes: Mapped[int] = mapped_column(Integer, nullable=False)
    description: Mapped[str | None] = mapped_column(Text)
    tags: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    supported_platforms: Mapped[list] = mapped_column(JSON, nullable=False)
    # Set only when the version was installed from a moderated community
    # package (issue #74). Dispatch re-checks that package's trust state.
    community_package_version_id: Mapped[str | None] = mapped_column(
        ForeignKey("community_package_versions.id", ondelete="RESTRICT")
    )
    created_by: Mapped[str] = mapped_column(String(320), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_now, nullable=False
    )


class ScriptParameterDefinition(Base):
    """Ordered, immutable validation metadata owned by one script version."""

    __tablename__ = "script_parameter_definitions"
    __table_args__ = (
        UniqueConstraint(
            "script_version_id", "position", name="ux_script_parameter_position"
        ),
        UniqueConstraint(
            "script_version_id", "key", name="ux_script_parameter_key"
        ),
        CheckConstraint("position >= 0", name="ck_script_parameter_position"),
        CheckConstraint(
            "min_length IS NULL OR min_length >= 0",
            name="ck_script_parameter_min_length",
        ),
        CheckConstraint(
            "max_length IS NULL OR max_length >= 1",
            name="ck_script_parameter_max_length",
        ),
        Index("ix_script_parameter_version", "script_version_id", "position"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    script_version_id: Mapped[str] = mapped_column(
        ForeignKey("script_versions.id", ondelete="RESTRICT"), nullable=False
    )
    position: Mapped[int] = mapped_column(Integer, nullable=False)
    key: Mapped[str] = mapped_column(String(64), nullable=False)
    label: Mapped[str] = mapped_column(String(100), nullable=False)
    description: Mapped[str | None] = mapped_column(String(500))
    kind: Mapped[ScriptParameterKind] = mapped_column(
        Enum(
            ScriptParameterKind,
            values_callable=lambda enum_type: [item.value for item in enum_type],
        ),
        nullable=False,
    )
    required: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    has_default: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    default_value: Mapped[object | None] = mapped_column(JSON)
    min_length: Mapped[int | None] = mapped_column(Integer)
    max_length: Mapped[int | None] = mapped_column(Integer)
    minimum: Mapped[float | None] = mapped_column(Float)
    maximum: Mapped[float | None] = mapped_column(Float)
    choices: Mapped[list | None] = mapped_column(JSON)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_now, nullable=False
    )


class ScriptParameterValueSet(Base):
    """Encrypted, expiring parameter values prepared for one future run."""

    __tablename__ = "script_parameter_value_sets"
    __table_args__ = (
        UniqueConstraint(
            "script_version_id", "request_id", name="ux_script_parameter_set_request"
        ),
        CheckConstraint(
            "length(values_fingerprint) = 64",
            name="ck_script_parameter_set_fingerprint",
        ),
        Index(
            "ix_script_parameter_set_version_created",
            "script_version_id",
            "created_at",
        ),
        Index("ix_script_parameter_set_expiry", "expires_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    script_version_id: Mapped[str] = mapped_column(
        ForeignKey("script_versions.id", ondelete="RESTRICT"), nullable=False
    )
    request_id: Mapped[str] = mapped_column(String(64), nullable=False)
    encrypted_values: Mapped[str] = mapped_column(Text, nullable=False)
    values_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    provided_keys: Mapped[list] = mapped_column(JSON, nullable=False)
    defaulted_keys: Mapped[list] = mapped_column(JSON, nullable=False)
    secret_keys: Mapped[list] = mapped_column(JSON, nullable=False)
    created_by: Mapped[str] = mapped_column(String(320), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_now, nullable=False
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class ScriptVersionReview(Base):
    """Append-only final review decision for one immutable version."""

    __tablename__ = "script_version_reviews"
    __table_args__ = (
        UniqueConstraint("script_version_id", name="ux_script_version_review_final"),
        Index("ix_script_review_created", "created_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    script_version_id: Mapped[str] = mapped_column(
        ForeignKey("script_versions.id", ondelete="RESTRICT"), nullable=False
    )
    state: Mapped[ScriptReviewState] = mapped_column(
        Enum(
            ScriptReviewState,
            values_callable=lambda enum_type: [item.value for item in enum_type],
        ),
        nullable=False,
    )
    reviewed_by: Mapped[str] = mapped_column(String(320), nullable=False)
    reason_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    reason_bytes: Mapped[int] = mapped_column(Integer, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_now, nullable=False
    )


class WebhookEndpoint(Base):
    """Operator-managed HTTPS destination for versioned alert events (#46)."""

    __tablename__ = "webhook_endpoints"
    __table_args__ = (
        UniqueConstraint("name", name="ux_webhook_endpoint_name"),
        Index("ix_webhook_endpoint_enabled", "enabled", "deleted_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    url: Mapped[str] = mapped_column(String(2048), nullable=False)
    event_types: Mapped[list] = mapped_column(JSON, nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    current_secret_version: Mapped[int] = mapped_column(
        Integer, nullable=False, default=1
    )
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    created_by: Mapped[str] = mapped_column(String(320), nullable=False)
    updated_by: Mapped[str] = mapped_column(String(320), nullable=False)
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_now, nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_now, nullable=False
    )


class WebhookSecretVersion(Base):
    """Encrypted signing secret retained for rotation-safe queued delivery."""

    __tablename__ = "webhook_secret_versions"
    __table_args__ = (
        UniqueConstraint(
            "endpoint_id", "version", name="ux_webhook_secret_endpoint_version"
        ),
        Index("ix_webhook_secret_endpoint", "endpoint_id", "created_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    endpoint_id: Mapped[str] = mapped_column(
        ForeignKey("webhook_endpoints.id", ondelete="CASCADE"), nullable=False
    )
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    encrypted_secret: Mapped[str] = mapped_column(Text, nullable=False)
    created_by: Mapped[str] = mapped_column(String(320), nullable=False)
    retired_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_now, nullable=False
    )


class AlertWebhookDelivery(Base):
    """One idempotent, signed alert event snapshot per webhook endpoint."""

    __tablename__ = "alert_webhook_deliveries"
    __table_args__ = (
        UniqueConstraint(
            "alert_event_id", "endpoint_id", name="ux_alert_webhook_event_endpoint"
        ),
        Index(
            "ix_alert_webhook_due", "status", "next_attempt_at", "created_at"
        ),
        Index(
            "ix_alert_webhook_alert_created", "alert_id", "created_at"
        ),
        Index(
            "ix_alert_webhook_endpoint_created", "endpoint_id", "created_at"
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    endpoint_id: Mapped[str] = mapped_column(
        ForeignKey("webhook_endpoints.id", ondelete="RESTRICT"), nullable=False
    )
    secret_version_id: Mapped[str] = mapped_column(
        ForeignKey("webhook_secret_versions.id", ondelete="RESTRICT"), nullable=False
    )
    alert_id: Mapped[str] = mapped_column(
        ForeignKey("alerts.id", ondelete="CASCADE"), nullable=False
    )
    alert_event_id: Mapped[str] = mapped_column(
        ForeignKey("alert_events.id", ondelete="CASCADE"), nullable=False
    )
    generation: Mapped[int] = mapped_column(Integer, nullable=False)
    event_type: Mapped[AlertEventType] = mapped_column(
        Enum(
            AlertEventType,
            values_callable=lambda enum_type: [item.value for item in enum_type],
        ),
        nullable=False,
    )
    destination_url: Mapped[str] = mapped_column(String(2048), nullable=False)
    payload: Mapped[str] = mapped_column(Text, nullable=False)
    signature_timestamp: Mapped[int] = mapped_column(Integer, nullable=False)
    status: Mapped[WebhookDeliveryStatus] = mapped_column(
        Enum(
            WebhookDeliveryStatus,
            values_callable=lambda enum_type: [item.value for item in enum_type],
        ),
        nullable=False,
        default=WebhookDeliveryStatus.pending,
    )
    attempt_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    max_attempts: Mapped[int] = mapped_column(Integer, nullable=False)
    next_attempt_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_now
    )
    claimed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_http_status: Mapped[int | None] = mapped_column(Integer)
    last_error_code: Mapped[str | None] = mapped_column(String(100))
    last_retry_request_id: Mapped[str | None] = mapped_column(String(64))
    delivered_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_now, nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_now, nullable=False
    )


class AlertWebhookAttempt(Base):
    """Append-only webhook attempt metadata; response bodies are never stored."""

    __tablename__ = "alert_webhook_attempts"
    __table_args__ = (
        UniqueConstraint(
            "delivery_id", "attempt_number", name="ux_alert_webhook_attempt_number"
        ),
        Index("ix_alert_webhook_attempt_delivery", "delivery_id", "created_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    delivery_id: Mapped[str] = mapped_column(
        ForeignKey("alert_webhook_deliveries.id", ondelete="CASCADE"),
        nullable=False,
    )
    attempt_number: Mapped[int] = mapped_column(Integer, nullable=False)
    status: Mapped[WebhookAttemptStatus] = mapped_column(
        Enum(
            WebhookAttemptStatus,
            values_callable=lambda enum_type: [item.value for item in enum_type],
        ),
        nullable=False,
    )
    http_status: Mapped[int | None] = mapped_column(Integer)
    error_code: Mapped[str | None] = mapped_column(String(100))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_now, nullable=False
    )
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class AlertObservation(Base):
    """Exactly-once evidence that a check result was considered for an alert.

    The result id is the primary key and cascades with check-result retention,
    keeping this evidence bounded by the existing per-check history policy.
    ``out_of_order`` distinguishes evidence that was counted but correctly did
    not overwrite a newer alert state.
    """

    __tablename__ = "alert_observations"
    __table_args__ = (
        Index("ix_alert_observations_alert_evaluated", "alert_id", "evaluated_at"),
    )

    check_result_id: Mapped[str] = mapped_column(
        ForeignKey("check_results.id", ondelete="CASCADE"), primary_key=True
    )
    alert_id: Mapped[str] = mapped_column(
        ForeignKey("alerts.id", ondelete="CASCADE"), nullable=False
    )
    status: Mapped[CheckResultStatus] = mapped_column(
        Enum(
            CheckResultStatus,
            values_callable=lambda enum_type: [item.value for item in enum_type],
        ),
        nullable=False,
    )
    value: Mapped[float | None] = mapped_column(Float)
    evaluated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    out_of_order: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_now, nullable=False
    )


class ScheduledTask(Base):
    """Recurring task schedule targeting an agent or site (issue #49)."""

    __tablename__ = "scheduled_tasks"
    __table_args__ = (
        Index("ix_scheduled_tasks_due", "enabled", "next_run_at"),
        Index("ix_scheduled_tasks_target", "target_type", "target_id"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str | None] = mapped_column(Text)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    # Migration 0026 made the enum columns VARCHAR, so they must not bind as
    # Postgres enum types: those types do not exist and every insert failed.
    target_type: Mapped[ScheduleTargetType] = mapped_column(
        Enum(
            ScheduleTargetType,
            values_callable=lambda enum_type: [item.value for item in enum_type],
            native_enum=False,
        ),
        nullable=False,
    )
    target_id: Mapped[str] = mapped_column(String(36), nullable=False)
    cron_expression: Mapped[str] = mapped_column(String(100), nullable=False)
    timezone: Mapped[str] = mapped_column(String(100), nullable=False, default="UTC")
    kind: Mapped[CommandKind] = mapped_column(
        Enum(
            CommandKind,
            values_callable=lambda enum_type: [item.value for item in enum_type],
            native_enum=False,
        ),
        nullable=False,
    )
    script_version_id: Mapped[str | None] = mapped_column(
        ForeignKey("script_versions.id", ondelete="SET NULL")
    )
    payload: Mapped[dict] = mapped_column(JSON, nullable=False)
    concurrency_policy: Mapped[ScheduleConcurrencyPolicy] = mapped_column(
        Enum(
            ScheduleConcurrencyPolicy,
            values_callable=lambda enum_type: [item.value for item in enum_type],
            native_enum=False,
        ),
        nullable=False,
        default=ScheduleConcurrencyPolicy.skip,
    )
    misfire_policy: Mapped[ScheduleMisfirePolicy] = mapped_column(
        Enum(
            ScheduleMisfirePolicy,
            values_callable=lambda enum_type: [item.value for item in enum_type],
            native_enum=False,
        ),
        nullable=False,
        default=ScheduleMisfirePolicy.run_once,
    )
    next_run_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_status: Mapped[str | None] = mapped_column(String(50))
    created_by_operator_id: Mapped[str | None] = mapped_column(
        ForeignKey("operators.id", ondelete="SET NULL")
    )
    created_by_email: Mapped[str | None] = mapped_column(String(320))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_now, nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_now, nullable=False
    )



# --------------------------------------------------------------------------- #
# Signed, staged agent self-update (issue #63)
# --------------------------------------------------------------------------- #
class AgentUpdateChannel(str, enum.Enum):
    """Release channel an endpoint follows.

    An endpoint accepts a release only for the channel configured locally, so
    moving a machine onto an early channel is a deliberate endpoint decision the
    server cannot make on its behalf.
    """

    stable = "stable"
    beta = "beta"
    canary = "canary"


class AgentUpdateReleaseState(str, enum.Enum):
    """Lifecycle of a published agent release.

    published -> signed metadata exists; no endpoint has been targeted yet
    rolling   -> a staged rollout is active at the recorded percentage
    paused    -> operator paused; existing attempts finish, none are added
    halted    -> terminal stop (operator or automatic canary halt); fail closed
    completed -> the rollout reached 100% and every targeted attempt resolved
    """

    published = "published"
    rolling = "rolling"
    paused = "paused"
    halted = "halted"
    completed = "completed"


class AgentUpdateAttemptStatus(str, enum.Enum):
    """Per-endpoint outcome of one release.

    dispatched  -> a signed agent_self_update command was queued
    staged      -> the endpoint verified and installed the artifact and restarted
    succeeded   -> the new build passed its post-restart health check
    rolled_back -> the endpoint restored the retained previous build
    failed      -> the attempt ended without installing the new build
    """

    dispatched = "dispatched"
    staged = "staged"
    succeeded = "succeeded"
    rolled_back = "rolled_back"
    failed = "failed"


class AgentUpdateRelease(Base):
    """A signed, published agent release and its staged rollout state.

    The row holds the immutable signed manifest (metadata plus its Ed25519
    signature and the key ID that produced it) and the mutable rollout controls.
    Republishing is not possible: the signature covers the manifest, so any
    change to version, channel, platform, digest, or floor is a new release.
    """

    __tablename__ = "agent_update_releases"
    __table_args__ = (
        UniqueConstraint(
            "version", "channel", "platform", name="uq_agent_update_release_identity"
        ),
        Index("ix_agent_update_releases_channel_state", "channel", "state"),
        CheckConstraint(
            "rollout_percent >= 0 AND rollout_percent <= 100",
            name="ck_agent_update_rollout_percent",
        ),
        CheckConstraint(
            "failure_threshold_percent >= 1 AND failure_threshold_percent <= 100",
            name="ck_agent_update_failure_threshold",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    version: Mapped[str] = mapped_column(String(64), nullable=False)
    channel: Mapped[AgentUpdateChannel] = mapped_column(
        Enum(
            AgentUpdateChannel,
            values_callable=lambda enum_type: [item.value for item in enum_type],
        ),
        nullable=False,
    )
    # Artifact selector, e.g. "windows/amd64". One release row describes one
    # platform artifact so a digest is never ambiguous.
    platform: Mapped[str] = mapped_column(String(64), nullable=False)

    artifact_url: Mapped[str] = mapped_column(Text, nullable=False)
    artifact_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    artifact_size_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False)
    # Optional pinned Authenticode signer thumbprint, checked at the endpoint on
    # top of the digest.
    signer_thumbprint: Mapped[str | None] = mapped_column(String(40))
    # Anti-rollback floor: endpoints refuse this release if the target is below
    # it, which is how a withdrawn build is prevented from returning.
    min_supported_version: Mapped[str] = mapped_column(String(64), nullable=False)

    # The canonical signed manifest, its digest, and the signature over it.
    manifest: Mapped[dict] = mapped_column(JSON, nullable=False)
    manifest_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    signature: Mapped[str] = mapped_column(Text, nullable=False)
    signing_key_id: Mapped[str] = mapped_column(String(64), nullable=False)

    state: Mapped[AgentUpdateReleaseState] = mapped_column(
        Enum(
            AgentUpdateReleaseState,
            values_callable=lambda enum_type: [item.value for item in enum_type],
        ),
        nullable=False,
        default=AgentUpdateReleaseState.published,
    )
    # Current staged rollout percentage. Endpoints are assigned a stable bucket
    # from (release_id, agent_id), so raising the percentage only ever adds
    # endpoints and never reshuffles the ones already updated.
    rollout_percent: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default="0"
    )
    # Automatic canary halt: once at least min_attempts_before_halt attempts have
    # resolved, a failure ratio at or above this percentage halts the release.
    failure_threshold_percent: Mapped[int] = mapped_column(
        Integer, nullable=False, default=20, server_default="20"
    )
    min_attempts_before_halt: Mapped[int] = mapped_column(
        Integer, nullable=False, default=5, server_default="5"
    )
    # Seconds the endpoint gives the new build to report healthy before it
    # rolls back on its own.
    health_timeout_seconds: Mapped[int] = mapped_column(
        Integer, nullable=False, default=600, server_default="600"
    )

    created_by_email: Mapped[str | None] = mapped_column(String(320))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_now, nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_now, nullable=False
    )
    halted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # Coded, non-secret halt reason (e.g. failure_threshold_exceeded).
    halted_reason: Mapped[str | None] = mapped_column(String(100))

    attempts: Mapped[list["AgentUpdateAttempt"]] = relationship(
        back_populates="release", cascade="all, delete-orphan"
    )


class AgentUpdateAttempt(Base):
    """One endpoint's attempt at one release: the operator-visible evidence.

    Exactly one row exists per (release, agent). It is created when the signed
    command is dispatched and updated by the endpoint's post-restart report, so
    the halt rule counts resolved outcomes rather than dispatches.
    """

    __tablename__ = "agent_update_attempts"
    __table_args__ = (
        UniqueConstraint("release_id", "agent_id", name="uq_agent_update_attempt"),
        Index("ix_agent_update_attempts_status", "release_id", "status"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    release_id: Mapped[str] = mapped_column(
        ForeignKey("agent_update_releases.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    agent_id: Mapped[str] = mapped_column(
        ForeignKey("agents.id", ondelete="CASCADE"), nullable=False, index=True
    )
    command_id: Mapped[str | None] = mapped_column(
        ForeignKey("commands.id", ondelete="SET NULL")
    )
    status: Mapped[AgentUpdateAttemptStatus] = mapped_column(
        Enum(
            AgentUpdateAttemptStatus,
            values_callable=lambda enum_type: [item.value for item in enum_type],
        ),
        nullable=False,
        default=AgentUpdateAttemptStatus.dispatched,
    )
    from_version: Mapped[str | None] = mapped_column(String(64))
    to_version: Mapped[str | None] = mapped_column(String(64))
    # The version the endpoint actually reported running after the restart.
    observed_version: Mapped[str | None] = mapped_column(String(64))
    # Coded, non-secret outcome reason from the endpoint (e.g.
    # health_check_failed, artifact_digest_mismatch).
    reason: Mapped[str | None] = mapped_column(String(100))
    # Health-check starts the endpoint spent on this attempt.
    health_attempts: Mapped[int | None] = mapped_column(Integer)
    # Stable rollout bucket (0-99) this endpoint occupies for this release.
    rollout_bucket: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    dispatched_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_now, nullable=False
    )
    reported_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    release: Mapped["AgentUpdateRelease"] = relationship(back_populates="attempts")


# --------------------------------------------------------------------------- #
# Multi-factor authentication (issue #67)
# --------------------------------------------------------------------------- #
class WebAuthnChallengePurpose(str, enum.Enum):
    """Which ceremony a challenge was minted for.

    The purpose is bound to the stored row and re-checked on consumption, so a
    challenge issued to add a device can never be spent to complete a login or
    to satisfy a step-up. Without this, the three ceremonies would share one
    replay pool and the weakest entry point would set the bar for all of them.
    """

    registration = "registration"
    authentication = "authentication"
    step_up = "step_up"


class WebAuthnCredential(Base):
    """One registered authenticator belonging to one operator.

    Nothing here is a secret: a WebAuthn credential is a public key, and the
    private half never leaves the authenticator. That is the property that makes
    this factor phishing-resistant and also means a database disclosure cannot
    be replayed as a login, unlike a shared TOTP seed.

    Revocation is a tombstone (``revoked_at``) rather than a delete so the audit
    trail keeps pointing at a row that still exists. A revoked credential is
    excluded from every authentication path by the same predicate everywhere:
    ``revoked_at IS NULL``.
    """

    __tablename__ = "webauthn_credentials"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    operator_id: Mapped[str] = mapped_column(
        ForeignKey("operators.id", ondelete="CASCADE"), nullable=False, index=True
    )
    # base64url of the raw credential ID. Unique across all operators: an
    # authenticator must never resolve to two identities.
    credential_id: Mapped[str] = mapped_column(
        String(1400), nullable=False, unique=True, index=True
    )
    # base64url of the COSE-encoded public key, stored exactly as the
    # authenticator emitted it so verification is byte-reproducible.
    public_key_cose: Mapped[str] = mapped_column(Text, nullable=False)
    algorithm: Mapped[int] = mapped_column(Integer, nullable=False)
    # Authenticator signature counter. BigInteger because the field is a 32-bit
    # unsigned value and Integer is signed on some backends.
    sign_count: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    aaguid: Mapped[str] = mapped_column(String(36), nullable=False, default="")
    # Operator-supplied label ("YubiKey 5C", "work laptop"). Free text, so it is
    # digested rather than stored verbatim in audit detail.
    name: Mapped[str] = mapped_column(String(64), nullable=False)
    transports: Mapped[str | None] = mapped_column(String(120))
    attestation_format: Mapped[str] = mapped_column(String(32), nullable=False, default="none")
    # Whether the credential may be, and currently is, backed up (synced
    # passkey). Recorded because a synced credential has a different recovery
    # and blast-radius story than a hardware-bound one, and reviewers ask.
    backup_eligible: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    backup_state: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_now, nullable=False
    )
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # Coded, non-secret reason (e.g. operator_revoked, admin_reset).
    revoked_reason: Mapped[str | None] = mapped_column(String(64))

    operator: Mapped["Operator"] = relationship(back_populates="webauthn_credentials")

    __table_args__ = (
        Index("ix_webauthn_credentials_operator_active", "operator_id", "revoked_at"),
    )


class WebAuthnChallenge(Base):
    """A single-use, expiring challenge for one operator and one ceremony.

    Replay protection lives here rather than in the verification module: the
    challenge row is the only thing that can distinguish a first use from a
    second, and only the database can make that decision atomically. Consumption
    marks ``consumed_at`` in the same transaction that verifies the ceremony, so
    a replayed response finds a spent row and is refused.
    """

    __tablename__ = "webauthn_challenges"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    operator_id: Mapped[str] = mapped_column(
        ForeignKey("operators.id", ondelete="CASCADE"), nullable=False, index=True
    )
    purpose: Mapped[WebAuthnChallengePurpose] = mapped_column(
        Enum(
            WebAuthnChallengePurpose,
            values_callable=lambda enum_type: [item.value for item in enum_type],
        ),
        nullable=False,
    )
    # base64url of the 32 random bytes. Unique so a collision, however
    # improbable, is a database error rather than an ambiguous lookup.
    challenge: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    # The RP ID and origin in force when the challenge was minted. Re-checked at
    # consumption so a mid-ceremony configuration change cannot be used to widen
    # the scope a response is accepted under.
    rp_id: Mapped[str] = mapped_column(String(255), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_now, nullable=False
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    consumed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    __table_args__ = (
        Index("ix_webauthn_challenges_operator_purpose", "operator_id", "purpose"),
        Index("ix_webauthn_challenges_expires_at", "expires_at"),
    )


class MfaRecoveryCode(Base):
    """One single-use recovery code, stored only as a hash.

    Recovery codes are the deliberate weak point of any MFA design: they are
    bearer secrets a human can copy, so they get the strong storage treatment
    (bcrypt, like passwords — not the single SHA-256 pass used for high-entropy
    machine tokens) and the loudest audit trail. ``batch_id`` exists so
    regenerating codes invalidates the previous set as one reviewable unit.
    """

    __tablename__ = "mfa_recovery_codes"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    operator_id: Mapped[str] = mapped_column(
        ForeignKey("operators.id", ondelete="CASCADE"), nullable=False, index=True
    )
    batch_id: Mapped[str] = mapped_column(String(36), nullable=False)
    code_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_now, nullable=False
    )
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    __table_args__ = (
        Index("ix_mfa_recovery_codes_operator_used", "operator_id", "used_at"),
    )


class MfaEmailCodePurpose(str, enum.Enum):
    """What a given code is allowed to complete.

    Purpose is bound into the row rather than inferred at verification time, so
    a code mailed to prove control of an address cannot be replayed against the
    login endpoint, or the reverse.
    """

    enrollment = "enrollment"
    login = "login"


class MfaEmailFactor(Base):
    """An operator's email second factor (issue #226), at most one per operator.

    ``address`` is a snapshot of the operator's login email taken when the
    factor was verified, not a freely chosen destination. Codes only ever go to
    the operator's own login address, so an attacker holding only a password
    cannot point the factor at a mailbox they control. The snapshot is what
    makes a later email change detectable: when it stops matching
    ``Operator.email`` the factor is no longer proven and stops counting, rather
    than silently continuing to authorize a mailbox nobody re-verified.

    A row with ``verified_at`` NULL is an enrolment in progress. It is not a
    factor, and nothing in the login path may treat it as one.
    """

    __tablename__ = "mfa_email_factors"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    operator_id: Mapped[str] = mapped_column(
        ForeignKey("operators.id", ondelete="CASCADE"),
        nullable=False,
        unique=True,
        index=True,
    )
    address: Mapped[str] = mapped_column(String(320), nullable=False)
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_now, nullable=False
    )


class MfaEmailCode(Base):
    """One emailed one-time code, stored only as a hash.

    Three properties are load-bearing and are enforced here rather than left to
    the caller:

    * **Consumed, not deleted.** A spent row stays, so presenting the same code
      twice is distinguishable from presenting a code that never existed. A
      deleted row would make a replay look identical to a typo.
    * **Attempt-bounded.** ``attempts`` is what makes a six-digit code safe;
      the code burns long before its 10^6 space is meaningfully explored.
    * **Superseded on reissue.** Requesting a new code invalidates the previous
      one, so a mailbox never accumulates several simultaneously live codes.
    """

    __tablename__ = "mfa_email_codes"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    operator_id: Mapped[str] = mapped_column(
        ForeignKey("operators.id", ondelete="CASCADE"), nullable=False, index=True
    )
    purpose: Mapped[MfaEmailCodePurpose] = mapped_column(
        Enum(MfaEmailCodePurpose), nullable=False
    )
    code_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    # The address this code was actually mailed to, for evidence. A code is only
    # valid while it still matches the operator's current login address.
    address: Mapped[str] = mapped_column(String(320), nullable=False)
    attempts: Mapped[int] = mapped_column(
        Integer, default=0, server_default="0", nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_now, nullable=False
    )
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    consumed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    superseded_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    __table_args__ = (
        Index("ix_mfa_email_codes_operator_live", "operator_id", "consumed_at"),
    )


# --------------------------------------------------------------------------- #
# Administrative session management and break-glass access (issue #69)
# --------------------------------------------------------------------------- #
class OperatorSessionEndReason(str, enum.Enum):
    """Why a session stopped being usable. Terminal in every case.

    Distinguishing these matters for review: an idle timeout is routine, an
    administrator revoking someone else's session is an intervention worth
    explaining, and a break-glass session closing tells a reviewer the emergency
    window is shut.
    """

    revoked_by_self = "revoked_by_self"
    revoked_by_admin = "revoked_by_admin"
    idle_timeout = "idle_timeout"
    absolute_timeout = "absolute_timeout"
    superseded = "superseded"
    operator_disabled = "operator_disabled"


class OperatorSession(Base):
    """One issued dashboard session, tracked server side (issue #69).

    Before this, operator sessions were pure JWTs: stateless, invisible, and
    revocable only in bulk by bumping ``Operator.token_generation``. That is
    enough to end an incident but not to *investigate* one - you could not
    answer "where is this account signed in from" or end one suspicious session
    without logging the person out everywhere.

    Each row is the authoritative record for one session; the token carries its
    id in the ``sid`` claim and every request re-checks the row. Revocation is
    therefore immediate and individual, and the inventory is real rather than
    inferred.

    The cost of that authority is one indexed read on every authenticated
    request, plus a bounded write to keep ``last_seen_at`` fresh. The write is
    skipped unless the stored value is already stale (see
    ``admin_session_last_seen_write_interval_seconds``), so a busy session does
    not generate a database write per request.
    """

    __tablename__ = "operator_sessions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    operator_id: Mapped[str] = mapped_column(
        ForeignKey("operators.id", ondelete="CASCADE"), nullable=False, index=True
    )
    # The generation the session was minted under. Kept on the row as well as in
    # the token so a bulk revocation is visible in the inventory, not only in
    # the token check.
    token_generation: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    # How the operator authenticated, as a sorted comma-separated `amr` list.
    # Display and review only - authorization always reads the signed claim.
    auth_methods: Mapped[str] = mapped_column(String(120), nullable=False, default="")
    # Context captured at sign-in, for "is this me?" review. Both are
    # attacker-influenced strings, so they are bounded here and digested before
    # they reach the audit chain.
    source_ip: Mapped[str | None] = mapped_column(String(45))
    user_agent: Mapped[str | None] = mapped_column(String(500))
    # A session opened by activating a break-glass credential. These bypass MFA
    # by design, so they are marked, short-lived, and surfaced for review.
    is_break_glass: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_now, nullable=False
    )
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_now, nullable=False
    )
    # Hard ceiling set at creation. A refresh can move the token's expiry but
    # never this, so a session cannot be renewed indefinitely.
    absolute_expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    ended_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    end_reason: Mapped[OperatorSessionEndReason | None] = mapped_column(
        Enum(
            OperatorSessionEndReason,
            values_callable=lambda enum_type: [item.value for item in enum_type],
        )
    )
    # Who ended it, when an administrator did.
    ended_by_operator_id: Mapped[str | None] = mapped_column(String(36))

    operator: Mapped["Operator"] = relationship(back_populates="sessions")

    __table_args__ = (
        # The hot path: "the live sessions for this operator".
        Index("ix_operator_sessions_operator_active", "operator_id", "ended_at"),
        Index("ix_operator_sessions_absolute_expires", "absolute_expires_at"),
    )


class BreakGlassAccount(Base):
    """A pre-provisioned emergency identity with an offline-usable credential.

    This is the deliberate exception to every authentication control the system
    otherwise enforces, and it exists because those controls can fail closed on
    the operator: an administrator whose only authenticator is lost, or a
    federation outage, would otherwise have no way back into a deployment that
    manages their whole fleet.

    The trade is stated plainly rather than hidden. A break-glass credential is
    a single high-entropy secret, so it is:

    * **Offline usable.** It depends on nothing but the printed value - no
      second factor, no email, no hardware. That is the point, and it is also
      exactly why it is dangerous.
    * **Stored only as a bcrypt hash**, shown once at creation or rotation, with
      a non-secret fingerprint retained so an administrator can tell two sealed
      envelopes apart without opening either.
    * **Bound to a dedicated operator row** whose password hash is unusable, so
      the identity can never be reached by ordinary password login.
    * **Loud.** Every activation writes an audit event, opens a marked
      short-lived session, and creates a review row that stays open until a
      human closes it.
    """

    __tablename__ = "break_glass_accounts"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    # The identity this credential activates. Dedicated, never a real person's
    # account, so disabling break-glass never disturbs someone's own login.
    operator_id: Mapped[str] = mapped_column(
        ForeignKey("operators.id", ondelete="CASCADE"),
        nullable=False,
        unique=True,
        index=True,
    )
    # Operator-facing name for the sealed envelope ("safe, London office").
    label: Mapped[str] = mapped_column(String(120), nullable=False, unique=True)
    # bcrypt, like a password: this is a human-held bearer secret, not a
    # machine token, so it gets password-grade storage.
    credential_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    # Non-authenticating, domain-separated digest, safe to display so an
    # administrator can tell two sealed envelopes apart without opening either.
    credential_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_now, nullable=False
    )
    created_by_email: Mapped[str | None] = mapped_column(String(320))
    rotated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_activated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    activation_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    # Disabling is reversible and preferred over deletion: the activation
    # history must keep pointing at a row that still exists.
    disabled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    disabled_reason: Mapped[str | None] = mapped_column(String(200))

    operator: Mapped["Operator"] = relationship()
    activations: Mapped[list["BreakGlassActivation"]] = relationship(
        back_populates="account", cascade="all, delete-orphan"
    )


class BreakGlassActivation(Base):
    """One use of a break-glass credential, and its mandatory review.

    An activation is an incident record, not a log line. It stays unreviewed
    until a human explicitly closes it, so "was every emergency access accounted
    for?" is answerable from data rather than from memory.
    """

    __tablename__ = "break_glass_activations"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    account_id: Mapped[str] = mapped_column(
        ForeignKey("break_glass_accounts.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    # The session the activation opened. SET NULL rather than CASCADE: the
    # activation record must outlive the session it created.
    session_id: Mapped[str | None] = mapped_column(
        ForeignKey("operator_sessions.id", ondelete="SET NULL")
    )
    activated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_now, nullable=False
    )
    source_ip: Mapped[str | None] = mapped_column(String(45))
    user_agent: Mapped[str | None] = mapped_column(String(500))
    # The justification given at activation. Free-form prose, so it is stored
    # here for the reviewer but only ever digested into the audit chain.
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    reviewed_by_email: Mapped[str | None] = mapped_column(String(320))
    review_note: Mapped[str | None] = mapped_column(Text)

    account: Mapped["BreakGlassAccount"] = relationship(back_populates="activations")

    __table_args__ = (
        # Drives the "what still needs review" queue.
        Index("ix_break_glass_activations_unreviewed", "reviewed_at", "activated_at"),
    )


class ApprovalRequestStatus(str, enum.Enum):
    """Lifecycle of one request for authorization to run a sensitive command.

    ``pending`` and ``approved`` are the only usable states; everything else is
    terminal. ``approved`` and ``consumed`` are deliberately distinct: an
    approval authorizes exactly one dispatch, and separating "authorized" from
    "already spent" is what makes replay of a single approval detectable rather
    than invisible.
    """

    pending = "pending"
    approved = "approved"
    rejected = "rejected"
    cancelled = "cancelled"
    expired = "expired"
    consumed = "consumed"


class ApprovalDecisionKind(str, enum.Enum):
    """One approver's recorded verdict on a request."""

    approve = "approve"
    reject = "reject"


class ApprovalPolicy(Base):
    """Where approval is required, and how many distinct people it takes (#64).

    Scope resolution mirrors :class:`MonitoringPolicy` and
    :class:`PatchApprovalPolicy`: the single most specific enabled policy whose
    ``command_kinds`` contains the dispatched kind governs it (agent, then site,
    then client, then global). Absence of a policy means the kind dispatches
    under the existing role/scope rules unchanged, which is what keeps this
    capability opt-in and safely deployable ahead of any policy being written.

    ``required_approvals`` is the two-person control. At ``2`` a request needs
    two *distinct* eligible identities that are both not the requester, so no
    single compromised or mistaken account can authorize its own sensitive
    action. It is stored per policy rather than assumed globally because the
    tier that warrants dual control for one customer is a single reviewer for
    another.
    """

    __tablename__ = "approval_policies"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    scope: Mapped[MonitoringScope] = mapped_column(
        Enum(
            MonitoringScope,
            values_callable=lambda enum_type: [item.value for item in enum_type],
        ),
        nullable=False,
    )
    # NULL only for the global scope. Polymorphic target (client/site/agent id),
    # so it is not a hard FK -- same rationale as the monitoring policies.
    scope_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    # Bounded, validated list of CommandKind values this policy governs. Stored
    # as JSON rather than a join table because it is a small closed vocabulary
    # read whole on every dispatch and never queried by element.
    command_kinds: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    required_approvals: Mapped[int] = mapped_column(
        Integer, nullable=False, default=2, server_default="2"
    )
    # How long a created request stays usable. Bounding this is what stops an
    # approval granted for one incident being spent weeks later against a
    # changed fleet.
    request_ttl_seconds: Mapped[int] = mapped_column(
        Integer, nullable=False, default=3600, server_default="3600"
    )
    enabled: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, server_default="1"
    )
    # Whether a justified emergency override (#65) may stand in for the
    # approvals this policy requires. Off by default and per policy: a tenant
    # that wants strict dual control never flips it, and deploying the override
    # capability changes nothing until an administrator opts a policy in.
    emergency_override_allowed: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default="0"
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_now, nullable=False
    )
    created_by: Mapped[str | None] = mapped_column(String(320))
    updated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    updated_by: Mapped[str | None] = mapped_column(String(320))

    __table_args__ = (
        CheckConstraint(
            "required_approvals >= 1 AND required_approvals <= 2",
            name="ck_approval_policies_required_approvals",
        ),
    )


# One policy name per scope target, case- and whitespace-insensitive. Mirrors
# the patch/monitoring policy indexes: defense in depth behind the API's own
# duplicate-name rejection.
Index(
    "ux_approval_policies_scope_name_normalized",
    ApprovalPolicy.scope,
    ApprovalPolicy.scope_id,
    func.lower(func.trim(ApprovalPolicy.name)),
    unique=True,
)


class ApprovalRequest(Base):
    """A proposed sensitive command awaiting authorization by other people.

    The row is a *binding*, not a note. ``payload_sha256`` covers the exact
    agent, kind, and canonical payload that was reviewed, and dispatch
    recomputes it from what the operator actually submits: an approval obtained
    for "restart the print spooler" cannot be spent on "restart SQL Server",
    because the digest no longer matches and the dispatch fails closed.

    ``payload`` itself is retained so an approver can see what they are being
    asked to authorize. It is the same operator-supplied structure the command
    would carry and is subject to the same size validation; it is never copied
    into the audit chain, which stores only key names and the digest.
    """

    __tablename__ = "approval_requests"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    agent_id: Mapped[str] = mapped_column(
        ForeignKey("agents.id", ondelete="CASCADE"), nullable=False, index=True
    )
    # Denormalized tenancy, captured at creation. The request must stay
    # answerable to the tenant it was raised in even if the agent is later moved
    # between sites, and every list/read filters on it.
    client_id: Mapped[str | None] = mapped_column(String(36), index=True)
    site_id: Mapped[str | None] = mapped_column(String(36))
    kind: Mapped[CommandKind] = mapped_column(Enum(CommandKind), nullable=False)
    payload: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    # SHA-256 over the canonical (agent, kind, payload) tuple. The whole
    # execution binding rests on this column.
    payload_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    # The policy that required this request, and the terms it set. Copied onto
    # the row rather than read live at approval time: editing a policy must not
    # retroactively lower the bar for a request already in flight.
    policy_id: Mapped[str | None] = mapped_column(String(36))
    required_approvals: Mapped[int] = mapped_column(Integer, nullable=False)
    requested_by_operator_id: Mapped[str | None] = mapped_column(
        ForeignKey("operators.id", ondelete="SET NULL"), index=True
    )
    requested_by_email: Mapped[str] = mapped_column(String(320), nullable=False)
    # Operator prose justifying the request. Shown to approvers; only ever
    # digested into the audit chain.
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[ApprovalRequestStatus] = mapped_column(
        Enum(
            ApprovalRequestStatus,
            values_callable=lambda enum_type: [item.value for item in enum_type],
        ),
        nullable=False,
        default=ApprovalRequestStatus.pending,
        index=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_now, nullable=False
    )
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    # When the request reached a decided state (approved or rejected).
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # When the approval was spent on a dispatch. Set in the same transaction as
    # the command row it authorized.
    consumed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # Who ended the request early, and why (cancellation or rejection).
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    closed_by_email: Mapped[str | None] = mapped_column(String(320))
    closed_reason: Mapped[str | None] = mapped_column(Text)

    decisions: Mapped[list["ApprovalDecision"]] = relationship(
        back_populates="request", cascade="all, delete-orphan"
    )

    __table_args__ = (
        # Drives the reviewer queue ("what is waiting, newest first") and the
        # lazy expiry sweep.
        Index("ix_approval_requests_status_expires", "status", "expires_at"),
        Index("ix_approval_requests_client_status", "client_id", "status"),
    )


class ApprovalDecision(Base):
    """One identity's approve/reject on one request.

    The unique constraint on ``(request_id, operator_id)`` is the enforcement
    point for "two *distinct* people": a single account cannot satisfy a
    two-approval policy by approving twice, and a concurrent double submission
    from the same account loses the race at the database rather than in
    application logic.

    Decisions are never deleted. A rejected or superseded request keeps every
    verdict recorded against it, because "who declined this, and why" is exactly
    the evidence the control exists to produce.
    """

    __tablename__ = "approval_decisions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    request_id: Mapped[str] = mapped_column(
        ForeignKey("approval_requests.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    operator_id: Mapped[str] = mapped_column(String(36), nullable=False)
    operator_email: Mapped[str] = mapped_column(String(320), nullable=False)
    # The approver's global role at the moment they decided. Display and review
    # only: eligibility is always re-evaluated live at dispatch, so a later
    # demotion invalidates the approval rather than being papered over by this
    # snapshot.
    operator_role: Mapped[OperatorRole] = mapped_column(
        Enum(OperatorRole), nullable=False
    )
    decision: Mapped[ApprovalDecisionKind] = mapped_column(
        Enum(
            ApprovalDecisionKind,
            values_callable=lambda enum_type: [item.value for item in enum_type],
        ),
        nullable=False,
    )
    reason: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_now, nullable=False
    )
    source_ip: Mapped[str | None] = mapped_column(String(45))

    request: Mapped["ApprovalRequest"] = relationship(back_populates="decisions")

    __table_args__ = (
        UniqueConstraint(
            "request_id", "operator_id", name="ux_approval_decision_one_per_operator"
        ),
    )


class EmergencyOverrideStatus(str, enum.Enum):
    """Lifecycle of one justified emergency override (#65).

    ``active`` and ``consumed`` are kept distinct for the same reason
    ``approved`` and ``consumed`` are on an approval request: an override
    authorizes exactly one dispatch, and a replay must be a detectable refusal
    rather than an invisible second run.
    """

    active = "active"
    consumed = "consumed"
    expired = "expired"
    revoked = "revoked"


class EmergencyOverride(Base):
    """A self-issued, single-use exception to an approval policy (#65).

    This is the dual-control analogue of a break-glass login: the policy stays
    in force, but one authorized person may stand in for the approvers for one
    exact command, loudly, briefly, and on the record. The row is a *binding*
    exactly like :class:`ApprovalRequest` -- ``payload_sha256`` covers the
    agent, kind, and canonical payload, and dispatch recomputes it -- so an
    override minted for one command cannot be spent on another.

    What makes it an exception record rather than a bypass:

    * Only a policy that opted in (``emergency_override_allowed``) can be
      overridden, and only by a tenant or platform admin who could also have
      run the command themselves.
    * It expires quickly (minutes, bounded), is spent exactly once, and may be
      revoked before use.
    * Activation notifies people immediately; the outcome of that notification
      is recorded here, so "was anyone told?" is answerable from data.
    * Like a break-glass activation it stays *unreviewed* until a different
      human signs it off. The queue of unreviewed overrides is the control's
      accountability surface.

    ``justification`` and ``review_note`` are operator prose: kept here for the
    reviewer, only ever digested into the audit chain.
    """

    __tablename__ = "emergency_overrides"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    agent_id: Mapped[str] = mapped_column(
        ForeignKey("agents.id", ondelete="CASCADE"), nullable=False, index=True
    )
    # Denormalized tenancy captured at activation, as on approval requests.
    client_id: Mapped[str | None] = mapped_column(String(36), index=True)
    site_id: Mapped[str | None] = mapped_column(String(36))
    kind: Mapped[CommandKind] = mapped_column(Enum(CommandKind), nullable=False)
    payload: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    payload_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    # The policy whose requirement this override stands in for, copied at
    # activation so a later policy edit cannot retroactively change what was
    # overridden.
    policy_id: Mapped[str | None] = mapped_column(String(36))
    required_approvals: Mapped[int] = mapped_column(Integer, nullable=False)
    activated_by_operator_id: Mapped[str | None] = mapped_column(
        ForeignKey("operators.id", ondelete="SET NULL"), index=True
    )
    activated_by_email: Mapped[str] = mapped_column(String(320), nullable=False)
    justification: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[EmergencyOverrideStatus] = mapped_column(
        Enum(
            EmergencyOverrideStatus,
            values_callable=lambda enum_type: [item.value for item in enum_type],
        ),
        nullable=False,
        default=EmergencyOverrideStatus.active,
        index=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_now, nullable=False
    )
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    consumed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoked_by_email: Mapped[str | None] = mapped_column(String(320))
    revoke_reason: Mapped[str | None] = mapped_column(Text)
    # Notification outcome. Exactly one of these is set after activation: the
    # time the message was accepted by the provider, or a coded reason it was
    # not. A failure never blocks the override; it is evidence for the review.
    notified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    notification_error: Mapped[str | None] = mapped_column(String(64))
    notified_recipient_count: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default="0"
    )
    # Mandatory post-hoc review, mirroring BreakGlassActivation.
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    reviewed_by_email: Mapped[str | None] = mapped_column(String(320))
    review_note: Mapped[str | None] = mapped_column(Text)
    source_ip: Mapped[str | None] = mapped_column(String(45))
    user_agent: Mapped[str | None] = mapped_column(String(500))

    __table_args__ = (
        Index("ix_emergency_overrides_client_status", "client_id", "status"),
        # Drives the "what still needs review" queue.
        Index("ix_emergency_overrides_unreviewed", "reviewed_at", "created_at"),
    )


class EvidenceVaultRecord(Base):
    """One signed evidence package retained in immutable storage (issue #81).

    The row is the application's ledger of what was written where; the object
    in the backend is the evidence. ``sha256`` and ``storage_receipt`` let any
    re-read detect a substituted object, and ``retain_until`` / the legal-hold
    tables decide whether deletion may even be attempted. Rows are never
    deleted: a disposed package keeps its row with ``state = deleted`` so the
    ledger still accounts for it.

    ``client_id`` deliberately has no foreign key: evidence must outlive the
    tenant row it describes.
    """
    __tablename__ = "evidence_vault_records"
    __table_args__ = (
        UniqueConstraint("backend", "package_id", name="ux_evidence_vault_backend_package"),
        Index("ix_evidence_vault_client_state", "client_id", "state"),
        Index("ix_evidence_vault_verify_queue", "state", "last_verified_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    client_id: Mapped[str] = mapped_column(String(36), nullable=False)
    kind: Mapped[str] = mapped_column(String(32), nullable=False, default="evidence_package")
    package_id: Mapped[str] = mapped_column(String(64), nullable=False)
    bundle_id: Mapped[str] = mapped_column(String(64), nullable=False)
    from_seq: Mapped[int] = mapped_column(Integer, nullable=False)
    through_seq: Mapped[int] = mapped_column(Integer, nullable=False)
    record_count: Mapped[int] = mapped_column(Integer, nullable=False)
    signing_key_id: Mapped[str] = mapped_column(String(128), nullable=False)
    backend: Mapped[str] = mapped_column(String(32), nullable=False)
    object_key: Mapped[str] = mapped_column(String(1024), nullable=False)
    uri: Mapped[str] = mapped_column(String(1024), nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    size_bytes: Mapped[int] = mapped_column(Integer, nullable=False)
    storage_receipt: Mapped[dict] = mapped_column(JSON, nullable=False)
    receipt_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    # COMPLIANCE / GOVERNANCE when the storage enforces it; "application" when
    # only NodeLink does (filesystem backend).
    retention_mode: Mapped[str] = mapped_column(String(16), nullable=False)
    retain_until: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    # Whether a storage-level legal hold is currently applied to the object.
    # The authoritative hold is EvidenceLegalHold; this tracks reconciliation.
    backend_legal_hold: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    state: Mapped[str] = mapped_column(String(16), nullable=False, default="stored")
    # unverified | intact | tampered | missing | unavailable | lock_drift
    integrity_state: Mapped[str] = mapped_column(String(16), nullable=False, default="unverified")
    last_verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_verify_error: Mapped[str | None] = mapped_column(String(500))
    stored_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, nullable=False)
    stored_by_operator_id: Mapped[str | None] = mapped_column(String(36))
    stored_by_email: Mapped[str] = mapped_column(String(320), nullable=False)
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    deleted_by_email: Mapped[str | None] = mapped_column(String(320))


class EvidenceLegalHold(Base):
    """A scoped legal hold that suspends deletion (issue #81).

    ``record_id`` NULL means every package of the tenant, including ones stored
    while the hold is active. ``scope_key`` is ``record_id`` or ``"*"`` so a
    partial unique index can refuse a second active hold on the same scope
    (NULLs would otherwise compare distinct). Holds are released, never
    deleted, so who held what and why stays on record.
    """
    __tablename__ = "evidence_legal_holds"
    __table_args__ = (
        Index(
            "ux_evidence_legal_hold_active_scope",
            "client_id",
            "scope_key",
            unique=True,
            sqlite_where=text("status = 'active'"),
            postgresql_where=text("status = 'active'"),
        ),
        Index("ix_evidence_legal_holds_client_status", "client_id", "status"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    client_id: Mapped[str] = mapped_column(String(36), nullable=False)
    record_id: Mapped[str | None] = mapped_column(String(36))
    scope_key: Mapped[str] = mapped_column(String(36), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="active")
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    placed_by_operator_id: Mapped[str | None] = mapped_column(String(36))
    placed_by_email: Mapped[str] = mapped_column(String(320), nullable=False)
    placed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, nullable=False)
    released_by_email: Mapped[str | None] = mapped_column(String(320))
    released_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    release_reason: Mapped[str | None] = mapped_column(Text)


# --- Multi-region relays (issue #87) -----------------------------------------
# Statuses are short strings validated by the application (see app.core.relays)
# rather than database ENUM types, so a later state can be added without a
# PostgreSQL type migration.


class RelayRegion(Base):
    """A named ingress region that relays and tenant residency policies use."""

    __tablename__ = "relay_regions"
    __table_args__ = (UniqueConstraint("code", name="ux_relay_regions_code"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    code: Mapped[str] = mapped_column(String(32), nullable=False)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="active")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_now, nullable=False
    )


class Relay(Base):
    """A regional HTTPS ingress allowed to forward agent requests."""

    __tablename__ = "relays"
    __table_args__ = (
        UniqueConstraint("base_url", name="ux_relays_base_url"),
        Index("ix_relays_region_status", "region_id", "status"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    region_id: Mapped[str] = mapped_column(
        ForeignKey("relay_regions.id", ondelete="RESTRICT"), nullable=False
    )
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    base_url: Mapped[str] = mapped_column(String(512), nullable=False)
    # Optional leaf SPKI pins agents apply to this relay only ("sha256/<b64>").
    tls_spki_pins: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="pending")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_now, nullable=False
    )
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_forward_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class RelayKey(Base):
    """Public half of a relay's Ed25519 forwarding key. Private keys never
    reach the control plane."""

    __tablename__ = "relay_keys"
    __table_args__ = (
        UniqueConstraint("key_id", name="ux_relay_keys_key_id"),
        Index("ix_relay_keys_relay_status", "relay_id", "status"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    relay_id: Mapped[str] = mapped_column(
        ForeignKey("relays.id", ondelete="CASCADE"), nullable=False
    )
    key_id: Mapped[str] = mapped_column(String(64), nullable=False)
    public_key_pem: Mapped[str] = mapped_column(Text, nullable=False)
    public_key_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="active")
    not_after: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_now, nullable=False
    )
    retired_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class TenantRegionPolicy(Base):
    """Where a tenant's agent traffic may enter (ingress residency)."""

    __tablename__ = "tenant_region_policies"
    __table_args__ = (Index("ix_tenant_region_policies_region", "region_id"),)

    client_id: Mapped[str] = mapped_column(
        ForeignKey("clients.id", ondelete="CASCADE"), primary_key=True
    )
    region_id: Mapped[str] = mapped_column(
        ForeignKey("relay_regions.id", ondelete="RESTRICT"), nullable=False
    )
    mode: Mapped[str] = mapped_column(String(16), nullable=False)
    set_by: Mapped[str] = mapped_column(String(320), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_now, nullable=False
    )


class TenantRetentionPolicy(Base):
    """A tenant's retention overrides (issue #88).

    Each NULL column inherits the platform default. Values are validated
    against platform floors/ceilings on write and clamped again at enforcement,
    so raising a floor later can never be undercut by a stale override.
    ``version`` is the optimistic-concurrency token for updates.
    """

    __tablename__ = "tenant_retention_policies"

    client_id: Mapped[str] = mapped_column(
        ForeignKey("clients.id", ondelete="CASCADE"), primary_key=True
    )
    telemetry_days: Mapped[int | None] = mapped_column(Integer)
    command_output_days: Mapped[int | None] = mapped_column(Integer)
    command_record_days: Mapped[int | None] = mapped_column(Integer)
    inventory_history_per_section: Mapped[int | None] = mapped_column(Integer)
    alert_days: Mapped[int | None] = mapped_column(Integer)
    notification_days: Mapped[int | None] = mapped_column(Integer)
    evidence_default_days: Mapped[int | None] = mapped_column(Integer)
    version: Mapped[int] = mapped_column(
        Integer, nullable=False, default=1, server_default="1"
    )
    set_by: Mapped[str] = mapped_column(String(320), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_now, nullable=False
    )


class RelayForwardReceipt(Base):
    """One accepted relayed request: the replay guard and path evidence."""

    __tablename__ = "relay_forward_receipts"
    __table_args__ = (
        UniqueConstraint("relay_id", "nonce", name="ux_relay_forward_receipts_nonce"),
        Index("ix_relay_forward_receipts_received", "received_at"),
        Index("ix_relay_forward_receipts_agent", "agent_id", "received_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    relay_id: Mapped[str] = mapped_column(
        ForeignKey("relays.id", ondelete="CASCADE"), nullable=False
    )
    key_id: Mapped[str] = mapped_column(String(64), nullable=False)
    nonce: Mapped[str] = mapped_column(String(64), nullable=False)
    agent_id: Mapped[str | None] = mapped_column(String(36))
    method: Mapped[str] = mapped_column(String(8), nullable=False)
    path: Mapped[str] = mapped_column(String(256), nullable=False)
    queued_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    received_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_now, nullable=False
    )


class CommunityPublisher(Base):
    """A namespace owner whose registered keys sign community packages (#74)."""

    __tablename__ = "community_publishers"
    __table_args__ = (
        UniqueConstraint("slug", name="ux_community_publisher_slug"),
        CheckConstraint(
            "status IN ('active', 'revoked')", name="ck_community_publisher_status"
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    slug: Mapped[str] = mapped_column(String(64), nullable=False)
    display_name: Mapped[str] = mapped_column(String(200), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="active")
    created_by: Mapped[str] = mapped_column(String(320), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_now, nullable=False
    )
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoked_by: Mapped[str | None] = mapped_column(String(320))
    revocation_request_id: Mapped[str | None] = mapped_column(String(64))
    revocation_reason_sha256: Mapped[str | None] = mapped_column(String(64))
    revocation_reason_bytes: Mapped[int | None] = mapped_column(Integer)


class CommunityPublisherKey(Base):
    """Public half of a publisher's Ed25519 package-signing key."""

    __tablename__ = "community_publisher_keys"
    __table_args__ = (
        UniqueConstraint("publisher_id", "key_id", name="ux_community_key_id"),
        UniqueConstraint("fingerprint", name="ux_community_key_fingerprint"),
        CheckConstraint(
            "status IN ('active', 'revoked')", name="ck_community_key_status"
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    publisher_id: Mapped[str] = mapped_column(
        ForeignKey("community_publishers.id", ondelete="RESTRICT"), nullable=False
    )
    key_id: Mapped[str] = mapped_column(String(64), nullable=False)
    public_key_pem: Mapped[str] = mapped_column(Text, nullable=False)
    fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="active")
    created_by: Mapped[str] = mapped_column(String(320), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_now, nullable=False
    )
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoked_by: Mapped[str | None] = mapped_column(String(320))
    revocation_reason_sha256: Mapped[str | None] = mapped_column(String(64))
    revocation_reason_bytes: Mapped[int | None] = mapped_column(Integer)


class CommunityPackage(Base):
    """Stable ``publisher/name`` identity; content lives in immutable versions."""

    __tablename__ = "community_packages"
    __table_args__ = (
        UniqueConstraint("publisher_id", "name", name="ux_community_package_name"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    publisher_id: Mapped[str] = mapped_column(
        ForeignKey("community_publishers.id", ondelete="RESTRICT"), nullable=False
    )
    name: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_now, nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_now, nullable=False
    )


class CommunityPackageVersion(Base):
    """Append-only signed manifest + content for one package version."""

    __tablename__ = "community_package_versions"
    __table_args__ = (
        UniqueConstraint("package_id", "version", name="ux_community_version"),
        CheckConstraint(
            "length(content_sha256) = 64", name="ck_community_version_digest"
        ),
        CheckConstraint(
            "content_bytes BETWEEN 1 AND 57344", name="ck_community_version_bytes"
        ),
        Index(
            "ix_community_version_order", "package_id", "major", "minor", "patch"
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    package_id: Mapped[str] = mapped_column(
        ForeignKey("community_packages.id", ondelete="RESTRICT"), nullable=False
    )
    version: Mapped[str] = mapped_column(String(32), nullable=False)
    major: Mapped[int] = mapped_column(Integer, nullable=False)
    minor: Mapped[int] = mapped_column(Integer, nullable=False)
    patch: Mapped[int] = mapped_column(Integer, nullable=False)
    manifest: Mapped[dict] = mapped_column(JSON, nullable=False)
    manifest_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    signature: Mapped[str] = mapped_column(String(128), nullable=False)
    signing_key_id: Mapped[str] = mapped_column(
        ForeignKey("community_publisher_keys.id", ondelete="RESTRICT"), nullable=False
    )
    content: Mapped[str] = mapped_column(Text, nullable=False)
    content_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    content_bytes: Mapped[int] = mapped_column(Integer, nullable=False)
    capabilities: Mapped[list] = mapped_column(JSON, nullable=False)
    submitted_by: Mapped[str] = mapped_column(String(320), nullable=False)
    submitted_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_now, nullable=False
    )
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoked_by: Mapped[str | None] = mapped_column(String(320))
    revocation_reason_sha256: Mapped[str | None] = mapped_column(String(64))
    revocation_reason_bytes: Mapped[int | None] = mapped_column(Integer)


class CommunityPackageModeration(Base):
    """Final, append-only moderation decision for one package version."""

    __tablename__ = "community_package_moderations"
    __table_args__ = (
        UniqueConstraint("package_version_id", name="ux_community_moderation_final"),
        CheckConstraint(
            "state IN ('approved', 'rejected')", name="ck_community_moderation_state"
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    package_version_id: Mapped[str] = mapped_column(
        ForeignKey("community_package_versions.id", ondelete="RESTRICT"),
        nullable=False,
    )
    state: Mapped[str] = mapped_column(String(16), nullable=False)
    moderated_by: Mapped[str] = mapped_column(String(320), nullable=False)
    reason_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    reason_bytes: Mapped[int] = mapped_column(Integer, nullable=False)
    acknowledged_capability_escalation: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_now, nullable=False
    )


class CommunityInstall(Base):
    """Binding of one local library script to one community package."""

    __tablename__ = "community_installs"
    __table_args__ = (
        UniqueConstraint("script_id", name="ux_community_install_script"),
        UniqueConstraint("package_id", name="ux_community_install_package"),
        UniqueConstraint("request_id", name="ux_community_install_request"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    package_id: Mapped[str] = mapped_column(
        ForeignKey("community_packages.id", ondelete="RESTRICT"), nullable=False
    )
    script_id: Mapped[str] = mapped_column(
        ForeignKey("script_library_items.id", ondelete="RESTRICT"), nullable=False
    )
    package_version_id: Mapped[str] = mapped_column(
        ForeignKey("community_package_versions.id", ondelete="RESTRICT"),
        nullable=False,
    )
    request_id: Mapped[str] = mapped_column(String(64), nullable=False)
    # Idempotency key of the most recent install/update/rollback transition.
    last_request_id: Mapped[str] = mapped_column(String(64), nullable=False)
    installed_by: Mapped[str] = mapped_column(String(320), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_now, nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_now, nullable=False
    )


class ApiToken(Base):
    """A tenant-scoped bearer credential for the public v1 API (issue #72).

    Only ``token_hash`` (SHA-256 of the high-entropy plaintext) is stored; the
    plaintext is returned once at creation. A token can only ever *narrow* its
    owner's authority: it is bound to one client the owner is a member of, and
    its ceilings cap both the global and the per-client role. It dies with the
    owner's ``token_generation`` (logout-all, membership change), on revoke, or
    at ``expires_at`` -- whichever comes first.
    """

    __tablename__ = "api_tokens"
    __table_args__ = (
        UniqueConstraint("token_hash", name="ux_api_token_hash"),
        CheckConstraint(
            "role_ceiling IN ('readonly', 'operator', 'admin')",
            name="ck_api_token_role_ceiling",
        ),
        CheckConstraint(
            "client_role_ceiling IN "
            "('client_readonly', 'client_operator', 'client_admin')",
            name="ck_api_token_client_role_ceiling",
        ),
        Index("ix_api_tokens_operator", "operator_id"),
        Index("ix_api_tokens_client", "client_id"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    operator_id: Mapped[str] = mapped_column(
        ForeignKey("operators.id", ondelete="CASCADE"), nullable=False
    )
    client_id: Mapped[str] = mapped_column(
        ForeignKey("clients.id", ondelete="CASCADE"), nullable=False
    )
    name: Mapped[str] = mapped_column(String(100), nullable=False)
    # Display handle: ``nlk_`` plus the first 6 characters of the secret, so a
    # leaked token can be matched to its row. 36 of the 256 secret bits are
    # disclosed, which leaves the remainder far beyond guessing.
    prefix: Mapped[str] = mapped_column(String(16), nullable=False)
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    role_ceiling: Mapped[str] = mapped_column(String(16), nullable=False)
    client_role_ceiling: Mapped[str] = mapped_column(String(24), nullable=False)
    operator_token_generation: Mapped[int] = mapped_column(Integer, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_now, nullable=False
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoked_by: Mapped[str | None] = mapped_column(String(320))


class ApiIdempotencyKey(Base):
    """One client ``Idempotency-Key`` reservation and its replayable response.

    Unique per (principal, key): a retry of the same logical request replays
    the stored response instead of repeating the side effect (issue #72).
    """

    __tablename__ = "api_idempotency_keys"
    __table_args__ = (
        UniqueConstraint(
            "principal", "idempotency_key", name="ux_api_idempotency_principal_key"
        ),
        Index("ix_api_idempotency_keys_expires", "expires_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    principal: Mapped[str] = mapped_column(String(80), nullable=False)
    idempotency_key: Mapped[str] = mapped_column(String(128), nullable=False)
    method: Mapped[str] = mapped_column(String(8), nullable=False)
    route: Mapped[str] = mapped_column(String(255), nullable=False)
    request_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    status_code: Mapped[int | None] = mapped_column(Integer)
    response_json: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_now, nullable=False
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class WakeStatus(str, enum.Enum):
    """Where one wake request stands (issue #369).

    pending     -> magic packets were asked for; no target heartbeat yet
    succeeded   -> the target's heartbeat was accepted after the request
    no_response -> still pending past the no-response timeout

    A proxy's command result only ever means "packet sent". Only the target's
    own heartbeat moves a wake to ``succeeded``.
    """

    pending = "pending"
    succeeded = "succeeded"
    no_response = "no_response"


class WakeRequest(Base):
    """One operator request to wake an offline endpoint (issue #369).

    ``proxies`` is the bounded list of chosen wake proxies, each as
    ``{"agent_id", "hostname", "command_id"}``: the commands are ordinary signed
    ``wake_on_lan`` rows, so their delivery and results live on ``commands``.
    """

    __tablename__ = "wake_requests"
    __table_args__ = (
        Index("ix_wake_requests_target_created", "target_agent_id", "created_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    target_agent_id: Mapped[str] = mapped_column(
        ForeignKey("agents.id", ondelete="CASCADE"), nullable=False
    )
    requested_by_operator_id: Mapped[str | None] = mapped_column(
        ForeignKey("operators.id", ondelete="SET NULL")
    )
    requested_by_email: Mapped[str] = mapped_column(String(320), nullable=False)
    status: Mapped[str] = mapped_column(
        String(16), nullable=False, default=WakeStatus.pending.value
    )
    proxies: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    mac_count: Mapped[int] = mapped_column(Integer, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_now, nullable=False
    )
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
