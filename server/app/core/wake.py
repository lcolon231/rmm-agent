# SPDX-License-Identifier: AGPL-3.0-only
"""Wake an offline endpoint through a same-site wake proxy (issue #369).

A sleeping endpoint cannot receive a command, so NodeLink asks up to
``settings.wake_proxy_count`` online endpoints in the same site to broadcast a
Wake-on-LAN magic packet for it. This module decides:

* which MACs to wake (every physical adapter in the target's latest network
  inventory),
* which agents may act as wake proxies, and in what order (same site, online,
  ``active``, advertising ``wake-on-lan-v1``; same subnet first, then the most
  recent heartbeat),
* whether a wake is possible right now, and why not,
* a wake's outcome. A proxy result only ever means "packet sent": the target's
  own accepted heartbeat is the single source of truth for ``succeeded``, and a
  pending wake older than the timeout reads as ``no_response``.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core import audit
from app.core.command_envelope import select_command_envelope_version
from app.core.config import settings
from app.models.models import (
    Agent,
    AgentInventorySnapshot,
    AgentStatus,
    AgentTrustState,
    WakeRequest,
    WakeStatus,
)

CAPABILITY = "wake-on-lan-v1"
NETWORK_SECTION = "network"
# Mirrors the agent's bound; one entry per physical adapter is far below it.
MAX_MACS = 16

_MAC_RE = re.compile(r"^[0-9A-Fa-f]{2}([:-])(?:[0-9A-Fa-f]{2}\1){4}[0-9A-Fa-f]{2}$")
# Adapter names/types that are never a wakeable NIC. Windows inventory already
# keeps only PhysicalAdapter=True rows, but hypervisor and VPN drivers commonly
# claim to be physical.
_VIRTUAL_HINTS = (
    "virtual",
    "loopback",
    "hyper-v",
    "vmware",
    "virtualbox",
    "vethernet",
    "tap-",
    "tunnel",
    "vpn",
    "wireguard",
    "tailscale",
    "zerotier",
    "npcap",
    "bluetooth",
)


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _as_utc(value: datetime) -> datetime:
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value


def _adapters(network: dict | None) -> list[dict]:
    adapters = (network or {}).get("adapters")
    return [a for a in adapters if isinstance(a, dict)] if isinstance(adapters, list) else []


def wake_macs(network: dict | None) -> list[str]:
    """Normalized MACs of every physical adapter, in inventory order."""
    macs: list[str] = []
    for adapter in _adapters(network):
        mac = adapter.get("mac_address")
        if not isinstance(mac, str) or not _MAC_RE.fullmatch(mac.strip()):
            continue
        label = f"{adapter.get('name') or ''} {adapter.get('adapter_type') or ''}".lower()
        if any(hint in label for hint in _VIRTUAL_HINTS):
            continue
        normalized = mac.strip().lower().replace("-", ":")
        if normalized in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff") or normalized in macs:
            continue
        macs.append(normalized)
    return macs[:MAX_MACS]


def ipv4_interfaces(network: dict | None) -> list[ipaddress.IPv4Interface]:
    """Each adapter's IPv4 addresses paired with its mask, when one is known.

    Windows reports ``subnet_masks`` parallel to ``addresses``; an address with
    no usable mask is kept as a /32 so it can still be matched by a peer's
    network, just not used to define one.
    """
    out: list[ipaddress.IPv4Interface] = []
    for adapter in _adapters(network):
        addresses = adapter.get("addresses") or []
        masks = adapter.get("subnet_masks") or []
        for index, address in enumerate(addresses):
            try:
                ip = ipaddress.ip_address(address)
            except (TypeError, ValueError):
                continue
            if not isinstance(ip, ipaddress.IPv4Address) or ip.is_loopback:
                continue
            mask = masks[index] if index < len(masks) else None
            try:
                out.append(ipaddress.IPv4Interface(f"{ip}/{mask}" if mask else f"{ip}/32"))
            except (TypeError, ValueError):
                out.append(ipaddress.IPv4Interface(f"{ip}/32"))
    return out


def shares_subnet(
    left: list[ipaddress.IPv4Interface], right: list[ipaddress.IPv4Interface]
) -> bool:
    for a in left:
        for b in right:
            if (a.network.prefixlen < 32 and b.ip in a.network) or (
                b.network.prefixlen < 32 and a.ip in b.network
            ):
                return True
    return False


async def latest_network(db: AsyncSession, agent_ids: list[str]) -> dict[str, dict]:
    """Newest network inventory payload per agent."""
    if not agent_ids:
        return {}
    rows = (
        await db.execute(
            select(AgentInventorySnapshot)
            .where(
                AgentInventorySnapshot.agent_id.in_(agent_ids),
                AgentInventorySnapshot.section == NETWORK_SECTION,
            )
            .order_by(
                AgentInventorySnapshot.received_at.desc(),
                AgentInventorySnapshot.id.desc(),
            )
        )
    ).scalars().all()
    latest: dict[str, dict] = {}
    for row in rows:
        latest.setdefault(row.agent_id, row.payload)
    return latest


def _is_eligible_proxy(agent: Agent, target: Agent) -> bool:
    return (
        agent.id != target.id
        and agent.status == AgentStatus.online
        and agent.trust_state == AgentTrustState.active
        and CAPABILITY in (agent.supported_capabilities or [])
        and select_command_envelope_version(agent.command_envelope_versions or []) is not None
    )


async def choose_proxies(
    db: AsyncSession, target: Agent, target_network: dict | None
) -> list[Agent]:
    """Eligible wake proxies in the target's site, best first, at most N.

    Same site implies same client, so another tenant's machine is never asked
    to act on this network.
    """
    peers = (
        await db.execute(select(Agent).where(Agent.site_id == target.site_id))
    ).scalars().all()
    candidates = [agent for agent in peers if _is_eligible_proxy(agent, target)]
    if not candidates:
        return []
    networks = await latest_network(db, [agent.id for agent in candidates])
    target_interfaces = ipv4_interfaces(target_network)

    def rank(agent: Agent) -> tuple[int, float]:
        same = shares_subnet(target_interfaces, ipv4_interfaces(networks.get(agent.id)))
        seen = _as_utc(agent.last_seen_at).timestamp() if agent.last_seen_at else 0.0
        return (0 if same else 1, -seen)

    candidates.sort(key=lambda agent: (rank(agent), agent.id))
    return candidates[: max(1, settings.wake_proxy_count)]


async def latest_wake(db: AsyncSession, target_id: str) -> WakeRequest | None:
    return await db.scalar(
        select(WakeRequest)
        .where(WakeRequest.target_agent_id == target_id)
        .order_by(WakeRequest.created_at.desc(), WakeRequest.id.desc())
        .limit(1)
    )


async def _decide(db: AsyncSession, wake: WakeRequest, status: WakeStatus, now: datetime) -> None:
    """Move a pending wake to its outcome, once.

    A conditional UPDATE rather than an assignment: a read settling
    ``no_response`` and the target's heartbeat settling ``succeeded`` can race,
    and only the one that still finds the row pending decides and audits it.
    """
    decided = await db.execute(
        update(WakeRequest)
        .where(WakeRequest.id == wake.id, WakeRequest.status == WakeStatus.pending.value)
        .values(status=status.value, decided_at=now)
        .execution_options(synchronize_session=False)
    )
    if decided.rowcount != 1:
        await db.refresh(wake)
        return
    wake.status = status.value
    wake.decided_at = now
    await audit.record(
        db,
        action="wake.decided",
        actor="system",
        agent_id=wake.target_agent_id,
        detail={
            "wake_id": wake.id,
            "target_agent_id": wake.target_agent_id,
            "status": status.value,
            "elapsed_seconds": int((now - _as_utc(wake.created_at)).total_seconds()),
        },
    )


async def settle(db: AsyncSession, wake: WakeRequest | None, now: datetime) -> None:
    """Record ``no_response`` for a pending wake past its timeout.

    Computed on read: no background job is needed, and the first reader after
    the deadline writes the outcome and its audit event exactly once.
    """
    if wake is None or wake.status != WakeStatus.pending.value:
        return
    if now >= _deadline(wake):
        await _decide(db, wake, WakeStatus.no_response, now)


def _deadline(wake: WakeRequest) -> datetime:
    return _as_utc(wake.created_at) + timedelta(seconds=settings.wake_no_response_seconds)


async def record_target_heartbeat(db: AsyncSession, agent: Agent) -> None:
    """An accepted heartbeat from a wake's target means the wake worked.

    Only within the no-response window: a heartbeat hours later (someone
    pressed the power button) settles a wake nobody read as ``no_response``,
    never as a success the packet did not cause.
    """
    now = utcnow()
    pending = (
        await db.execute(
            select(WakeRequest).where(
                WakeRequest.target_agent_id == agent.id,
                WakeRequest.status == WakeStatus.pending.value,
            )
        )
    ).scalars().all()
    for wake in pending:
        outcome = WakeStatus.succeeded if now < _deadline(wake) else WakeStatus.no_response
        await _decide(db, wake, outcome, now)


@dataclass(frozen=True)
class Assessment:
    """Whether a wake is possible right now, and with what."""

    reason: str | None
    macs: list[str]
    proxies: list[Agent]
    pending: WakeRequest | None


async def assess(db: AsyncSession, target: Agent, now: datetime) -> Assessment:
    """The admission rules after tenancy and role, in their documented order."""
    wake = await latest_wake(db, target.id)
    await settle(db, wake, now)
    pending = wake if wake is not None and wake.status == WakeStatus.pending.value else None

    if target.trust_state == AgentTrustState.revoked:
        return Assessment("wake_target_revoked", [], [], pending)
    if target.status == AgentStatus.online:
        return Assessment("wake_target_online", [], [], pending)
    network = (await latest_network(db, [target.id])).get(target.id)
    macs = wake_macs(network)
    if not macs:
        return Assessment("wake_no_mac_known", [], [], pending)
    proxies = await choose_proxies(db, target, network)
    if not proxies:
        return Assessment("wake_no_proxy_online", macs, [], pending)
    if pending is not None:
        return Assessment("wake_already_pending", macs, proxies, pending)
    return Assessment(None, macs, proxies, None)
