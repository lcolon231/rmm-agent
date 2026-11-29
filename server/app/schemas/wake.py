# SPDX-License-Identifier: AGPL-3.0-only
"""Wire shapes for waking an offline endpoint (issue #369)."""
from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

WakeReason = Literal[
    "wake_not_authorized",
    "wake_target_revoked",
    "wake_target_online",
    "wake_no_mac_known",
    "wake_no_proxy_online",
    "wake_already_pending",
]


class WakeCreate(BaseModel):
    """A wake needs no operator payload: NodeLink picks the MACs and proxies.

    The approval fields mirror command dispatch, for tenants that put
    ``wake_on_lan`` behind an approval policy. The approval is raised against
    the *target* endpoint with an empty payload.
    """

    model_config = ConfigDict(extra="forbid")

    approval_request_id: str | None = Field(default=None, max_length=36)
    emergency_override_id: str | None = Field(default=None, max_length=36)


class WakeProxyOut(BaseModel):
    agent_id: str
    hostname: str
    command_id: str


class WakeOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    target_agent_id: str
    status: Literal["pending", "succeeded", "no_response"]
    requested_by_email: str
    proxies: list[WakeProxyOut]
    mac_count: int
    created_at: datetime
    decided_at: datetime | None


class WakeStatusOut(BaseModel):
    """Whether Wake is possible right now, and the latest wake if any.

    ``reason`` is ``None`` exactly when ``available`` is true; otherwise it is
    the same code the wake endpoint would refuse with.
    """

    available: bool
    reason: WakeReason | None
    latest: WakeOut | None
