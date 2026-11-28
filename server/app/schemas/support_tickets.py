# SPDX-License-Identifier: AGPL-3.0-only
from pydantic import BaseModel, ConfigDict, Field


class TicketIntakeIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    # The Windows user the tray reports; the tray supplies it in a later ticket.
    submitter_username: str | None = Field(default=None, min_length=1, max_length=256)


class TicketSubmitIn(BaseModel):
    """Character bounds are coarse; the byte bounds are enforced in the core."""

    model_config = ConfigDict(extra="forbid")
    subject: str = Field(max_length=800)
    description: str = Field(max_length=16384)
