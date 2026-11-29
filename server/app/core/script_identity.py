# SPDX-License-Identifier: AGPL-3.0-only
"""Resolve pinned script versions to the library script they belong to (#366).

Runs and schedules pin an exact, immutable script version. The script library
list only describes each script's latest version, so display surfaces ask here
for the name and version number of whatever version they actually hold.
"""
from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.models import ScriptLibraryItem, ScriptVersion


@dataclass(frozen=True)
class ScriptIdentity:
    script_id: str
    script_name: str
    script_version: int


async def resolve_script_identities(
    db: AsyncSession, version_ids: Iterable[str | None]
) -> dict[str, ScriptIdentity]:
    """Map each known version id to its script identity in a single query.

    Null ids and ids with no version row are simply absent from the result.
    """
    wanted = {version_id for version_id in version_ids if version_id is not None}
    if not wanted:
        return {}
    rows = await db.execute(
        select(
            ScriptVersion.id,
            ScriptVersion.version,
            ScriptLibraryItem.id,
            ScriptLibraryItem.name,
        )
        .join(ScriptLibraryItem, ScriptVersion.script_id == ScriptLibraryItem.id)
        .where(ScriptVersion.id.in_(wanted))
    )
    return {
        version_id: ScriptIdentity(script_id=script_id, script_name=name, script_version=number)
        for version_id, number, script_id, name in rows.all()
    }
