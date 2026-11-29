# SPDX-License-Identifier: AGPL-3.0-only
"""Count SQL statements a request issues, to pin batched lookups (#366, #360).

Compare counts between a small and a larger page rather than asserting an
absolute number, so unrelated queries (auth, tenancy) don't make tests brittle.
"""
from __future__ import annotations

from sqlalchemy import event

from app.core.database import engine


async def statements_for_get(client, path: str) -> int:
    count = 0

    def _count(*_args):
        nonlocal count
        count += 1

    event.listen(engine.sync_engine, "before_cursor_execute", _count)
    try:
        response = await client.get(path)
        assert response.status_code == 200, response.text
    finally:
        event.remove(engine.sync_engine, "before_cursor_execute", _count)
    return count
