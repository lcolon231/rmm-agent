"""NodeLink RMM — FastAPI application entry point."""
from __future__ import annotations

# SPDX-License-Identifier: AGPL-3.0-only

import asyncio
import logging
from time import perf_counter
from uuid import uuid4
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import PlainTextResponse
from sqlalchemy import func, select, text

from app.api import (
    admin_sessions,
    agent_updates,
    agents,
    api_tokens,
    approvals,
    assistant,
    auth,
    community_packages,
    emergency_overrides,
    evidence,
    evidence_vault,
    management,
    meshcentral,
    mfa,
    relays,
    retention_policy,
    scheduled_tasks,
    script_library,
    shell_sessions,
    support_chat,
    support_tickets,
)
from app.core import api_tokens as api_token_auth, metrics, public_api
from app.core.retention_policy import validate_settings as validate_retention_settings
from app.core.config import settings
from app.core.database import AsyncSessionLocal, Base, engine
from app.core.prodcheck import ensure_safe_production_config, is_production
from app.core.relay_ingress import RelayIngressMiddleware
from app.core.schema_revision import ensure_schema_current
from app.core.structured_logging import log_event
from app.core.tasks import (
    anchor_publisher,
    email_alert_sender,
    evidence_vault_sweeper,
    offline_sweeper,
    retention_sweeper,
    scheduled_task_dispatcher,
    shell_session_sweeper,
    webhook_sender,
)
from app.models.models import Agent


logger = logging.getLogger("nodelink.http")


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Fail closed before touching anything else: a production deployment with
    # debug mode, placeholder secrets, missing signing keys, or a non-HTTPS
    # public URL must not serve a single request.
    ensure_safe_production_config(settings)
    # Contradictory retention floors/ceilings (issue #88) must stop startup
    # rather than let the sweeper guess which bound was meant.
    validate_retention_settings(settings)

    # Dev convenience: create tables on startup. In production use Alembic
    # migrations instead (see alembic/).
    if settings.debug:
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
    else:
        # Production and production-like starts fail closed when the database
        # is unversioned, behind, or ahead of this server build.
        await ensure_schema_current(engine)

    stop = asyncio.Event()
    sweeper = asyncio.create_task(offline_sweeper(stop))
    publisher = asyncio.create_task(anchor_publisher(stop))
    pruner = asyncio.create_task(retention_sweeper(stop))
    email_sender = asyncio.create_task(email_alert_sender(stop))
    webhook_delivery_sender = asyncio.create_task(webhook_sender(stop))
    task_scheduler = asyncio.create_task(scheduled_task_dispatcher(stop))
    shell_expirer = asyncio.create_task(shell_session_sweeper(stop))
    vault_verifier = asyncio.create_task(evidence_vault_sweeper(stop))
    try:
        yield
    finally:
        stop.set()
        await asyncio.gather(
            sweeper,
            publisher,
            pruner,
            email_sender,
            webhook_delivery_sender,
            task_scheduler,
            shell_expirer,
            vault_verifier,
        )


# The live, unauthenticated schema browser is a development aid. In
# production it is off unless explicitly opted in (issue #72); the reviewed
# public contract is the committed docs/api/openapi-v1.json.
def openapi_urls(config) -> dict[str, str | None]:
    serve = config.expose_openapi or not is_production(config)
    return {
        "openapi_url": "/openapi.json" if serve else None,
        "docs_url": "/docs" if serve else None,
        "redoc_url": "/redoc" if serve else None,
    }


app = FastAPI(
    title=settings.app_name,
    version="0.1.0",
    lifespan=lifespan,
    **openapi_urls(settings),
)

app.include_router(auth.router, prefix="/api/v1")
app.include_router(support_chat.router, prefix="/api/v1")
app.include_router(support_chat.agent_router, prefix="/api/v1")
app.include_router(support_chat.operator_router, prefix="/api/v1")
app.include_router(support_tickets.agent_router, prefix="/api/v1")
app.include_router(support_tickets.intake_router, prefix="/api/v1")
app.include_router(support_tickets.operator_router, prefix="/api/v1")
app.include_router(assistant.router, prefix="/api/v1")
app.include_router(mfa.router, prefix="/api/v1")
app.include_router(admin_sessions.router, prefix="/api/v1")
app.include_router(agents.router, prefix="/api/v1")
app.include_router(api_tokens.router, prefix="/api/v1")
app.include_router(evidence.router, prefix="/api/v1")
app.include_router(evidence_vault.router, prefix="/api/v1")
app.include_router(management.router, prefix="/api/v1")
app.include_router(approvals.router, prefix="/api/v1")
app.include_router(emergency_overrides.router, prefix="/api/v1")
app.include_router(script_library.router, prefix="/api/v1")
app.include_router(community_packages.router, prefix="/api/v1")
app.include_router(scheduled_tasks.router, prefix="/api/v1")
app.include_router(shell_sessions.router, prefix="/api/v1")
app.include_router(shell_sessions.agent_router, prefix="/api/v1")
app.include_router(meshcentral.router, prefix="/api/v1")
app.include_router(agent_updates.router, prefix="/api/v1")
app.include_router(agent_updates.agent_router, prefix="/api/v1")
app.include_router(relays.router, prefix="/api/v1")
app.include_router(relays.tenant_router, prefix="/api/v1")
app.include_router(retention_policy.router, prefix="/api/v1")
# Relay-forwarded requests (issue #87) are authenticated before any route runs.
app.add_middleware(RelayIngressMiddleware)



@app.middleware("http")
async def public_api_headers(request: Request, call_next):
    """Version and deprecation headers on public API routes (issue #72).

    Also clears the per-request API-token attribution so it can never carry
    over from a previous request handled in the same context.
    """
    api_token_auth.current_token_id.set(None)
    response = await call_next(request)
    route = public_api.lookup(
        request.method, getattr(request.scope.get("route"), "path", None)
    )
    if route is not None:
        response.headers["NodeLink-API-Version"] = public_api.API_REVISION
        for name, value in public_api.deprecation_headers(route).items():
            response.headers[name] = value
    return response


@app.middleware("http")
async def log_request(request: Request, call_next):
    """Log request metadata without reading headers, queries, or bodies."""
    started = perf_counter()
    request_id = uuid4().hex
    response_status = 500
    try:
        response = await call_next(request)
        response_status = response.status_code
        response.headers["X-Request-ID"] = request_id
        return response
    finally:
        log_event(
            logger,
            "http.request",
            request_id=request_id,
            method=request.method,
            path=request.url.path,
            status=response_status,
            duration_ms=round((perf_counter() - started) * 1000, 2),
            source_ip=request.client.host if request.client else None,
        )


@app.get("/healthz")
async def healthz():
    return {"status": "ok", "app": settings.app_name}


@app.get("/readyz")
async def readyz():
    try:
        async with AsyncSessionLocal() as db:
            await db.execute(text("SELECT 1"))
    except Exception as exc:
        raise HTTPException(status_code=503, detail="Database is unavailable") from exc
    return {"status": "ready", "app": settings.app_name}


@app.get("/metrics", response_class=PlainTextResponse)
async def enrollment_metrics():
    async with AsyncSessionLocal() as db:
        rows = (
            await db.execute(
                select(Agent.status, func.count(Agent.id)).group_by(Agent.status)
            )
        ).all()
    statuses = {
        status.value if hasattr(status, "value") else str(status): count
        for status, count in rows
    }
    return metrics.prometheus_text(statuses)
