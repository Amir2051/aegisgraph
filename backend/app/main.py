"""FastAPI server: operator API, SSE event stream, kill-switch.

Security defaults:
* binds 127.0.0.1 (``Settings`` refuses non-loopback unless explicitly allowed),
* **every** route, including health, SSE and report downloads, requires
  ``Authorization: Bearer <AEGIS_API_KEY>`` (constant-time compare),
* OpenAPI/docs endpoints are disabled (no unauthenticated schema disclosure).
"""

from __future__ import annotations

import hmac
import re
from contextlib import asynccontextmanager
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import PlainTextResponse, StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy import select

from app.agents.base import Runtime
from app.config import Settings, ensure_api_key, get_settings
from app.db.audit import verify_chain
from app.db.models import Asset, AssetEdge, AuditLog, Fact, Finding, Goal, Intent, IntentStatus, Task, ToolExecution
from app.orchestrator import Orchestrator, build_runtime
from app.policy.approvals import ApprovalError
from app.policy.scope_gate import ScopePolicy

_OPERATOR_RE = re.compile(r"^[A-Za-z0-9_.@-]{1,64}$")


class CreateTask(BaseModel):
    objective: str = Field(min_length=3, max_length=8000)
    scope: ScopePolicy | None = None


class ConfirmScope(BaseModel):
    scope: ScopePolicy | None = None


class Decision(BaseModel):
    reason: str = Field(default="", max_length=2000)


class KillRequest(BaseModel):
    task_id: str | None = None  # None = kill everything
    reason: str = Field(default="operator kill-switch", max_length=2000)


def _row(obj: Any) -> dict[str, Any]:
    return {c.name: getattr(obj, c.name) for c in obj.__table__.columns}


def create_app(settings: Settings | None = None, runtime: Runtime | None = None) -> FastAPI:
    settings = settings or (runtime.settings if runtime else get_settings())
    api_key = ensure_api_key(settings)
    rt = runtime or build_runtime(settings)
    orch = Orchestrator(rt)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        await orch.startup()
        orch.start_workers()
        yield
        await orch.shutdown()

    async def require_auth(authorization: str | None = Header(default=None)) -> None:
        supplied = authorization[7:].strip() if authorization and authorization[:7].lower() == "bearer " else ""
        if not supplied or not hmac.compare_digest(supplied.encode(), api_key.encode()):
            raise HTTPException(401, "invalid or missing bearer token", headers={"WWW-Authenticate": "Bearer"})

    def operator(x_aegis_operator: str | None = Header(default=None)) -> str:
        return x_aegis_operator if x_aegis_operator and _OPERATOR_RE.match(x_aegis_operator) else "api"

    app = FastAPI(title="AegisGraph", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None, dependencies=[Depends(require_auth)])
    app.state.rt, app.state.orch = rt, orch

    @app.get("/api/health")
    async def health() -> dict:
        return {"ok": True, "sandbox": rt.runner.name, "workers": settings.worker_concurrency}

    # -- tasks ------------------------------------------------------------

    @app.post("/api/tasks", status_code=201)
    async def create_task(body: CreateTask) -> dict:
        task = await orch.create_task(body.objective, body.scope)
        return _row(task)

    @app.get("/api/tasks")
    async def list_tasks() -> list[dict]:
        async with rt.db.session() as s:
            return [_row(t) for t in (await s.execute(select(Task).order_by(Task.created_at.desc()).limit(200))).scalars()]

    @app.get("/api/tasks/{task_id}")
    async def get_task(task_id: str) -> dict:
        """Task + its full exploration DAG (goals → intents → executions → facts → findings)."""
        async with rt.db.session() as s:
            task = await s.get(Task, task_id)
            if task is None:
                raise HTTPException(404, "task not found")
            q = lambda m: select(m).where(m.task_id == task_id)  # noqa: E731
            return {
                "task": _row(task),
                "goals": [_row(x) for x in (await s.execute(q(Goal))).scalars()],
                "intents": [_row(x) for x in (await s.execute(q(Intent).order_by(Intent.created_at))).scalars()],
                "executions": [_row(x) for x in (await s.execute(q(ToolExecution))).scalars()],
                "facts": [_row(x) for x in (await s.execute(q(Fact).order_by(Fact.created_at))).scalars()],
                "findings": [_row(x) for x in (await s.execute(q(Finding))).scalars()],
            }

    @app.post("/api/tasks/{task_id}/scope/confirm")
    async def confirm(task_id: str, body: ConfirmScope, op: str = Depends(operator)) -> dict:
        try:
            return _row(await orch.confirm_scope(task_id, body.scope, op))
        except ValueError as e:
            raise HTTPException(409, str(e)) from None

    @app.get("/api/tasks/{task_id}/report")
    async def report(task_id: str, fmt: str = Query("json", pattern="^(json|md|sarif)$")):
        async with rt.db.session() as s:
            task = await s.get(Task, task_id)
        if task is None or not task.report:
            raise HTTPException(404, "report not available")
        name = {"json": "report.json", "md": "report.md", "sarif": "report.sarif"}[fmt]
        data = rt.evidence.get(task.report["sha256"][name])  # integrity-verified read
        media = {"json": "application/json", "md": "text/markdown", "sarif": "application/sarif+json"}[fmt]
        return PlainTextResponse(data.decode(), media_type=media, headers={"X-Content-SHA256": task.report["sha256"][name]})

    # -- approvals --------------------------------------------------------

    @app.get("/api/approvals")
    async def approvals() -> list[dict]:
        async with rt.db.session() as s:
            rows = (await s.execute(select(Intent).where(Intent.status == IntentStatus.AWAITING_APPROVAL).order_by(Intent.created_at))).scalars()
            return [_row(r) for r in rows]

    @app.post("/api/intents/{intent_id}/approve")
    async def approve(intent_id: str, body: Decision, op: str = Depends(operator)) -> dict:
        try:
            return _row(await orch.decide(intent_id, True, op, body.reason))
        except ApprovalError as e:
            raise HTTPException(409, str(e)) from None

    @app.post("/api/intents/{intent_id}/reject")
    async def reject(intent_id: str, body: Decision, op: str = Depends(operator)) -> dict:
        try:
            return _row(await orch.decide(intent_id, False, op, body.reason))
        except ApprovalError as e:
            raise HTTPException(409, str(e)) from None

    # -- kill-switch ------------------------------------------------------

    @app.post("/api/kill")
    async def kill(body: KillRequest, op: str = Depends(operator)) -> dict:
        return await orch.kill(body.task_id, body.reason, op)

    # -- audit & graph ----------------------------------------------------

    @app.get("/api/audit")
    async def audit_log(task_id: str | None = None, limit: int = Query(200, le=2000)) -> list[dict]:
        async with rt.db.session() as s:
            q = select(AuditLog).order_by(AuditLog.seq.desc()).limit(limit)
            if task_id:
                q = q.where(AuditLog.task_id == task_id)
            return [_row(r) for r in (await s.execute(q)).scalars()]

    @app.get("/api/audit/verify")
    async def audit_verify() -> dict:
        async with rt.db.session() as s:
            ok, bad, head = await verify_chain(s)
        return {"ok": ok, "first_bad_seq": bad, "head": head}

    @app.get("/api/assets")
    async def assets(limit: int = Query(500, le=5000)) -> dict:
        async with rt.db.session() as s:
            return {
                "assets": [_row(a) for a in (await s.execute(select(Asset).order_by(Asset.last_seen.desc()).limit(limit))).scalars()],
                "edges": [_row(e) for e in (await s.execute(select(AssetEdge).limit(limit * 2))).scalars()],
            }

    @app.get("/api/events")
    async def events(request: Request, task_id: str | None = None):
        async def stream():
            yield ": connected\n\n"
            async for evt in rt.events.subscribe(task_id):
                if await request.is_disconnected():
                    break
                yield rt.events.sse(evt)

        return StreamingResponse(stream(), media_type="text/event-stream", headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"})

    return app


def run() -> None:  # pragma: no cover
    import uvicorn

    settings = get_settings()
    uvicorn.run(create_app(settings), host=settings.bind_host, port=settings.port, log_level="info")


if __name__ == "__main__":  # pragma: no cover
    run()
