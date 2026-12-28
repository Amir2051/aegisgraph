"""API surface: bearer auth on every route, loopback binding, approvals and kill-switch over HTTP."""

from __future__ import annotations

import os

import httpx
import pytest
from pydantic import ValidationError

from app.agents.base import MockLLMProvider
from app.config import Tier, ensure_api_key, load_settings
from app.main import create_app
from app.orchestrator import build_runtime
from tests.conftest import SCOPE, make_settings


@pytest.fixture
async def api(tmp_path, internet):
    heavy = MockLLMProvider(
        {
            "intake": lambda m: {"summary": "s", "proposed_scope": SCOPE.model_dump(mode="json"), "goals": ["g"]},
            "planner": lambda m: {"intents": [{"tool": "http_inspect", "params": {"url": "https://www.example.com/"}}]},
            "synthesizer": lambda m: {"summary": "done"},
        }
    )
    settings = make_settings(tmp_path)
    rt = build_runtime(settings, providers={Tier.HEAVY: heavy, Tier.FAST: heavy}, gateway_transport=httpx.MockTransport(internet.handler), gateway_resolver=internet.resolve)
    app = create_app(settings, rt)
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            yield client, app
    await rt.db.dispose()


AUTH = {"Authorization": "Bearer test-key"}


@pytest.mark.parametrize(
    "method,path",
    [
        ("GET", "/api/health"),
        ("GET", "/api/tasks"),
        ("POST", "/api/tasks"),
        ("GET", "/api/approvals"),
        ("POST", "/api/kill"),
        ("GET", "/api/audit"),
        ("GET", "/api/events"),
        ("GET", "/api/assets"),
        ("POST", "/api/intents/x/approve"),
        ("GET", "/docs"),
        ("GET", "/openapi.json"),
    ],
)
async def test_every_route_requires_bearer(api, method, path):
    client, _ = api
    for headers in ({}, {"Authorization": "Bearer wrong"}, {"Authorization": "Basic dGVzdC1rZXk="}, {"Authorization": "test-key"}):
        r = await client.request(method, path, headers=headers)
        assert r.status_code in (401, 404), (path, headers, r.status_code)
        if path not in ("/docs", "/openapi.json"):
            assert r.status_code == 401


async def test_docs_disabled_even_with_auth(api):
    client, _ = api
    assert (await client.get("/openapi.json", headers=AUTH)).status_code == 404


async def test_task_approval_and_kill_flow(api, internet):
    client, app = api
    r = await client.post("/api/tasks", json={"objective": "inspect example.com", "scope": SCOPE.model_dump(mode="json")}, headers=AUTH)
    assert r.status_code == 201
    task_id = r.json()["id"]

    import asyncio

    for _ in range(100):
        approvals = (await client.get("/api/approvals", headers=AUTH)).json()
        if approvals:
            break
        await asyncio.sleep(0.05)
    assert approvals and approvals[0]["tool"] == "http_inspect"
    assert internet.requests == []  # paused

    r = await client.post(f"/api/intents/{approvals[0]['id']}/approve", json={"reason": "ok"}, headers={**AUTH, "X-Aegis-Operator": "alice"})
    assert r.status_code == 200 and r.json()["status"] == "PENDING"
    r = await client.post(f"/api/intents/{approvals[0]['id']}/approve", json={}, headers=AUTH)
    assert r.status_code == 409  # cannot decide twice

    r = await client.post("/api/kill", json={"task_id": task_id, "reason": "test"}, headers=AUTH)
    assert r.status_code == 200 and r.json()["tasks"] == [task_id]
    detail = (await client.get(f"/api/tasks/{task_id}", headers=AUTH)).json()
    assert detail["task"]["status"] == "KILLED"

    audit = (await client.get("/api/audit", params={"task_id": task_id}, headers=AUTH)).json()
    events = {a["event"] for a in audit}
    assert {"task.created", "intent.approved", "killswitch.engaged"} <= events
    assert any(a["agent_id"] == "operator:alice" for a in audit)
    v = (await client.get("/api/audit/verify", headers=AUTH)).json()
    assert v["ok"] is True


async def _asgi_stream(app, path: str, headers: dict[str, str], until: bytes, timeout: float = 5.0) -> tuple[int, bytes]:
    """Drive a streaming ASGI response directly (httpx's ASGITransport buffers
    whole bodies, so it can't observe an endless SSE stream)."""
    import asyncio

    sent: asyncio.Queue = asyncio.Queue()
    disconnect = asyncio.Event()
    first = True

    async def receive():
        nonlocal first
        if first:
            first = False
            return {"type": "http.request", "body": b"", "more_body": False}
        await disconnect.wait()
        return {"type": "http.disconnect"}

    async def send(msg):
        await sent.put(msg)

    scope = {
        "type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": "GET", "scheme": "http",
        "path": path, "raw_path": path.encode(), "query_string": b"", "root_path": "",
        "headers": [(k.lower().encode(), v.encode()) for k, v in headers.items()],
        "client": ("127.0.0.1", 1), "server": ("test", 80),
    }
    task = asyncio.create_task(app(scope, receive, send))
    status, body = 0, b""
    try:
        async with asyncio.timeout(timeout):
            while True:
                msg = await sent.get()
                if msg["type"] == "http.response.start":
                    status = msg["status"]
                elif msg["type"] == "http.response.body":
                    body += msg.get("body", b"")
                    if until in body or not msg.get("more_body", False):
                        break
    finally:
        disconnect.set()
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
    return status, body


async def test_sse_stream_requires_auth_and_streams(api):
    import asyncio

    _, app = api
    status, _ = await _asgi_stream(app, "/api/events", {}, b"data:")
    assert status == 401

    async def publish_soon():
        await asyncio.sleep(0.1)
        app.state.rt.events.publish("ping", None, n=1)

    pub = asyncio.create_task(publish_soon())
    status, body = await _asgi_stream(app, "/api/events", AUTH, b"data:")
    await pub
    assert status == 200
    assert b"event: ping" in body and b'"n": 1' in body


def test_refuses_non_loopback_bind(tmp_path):
    with pytest.raises(ValidationError, match="not loopback"):
        load_settings(data_dir=tmp_path, bind_host="0.0.0.0")
    assert load_settings(data_dir=tmp_path, bind_host="0.0.0.0", allow_remote_bind=True).bind_host == "0.0.0.0"
    assert load_settings(data_dir=tmp_path).bind_host == "127.0.0.1"


def test_inprocess_sandbox_requires_acknowledgement(tmp_path, monkeypatch):
    monkeypatch.delenv("AEGIS_ALLOW_UNSAFE_INPROCESS", raising=False)
    with pytest.raises(ValidationError, match="inprocess"):
        load_settings(data_dir=tmp_path, sandbox={"mode": "inprocess"})
    assert load_settings(data_dir=tmp_path).sandbox.mode == "docker"  # production default


def test_api_key_generated_with_private_permissions(tmp_path):
    s = load_settings(data_dir=tmp_path)
    key = ensure_api_key(s)
    assert len(key) >= 40
    mode = os.stat(tmp_path / "api_key").st_mode & 0o777
    assert mode == 0o600
    assert ensure_api_key(load_settings(data_dir=tmp_path)) == key  # stable across restarts
