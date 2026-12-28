"""The sandbox wire protocol, minus Docker: a real gateway HTTP server on
loopback and the real container entrypoint (``python -I -m app.sandbox.entry``)
as a subprocess, fed via stdin exactly as DockerSandboxRunner does."""

from __future__ import annotations

import asyncio
import json
import socket
import sys
from pathlib import Path

import uvicorn

from app.sandbox.proxy import create_gateway_app, issue_credential
from app.tools.registry import ToolResult
from tests.conftest import make_running_task

ROOT = str(Path(__file__).resolve().parents[1])


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


async def _run_entry(port: int, token: str, request: dict) -> ToolResult:
    proc = await asyncio.create_subprocess_exec(
        # -I like the container; the image exposes `app` via site-packages, emulated here.
        sys.executable, "-I", "-c", f"import sys, runpy; sys.path.insert(0, {ROOT!r}); runpy.run_module('app.sandbox.entry', run_name='__main__')",
        stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
        env={"AEGIS_GATEWAY_URL": f"http://127.0.0.1:{port}", "AEGIS_EGRESS_TOKEN": token},
    )
    out, err = await asyncio.wait_for(proc.communicate(json.dumps(request).encode()), 30)
    assert proc.returncode == 0, err.decode()
    return ToolResult.model_validate_json(out.decode().strip().splitlines()[-1])


async def test_entrypoint_through_real_gateway_http(rt, internet):
    port = _free_port()
    server = uvicorn.Server(uvicorn.Config(create_gateway_app(rt.gateway), host="127.0.0.1", port=port, log_level="error"))
    serve = asyncio.create_task(server.serve())
    while not server.started:
        await asyncio.sleep(0.02)
    try:
        task = await make_running_task(rt)
        async with rt.db.session() as s:
            tok = await issue_credential(s, task_id=task.id, intent_id="i", execution_id="e", ttl_s=60)

        ok = await _run_entry(port, tok, {"tool": "dns_lookup", "kind": "builtin", "params": {"domain": "example.com"}, "inputs": {}})
        assert ok.ok, ok.error
        assert any(f.predicate == "dmarc_present" and f.object == "false" for f in ok.facts)
        assert ok.egress_flows and all(rt.evidence.exists(h) for h in ok.egress_flows)

        denied = await _run_entry(port, tok, {"tool": "dns_lookup", "kind": "builtin", "params": {"domain": "evil.com"}, "inputs": {}})
        assert not denied.ok and "403" in denied.error
        assert "evil.com" not in str([r.url for r in internet.requests])

        bad = await _run_entry(port, "egt_forged", {"tool": "rdap_lookup", "kind": "builtin", "params": {"query": "example.com"}, "inputs": {}})
        assert not bad.ok and "401" in bad.error
    finally:
        server.should_exit = True
        await serve
