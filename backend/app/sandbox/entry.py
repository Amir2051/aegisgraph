"""Sandbox container entrypoint: ``python -I -m app.sandbox.entry``.

Reads one JSON request on stdin, runs exactly one tool, prints one JSON
ToolResult line on stdout and exits. The container has no DNS and no route
except to the egress gateway; the only credential is a short-lived,
per-execution token the orchestrator can revoke at any moment.
"""

from __future__ import annotations

import asyncio
import base64
import json
import os
import sys

import httpx

from app.tools.registry import FetchResponse, ToolContext, ToolResult, build_default_registry


class GatewayClientContext(ToolContext):
    def __init__(self, gateway_url: str, token: str, inputs: dict[str, bytes]):
        self.inputs = inputs
        self._flows: list[str] = []
        self._client = httpx.AsyncClient(
            base_url=gateway_url, headers={"authorization": f"Bearer {token}"}, timeout=60, trust_env=False
        )

    @property
    def flows(self) -> list[str]:
        return list(self._flows)

    async def _post(self, path: str, payload: dict) -> dict:
        r = await self._client.post(path, json=payload)
        if r.status_code != 200:
            detail = r.json().get("detail", r.text) if r.headers.get("content-type", "").startswith("application/json") else r.text
            raise PermissionError(f"egress denied ({r.status_code}): {detail}")
        return r.json()

    async def fetch(self, method, url, *, headers=None, body=b"", subject=None) -> FetchResponse:
        d = await self._post(
            "/v1/fetch",
            {"method": method, "url": url, "headers": headers or {}, "body_b64": base64.b64encode(body).decode(), "subject": subject},
        )
        self._flows.append(d["flow_sha256"])
        return FetchResponse(status=d["status"], headers=d["headers"], body=base64.b64decode(d["body_b64"]), url=d["url"], flow_sha256=d["flow_sha256"])

    async def dns(self, name: str, rtype: str) -> list[str]:
        d = await self._post("/v1/dns", {"name": name, "rtype": rtype})
        self._flows.append(d["flow_sha256"])
        return d["answers"]


async def _run_mcp(server_cmd: list[str], tool: str, params: dict) -> ToolResult:
    """Spawn the MCP server *inside this container* over stdio and call one tool."""
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client

    sp = StdioServerParameters(command=server_cmd[0], args=server_cmd[1:], env={k: v for k, v in os.environ.items() if k.startswith(("AEGIS_", "PATH", "HOME"))})
    async with stdio_client(sp) as (read, write), ClientSession(read, write) as session:
        await session.initialize()
        result = await session.call_tool(tool, params)
    texts = [c.text for c in result.content if getattr(c, "type", "") == "text"]
    raw = json.dumps({"content": texts, "is_error": result.isError}).encode()
    return ToolResult(ok=not result.isError, raw=raw, extraction_text="\n".join(texts) or None)


async def main() -> int:
    req = json.loads(sys.stdin.buffer.read())
    inputs = {k: base64.b64decode(v) for k, v in req.get("inputs", {}).items()}
    ctx = GatewayClientContext(os.environ["AEGIS_GATEWAY_URL"], os.environ["AEGIS_EGRESS_TOKEN"], inputs)
    try:
        if req.get("kind") == "mcp":
            cmd = json.loads(os.environ.get("AEGIS_MCP_SERVERS", "{}")).get(req["mcp_server"])
            if not cmd:
                raise RuntimeError(f"MCP server {req['mcp_server']!r} not installed in this image")
            result = await _run_mcp(cmd, req["tool"].split(".", 2)[2], req["params"])
        else:
            spec = build_default_registry().get(req["tool"])
            assert spec.run is not None
            result = await spec.run(spec.validate_params(req["params"]), ctx)
    except Exception as e:
        result = ToolResult(ok=False, error=f"{type(e).__name__}: {e}", egress_flows=ctx.flows)
    sys.stdout.write(result.model_dump_json() + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
