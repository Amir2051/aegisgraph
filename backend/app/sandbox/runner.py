"""Ephemeral sandbox executors.

``DockerSandboxRunner`` (production): one throwaway container per tool call.
    * rootless-friendly: runs as nobody (65534), ``cap_drop=ALL``,
      ``no-new-privileges``, read-only rootfs, tmpfs /tmp (noexec), pids/mem/cpu caps
    * attached only to the ``internal`` sandbox network → the egress gateway
      is the sole reachable host; no default route to the internet or host
    * request delivered on stdin (no host bind mounts), result read from stdout
    * hard wall-clock timeout → ``kill``; container always removed
    * labelled ``aegis.task=<id>`` so the kill-switch can find and kill it
      without consulting the orchestrator's in-memory state

``InProcessRunner`` (tests/dev only, refused unless explicitly acknowledged
in config): runs the tool coroutine in-process but routes all I/O through the
*same* EgressGateway policy code, so scope enforcement is identical.
"""

from __future__ import annotations

import abc
import asyncio
import base64
import json
import logging
from typing import Any

from app.config import SandboxConfig
from app.sandbox.proxy import DnsRequest, EgressDenied, EgressGateway, FetchRequest
from app.tools.registry import FetchResponse, ToolContext, ToolResult, ToolSpec

log = logging.getLogger("aegis.sandbox")
LABEL_TASK = "aegis.task"
LABEL_EXEC = "aegis.execution"


class SandboxError(RuntimeError):
    pass


class SandboxRunner(abc.ABC):
    name: str

    @abc.abstractmethod
    async def run(
        self,
        spec: ToolSpec,
        params: dict[str, Any],
        *,
        token: str,
        task_id: str,
        execution_id: str,
        inputs: dict[str, bytes] | None = None,
    ) -> ToolResult: ...

    @abc.abstractmethod
    async def kill_task(self, task_id: str | None) -> int:
        """Kill every live sandbox for ``task_id`` (or all if None). Returns count."""


# ───────────────────────────── in-process ─────────────────────────────


class InProcessContext(ToolContext):
    def __init__(self, gateway: EgressGateway, token: str, inputs: dict[str, bytes] | None = None):
        self._gw, self._token = gateway, token
        self.inputs = inputs or {}
        self._flows: list[str] = []

    @property
    def flows(self) -> list[str]:
        return list(self._flows)

    async def fetch(self, method, url, *, headers=None, body=b"", subject=None) -> FetchResponse:
        r = await self._gw.fetch(
            self._token,
            FetchRequest(method=method, url=url, headers=headers or {}, body_b64=base64.b64encode(body).decode(), subject=subject),
        )
        self._flows.append(r.flow_sha256)
        return FetchResponse(status=r.status, headers=r.headers, body=base64.b64decode(r.body_b64), url=r.url, flow_sha256=r.flow_sha256)

    async def dns(self, name: str, rtype: str) -> list[str]:
        r = await self._gw.dns(self._token, DnsRequest(name=name, rtype=rtype))
        self._flows.append(r.flow_sha256)
        return r.answers


class InProcessRunner(SandboxRunner):
    name = "inprocess"

    def __init__(self, gateway: EgressGateway, timeout_s: float = 60):
        self.gateway, self.timeout_s = gateway, timeout_s
        self._live: dict[str, dict[str, asyncio.Task]] = {}

    async def run(self, spec, params, *, token, task_id, execution_id, inputs=None) -> ToolResult:
        if spec.run is None:
            return ToolResult(ok=False, error=f"{spec.kind} tool {spec.name} requires the docker sandbox")
        ctx = InProcessContext(self.gateway, token, inputs)
        model = spec.validate_params(params)
        task = asyncio.create_task(spec.run(model, ctx))
        self._live.setdefault(task_id, {})[execution_id] = task
        try:
            return await asyncio.wait_for(task, self.timeout_s)
        except EgressDenied as e:
            return ToolResult(ok=False, error=f"egress denied: {e.reason}", egress_flows=ctx.flows)
        except TimeoutError:
            return ToolResult(ok=False, error=f"tool timed out after {self.timeout_s}s", egress_flows=ctx.flows)
        except asyncio.CancelledError:
            if task.cancelled():
                return ToolResult(ok=False, error="killed", egress_flows=ctx.flows)
            raise
        except Exception as e:  # tool bug → FAILED intent, never crashes the worker
            return ToolResult(ok=False, error=f"{type(e).__name__}: {e}", egress_flows=ctx.flows)
        finally:
            self._live.get(task_id, {}).pop(execution_id, None)

    async def kill_task(self, task_id: str | None) -> int:
        n = 0
        for tid, tasks in list(self._live.items()):
            if task_id is None or tid == task_id:
                for t in tasks.values():
                    t.cancel()
                    n += 1
        return n


# ──────────────────────────────── docker ──────────────────────────────


class DockerSandboxRunner(SandboxRunner):
    name = "docker"

    def __init__(self, cfg: SandboxConfig):
        import docker  # imported lazily: tests don't need a daemon

        self.cfg = cfg
        self.client = docker.from_env()

    def _container_kwargs(self, task_id: str, execution_id: str, token: str) -> dict[str, Any]:
        c = self.cfg
        kw: dict[str, Any] = dict(
            image=c.image,
            command=["python", "-I", "-m", "app.sandbox.entry"],
            stdin_open=True,
            detach=True,
            network=c.network,
            user=c.user,
            read_only=True,
            cap_drop=["ALL"],
            security_opt=["no-new-privileges:true"],
            pids_limit=c.pids_limit,
            mem_limit=c.memory_limit,
            memswap_limit=c.memory_limit,
            nano_cpus=int(c.cpu_limit * 1e9),
            tmpfs={"/tmp": "rw,noexec,nosuid,size=64m"},
            environment={
                "AEGIS_GATEWAY_URL": c.gateway_url,
                "AEGIS_EGRESS_TOKEN": token,
                "PYTHONDONTWRITEBYTECODE": "1",
                "NO_PROXY": "",
            },
            labels={LABEL_TASK: task_id, LABEL_EXEC: execution_id, "aegis.managed": "1"},
            # Docker >= 25 does not forward DNS out of `internal` networks, so the
            # embedded resolver only answers for peers (i.e. the gateway name).
            ipc_mode="none",
        )
        if c.runtime:
            kw["runtime"] = c.runtime
        return kw

    def _run_sync(self, spec: ToolSpec, params: dict, token: str, task_id: str, execution_id: str, inputs: dict[str, bytes]) -> ToolResult:
        request = json.dumps(
            {
                "tool": spec.name,
                "kind": spec.kind,
                "mcp_server": spec.mcp_server,
                "params": params,
                "inputs": {k: base64.b64encode(v).decode() for k, v in inputs.items()},
            }
        ).encode()
        container = self.client.containers.create(**self._container_kwargs(task_id, execution_id, token))
        try:
            sock = container.attach_socket(params={"stdin": 1, "stream": 1})
            container.start()
            raw_sock = getattr(sock, "_sock", sock)
            raw_sock.sendall(request)
            raw_sock.shutdown(1)  # SHUT_WR → EOF on the tool's stdin
            sock.close()
            try:
                status = container.wait(timeout=self.cfg.timeout_s)
            except Exception:
                container.kill()
                return ToolResult(ok=False, error=f"sandbox timed out after {self.cfg.timeout_s}s")
            out = container.logs(stdout=True, stderr=False).decode(errors="replace").strip().splitlines()
            if status.get("StatusCode") != 0 or not out:
                err = container.logs(stdout=False, stderr=True).decode(errors="replace")[-2000:]
                return ToolResult(ok=False, error=f"sandbox exit {status.get('StatusCode')}: {err}")
            return ToolResult.model_validate_json(out[-1])
        finally:
            try:
                container.remove(force=True)
            except Exception:  # pragma: no cover
                log.warning("failed to remove sandbox container %s", container.id)

    async def run(self, spec, params, *, token, task_id, execution_id, inputs=None) -> ToolResult:
        spec.validate_params(params)  # fail fast on the host
        return await asyncio.to_thread(self._run_sync, spec, params, token, task_id, execution_id, inputs or {})

    def _kill_sync(self, task_id: str | None) -> int:
        filters = {"label": [f"{LABEL_TASK}={task_id}"] if task_id else ["aegis.managed=1"]}
        n = 0
        for c in self.client.containers.list(filters=filters):
            try:
                c.kill()
                c.remove(force=True)
                n += 1
            except Exception:  # pragma: no cover
                log.exception("kill failed for %s", c.id)
        return n

    async def kill_task(self, task_id: str | None) -> int:
        return await asyncio.to_thread(self._kill_sync, task_id)


def build_runner(cfg: SandboxConfig, gateway: EgressGateway | None) -> SandboxRunner:
    if cfg.mode == "docker":
        return DockerSandboxRunner(cfg)
    if gateway is None:
        raise SandboxError("inprocess sandbox needs an EgressGateway")
    return InProcessRunner(gateway, timeout_s=cfg.timeout_s)
