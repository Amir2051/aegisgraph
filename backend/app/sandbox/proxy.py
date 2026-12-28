"""Recording & Policy Egress Gateway + SHA-256 evidence store.

Sandboxed workers sit on an ``internal: true`` Docker network whose only
reachable peer is this gateway. Instead of a CONNECT proxy (which would see
only ciphertext unless we installed a MITM CA in every worker), the sandbox
asks the gateway to perform the request (``POST /v1/fetch``). Because the
gateway itself makes the upstream TLS connection, it:

* checks the URL against the task's ScopePolicy (deterministic, non-LLM),
* resolves the hostname and checks *every* resolved IP (DNS-rebinding /
  SSRF guard), then **pins** the TCP connection to a vetted IP while still
  sending the real SNI/Host (``_PinnedBackend``),
* enforces per-target rate limits,
* records the full plaintext request/response as content-addressed evidence
  (SHA-256) and writes a hash-chained AuditLog entry per flow,
* authenticates every call with a short-lived per-execution token that the
  kill-switch revokes instantly (no LLM or worker cooperation required).

Run standalone (inside its container): ``python -m app.sandbox.proxy``.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
import secrets
import socket
import tempfile
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpcore
import httpx
from pydantic import BaseModel, Field
from sqlalchemy import update
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import GatewayConfig
from app.db.audit import audit
from app.db.models import EgressCredential, Task, TaskStatus, new_id, utcnow
from app.db.session import Database
from app.policy.scope_gate import Decision, ScopeGate, ScopePolicy, parse_target

DEFAULT_INFRASTRUCTURE_HOSTS = ("cloudflare-dns.com", "dns.google", "rdap.org")

# ───────────────────────────── evidence ───────────────────────────────


class EvidenceStore:
    """Content-addressed, write-once artifact store: ``<root>/sha256/ab/abcdef…``."""

    def __init__(self, root: Path):
        self.root = Path(root)
        (self.root / "sha256").mkdir(parents=True, exist_ok=True)

    def path_for(self, digest: str) -> Path:
        if len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
            raise ValueError("invalid sha256 digest")
        return self.root / "sha256" / digest[:2] / digest

    def put(self, data: bytes) -> str:
        digest = hashlib.sha256(data).hexdigest()
        path = self.path_for(digest)
        if not path.exists():
            path.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp = tempfile.mkstemp(dir=path.parent)
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
            os.chmod(tmp, 0o444)
            os.replace(tmp, path)  # atomic
        return digest

    def put_json(self, obj: Any) -> str:
        return self.put(json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str).encode())

    def get(self, digest: str) -> bytes:
        """Read and *re-verify* integrity; raises if the file was altered on disk."""
        data = self.path_for(digest).read_bytes()
        if hashlib.sha256(data).hexdigest() != digest:
            raise IntegrityError(f"artifact {digest} failed SHA-256 verification")
        return data

    def exists(self, digest: str) -> bool:
        try:
            return self.path_for(digest).exists()
        except ValueError:
            return False


class IntegrityError(RuntimeError):
    pass


# ──────────────────────────── credentials ─────────────────────────────


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


async def issue_credential(session: AsyncSession, *, task_id: str, intent_id: str, execution_id: str, ttl_s: int) -> str:
    token = "egt_" + secrets.token_urlsafe(32)
    session.add(
        EgressCredential(
            token_sha256=_token_hash(token),
            task_id=task_id,
            intent_id=intent_id,
            execution_id=execution_id,
            expires_at=utcnow() + timedelta(seconds=ttl_s),
        )
    )
    await session.flush()
    return token


async def revoke_credentials(session: AsyncSession, *, task_id: str | None = None, execution_id: str | None = None) -> int:
    stmt = update(EgressCredential).where(EgressCredential.revoked.is_(False))
    if task_id:
        stmt = stmt.where(EgressCredential.task_id == task_id)
    if execution_id:
        stmt = stmt.where(EgressCredential.execution_id == execution_id)
    res = await session.execute(stmt.values(revoked=True))
    return res.rowcount or 0


# ───────────────────────────── gateway ────────────────────────────────


class EgressDenied(Exception):
    def __init__(self, reason: str, status: int = 403):
        super().__init__(reason)
        self.reason, self.status = reason, status


class FetchRequest(BaseModel):
    method: str = "GET"
    url: str
    headers: dict[str, str] = Field(default_factory=dict)
    body_b64: str = ""
    subject: str | None = None


class FetchResult(BaseModel):
    status: int
    headers: dict[str, str]
    body_b64: str
    url: str
    flow_sha256: str


class DnsRequest(BaseModel):
    name: str
    rtype: str = "A"


class DnsResult(BaseModel):
    name: str
    rtype: str
    answers: list[str]
    flow_sha256: str


@dataclass
class _CredContext:
    task_id: str
    execution_id: str
    gate: ScopeGate


Resolver = Callable[[str], Awaitable[list[str]]]
_HOP_HEADERS = {"connection", "proxy-authorization", "proxy-connection", "keep-alive", "te", "trailer", "transfer-encoding", "upgrade", "host"}
_RTYPES = {"A": 1, "NS": 2, "CNAME": 5, "MX": 15, "TXT": 16, "AAAA": 28}


async def system_resolver(host: str) -> list[str]:
    infos = await asyncio.get_running_loop().getaddrinfo(host, None, type=socket.SOCK_STREAM)
    return sorted({i[4][0] for i in infos})


class _PinnedBackend(httpcore.AsyncNetworkBackend):
    """TCP connects only to pre-vetted IPs. TLS SNI/Host still use the real name
    (httpcore takes server_hostname from the request origin), so certificate
    validation is unaffected, but a second DNS answer can't redirect the socket."""

    def __init__(self, pins: dict[str, list[str]]):
        self._inner = httpcore.AnyIOBackend()
        self._pins = pins

    async def connect_tcp(self, host, port, timeout=None, local_address=None, socket_options=None):
        ips = self._pins.get(host.lower().rstrip("."))
        if not ips:
            raise httpcore.ConnectError(f"egress to unvetted host {host!r} refused")
        return await self._inner.connect_tcp(ips[0], port, timeout=timeout, local_address=local_address, socket_options=socket_options)

    async def connect_unix_socket(self, path, timeout=None, socket_options=None):  # pragma: no cover
        raise httpcore.ConnectError("unix sockets refused")

    async def sleep(self, seconds: float) -> None:  # pragma: no cover
        await self._inner.sleep(seconds)


def pinned_transport(pins: dict[str, list[str]], verify: bool = True) -> httpx.AsyncHTTPTransport:
    t = httpx.AsyncHTTPTransport(verify=verify, trust_env=False)
    ssl_ctx = t._pool._ssl_context  # reuse httpx's verified context
    t._pool = httpcore.AsyncConnectionPool(ssl_context=ssl_ctx, network_backend=_PinnedBackend(pins), max_connections=4)
    return t


def _scope_name(name: str) -> str:
    """`_dmarc.example.com` / `_domainkey…` are records *of* example.com."""
    labels = name.strip().rstrip(".").split(".")
    while labels and labels[0].startswith("_"):
        labels.pop(0)
    return ".".join(labels)


class EgressGateway:
    def __init__(
        self,
        db: Database,
        evidence: EvidenceStore,
        cfg: GatewayConfig | None = None,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
        resolver: Resolver | None = None,
        infrastructure_hosts: tuple[str, ...] = DEFAULT_INFRASTRUCTURE_HOSTS,
    ):
        self.db = db
        self.evidence = evidence
        self.cfg = cfg or GatewayConfig()
        # A test may inject a mock transport; production builds a pinned one per request.
        self._transport = transport
        self._resolver = resolver or system_resolver
        self.infrastructure_hosts = tuple(infrastructure_hosts) + (urlsplit(self.cfg.doh_url).hostname or "",)
        self._gates: dict[str, tuple[str, ScopeGate]] = {}

    # -- auth ---------------------------------------------------------------

    def _gate_for(self, task_id: str, policy: dict) -> ScopeGate:
        key = hashlib.sha256(json.dumps(policy, sort_keys=True).encode()).hexdigest()
        cached = self._gates.get(task_id)
        if cached and cached[0] == key:
            return cached[1]  # keep rate-limiter state
        gate = ScopeGate(ScopePolicy.model_validate(policy), tuple(h for h in self.infrastructure_hosts if h))
        self._gates[task_id] = (key, gate)
        return gate

    async def authorize(self, token: str | None) -> _CredContext:
        if not token:
            raise EgressDenied("missing egress token", 401)
        async with self.db.session() as s:
            cred = await s.get(EgressCredential, _token_hash(token))
            if cred is None or cred.revoked or cred.expires_at < utcnow():
                raise EgressDenied("egress token invalid, expired or revoked", 401)
            task = await s.get(Task, cred.task_id)
            if task is None or task.status != TaskStatus.RUNNING:
                raise EgressDenied(f"task not running ({task.status if task else 'missing'})", 401)
            return _CredContext(task.id, cred.execution_id, self._gate_for(task.id, task.scope_policy))

    async def _deny(self, ctx: _CredContext, kind: str, what: str, d: Decision | str, status: int = 403) -> None:
        reason = d if isinstance(d, str) else d.reason
        async with self.db.session() as s:
            await audit(s, agent_id="gateway", event="egress.blocked", task_id=ctx.task_id, details={"kind": kind, "target": what, "reason": reason, "execution_id": ctx.execution_id})
        raise EgressDenied(reason, status)

    async def _record(self, ctx: _CredContext, flow: dict) -> str:
        flow.update({"flow_id": new_id("flw"), "task_id": ctx.task_id, "execution_id": ctx.execution_id, "ts": utcnow().isoformat()})
        digest = self.evidence.put_json(flow)
        async with self.db.session() as s:
            await audit(
                s,
                agent_id="gateway",
                event="egress.flow",
                task_id=ctx.task_id,
                artifact_sha256=digest,
                details={"kind": flow["kind"], "target": flow.get("request", {}).get("url") or flow.get("name"), "execution_id": ctx.execution_id},
            )
        return digest

    def _client(self, pins: dict[str, list[str]]) -> httpx.AsyncClient:
        transport = self._transport or pinned_transport(pins, verify=self.cfg.verify_tls)
        return httpx.AsyncClient(transport=transport, follow_redirects=False, timeout=self.cfg.upstream_timeout_s, trust_env=False)

    async def _vet_host(self, ctx: _CredContext, url: str) -> dict[str, list[str]]:
        t = parse_target(url)
        assert t.host is not None
        if t.ip is not None:
            return {t.host: [t.host]}
        try:
            ips = await self._resolver(t.host)
        except OSError as e:
            await self._deny(ctx, "resolve", t.host, f"resolution failed: {e}", 502)
        if not ips:
            await self._deny(ctx, "resolve", t.host, "no addresses", 502)
        for ip in ips:
            d = ctx.gate.check_resolved_ip(t.host, ip)
            if not d.allowed:
                await self._deny(ctx, "resolved_ip", f"{t.host}->{ip}", d)
        return {t.host: ips}

    async def _read_capped(self, resp: httpx.Response) -> bytes:
        if hasattr(resp, "_content"):  # already buffered (e.g. mock/in-memory transports)
            return resp.content[: self.cfg.max_response_bytes]
        buf = bytearray()
        async for chunk in resp.aiter_raw():
            buf.extend(chunk)
            if len(buf) > self.cfg.max_response_bytes:
                break
        return bytes(buf[: self.cfg.max_response_bytes])

    # -- operations -------------------------------------------------------

    async def fetch(self, token: str | None, req: FetchRequest) -> FetchResult:
        ctx = await self.authorize(token)
        d = ctx.gate.check_egress(req.url, req.subject)
        if not d.allowed:
            await self._deny(ctx, "fetch", req.url, d)
        rate = ctx.gate.check_rate(req.subject or req.url)
        if not rate.allowed:
            await self._deny(ctx, "fetch", req.url, rate, 429)
        pins = await self._vet_host(ctx, req.url)

        method = req.method.upper()
        body = base64.b64decode(req.body_b64) if req.body_b64 else b""
        headers = {k: v for k, v in req.headers.items() if k.lower() not in _HOP_HEADERS}
        async with self._client(pins) as client:
            async with client.stream(method, req.url, headers=headers, content=body or None) as resp:
                resp_body = await self._read_capped(resp)
                status, resp_headers = resp.status_code, dict(resp.headers)

        flow = {
            "kind": "http",
            "request": {"method": method, "url": req.url, "headers": headers, "body_sha256": self.evidence.put(body), "subject": req.subject, "pinned_ips": pins},
            "response": {"status": status, "headers": resp_headers, "body_sha256": self.evidence.put(resp_body), "body_len": len(resp_body)},
        }
        digest = await self._record(ctx, flow)
        return FetchResult(status=status, headers=resp_headers, body_b64=base64.b64encode(resp_body).decode(), url=req.url, flow_sha256=digest)

    async def dns(self, token: str | None, req: DnsRequest) -> DnsResult:
        ctx = await self.authorize(token)
        rtype = req.rtype.upper()
        if rtype not in _RTYPES:
            await self._deny(ctx, "dns", req.name, f"record type {rtype} not permitted")
        scope_name = _scope_name(req.name)
        d = ctx.gate.check_target(scope_name)
        if not d.allowed:
            await self._deny(ctx, "dns", req.name, d)
        rate = ctx.gate.check_rate(scope_name)
        if not rate.allowed:
            await self._deny(ctx, "dns", req.name, rate, 429)

        doh_host = urlsplit(self.cfg.doh_url).hostname or ""
        pins = {} if self._transport else {doh_host: await self._resolver(doh_host)}
        async with self._client(pins) as client:
            resp = await client.get(self.cfg.doh_url, params={"name": req.name, "type": rtype}, headers={"accept": "application/dns-json"})
        if resp.status_code != 200:
            await self._deny(ctx, "dns", req.name, f"resolver HTTP {resp.status_code}", 502)
        doc = resp.json()
        answers = [a["data"] for a in doc.get("Answer", []) if a.get("type") == _RTYPES[rtype]]
        flow = {"kind": "dns", "name": req.name, "rtype": rtype, "resolver": self.cfg.doh_url, "response_sha256": self.evidence.put(resp.content), "answers": answers}
        digest = await self._record(ctx, flow)
        return DnsResult(name=req.name, rtype=rtype, answers=answers, flow_sha256=digest)


# ─────────────────────────── HTTP surface ─────────────────────────────


def create_gateway_app(gateway: EgressGateway):
    from fastapi import FastAPI, Header, HTTPException

    app = FastAPI(title="AegisGraph Egress Gateway", docs_url=None, redoc_url=None, openapi_url=None)

    def _token(authorization: str | None) -> str | None:
        if authorization and authorization.lower().startswith("bearer "):
            return authorization[7:].strip()
        return None

    @app.get("/healthz")
    async def healthz() -> dict:
        return {"ok": True}

    @app.post("/v1/fetch", response_model=FetchResult)
    async def fetch(req: FetchRequest, authorization: str | None = Header(default=None)):
        try:
            return await gateway.fetch(_token(authorization), req)
        except EgressDenied as e:
            raise HTTPException(e.status, e.reason) from None

    @app.post("/v1/dns", response_model=DnsResult)
    async def dns(req: DnsRequest, authorization: str | None = Header(default=None)):
        try:
            return await gateway.dns(_token(authorization), req)
        except EgressDenied as e:
            raise HTTPException(e.status, e.reason) from None

    return app


def main() -> None:  # pragma: no cover - container entrypoint
    import uvicorn

    from app.config import get_settings

    settings = get_settings()
    db = Database(settings.db_url)
    gw = EgressGateway(db, EvidenceStore(settings.artifacts_dir), settings.gateway)
    uvicorn.run(create_gateway_app(gw), host=settings.gateway.bind_host, port=settings.gateway.port, log_level="info")


if __name__ == "__main__":  # pragma: no cover
    main()
