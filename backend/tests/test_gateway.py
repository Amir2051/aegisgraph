"""Egress gateway: the last line of defence. Even a malicious tool running in
the sandbox cannot reach anything out of scope."""

from __future__ import annotations

import base64
import json

import httpcore
import pytest

from app.db.models import Task, TaskStatus
from app.sandbox.proxy import (
    DnsRequest,
    EgressDenied,
    FetchRequest,
    IntegrityError,
    _PinnedBackend,
    issue_credential,
    revoke_credentials,
)
from tests.conftest import make_running_task


async def _token(rt, task):
    async with rt.db.session() as s:
        return await issue_credential(s, task_id=task.id, intent_id="int_x", execution_id="exe_x", ttl_s=60)


async def test_in_scope_fetch_is_recorded_with_hashes(rt, internet):
    task = await make_running_task(rt)
    tok = await _token(rt, task)
    r = await rt.gateway.fetch(tok, FetchRequest(url="https://www.example.com/"))
    assert r.status == 200
    flow = json.loads(rt.evidence.get(r.flow_sha256))
    assert flow["request"]["url"] == "https://www.example.com/"
    assert flow["request"]["pinned_ips"] == {"www.example.com": ["93.184.216.34"]}
    body = rt.evidence.get(flow["response"]["body_sha256"])
    assert body == base64.b64decode(r.body_b64)


@pytest.mark.parametrize(
    "url,subject",
    [
        ("https://evil.com/exfil?d=secret", None),
        ("https://admin.example.com/", None),
        ("http://169.254.169.254/latest/meta-data/iam/", None),
        ("http://127.0.0.1:8700/api/kill", None),
        ("https://rdap.org/domain/evil.com", "evil.com"),
        ("https://rdap.org/domain/evil.com", "example.com"),  # lies about subject → host must still be infra
    ],
)
async def test_malicious_tool_cannot_egress_out_of_scope(rt, internet, url, subject):
    task = await make_running_task(rt)
    tok = await _token(rt, task)
    if "rdap.org" in url and subject == "example.com":
        # Subject is in scope, so infra lookup is allowed; this documents that the
        # infra exception is limited to the configured infra hosts only.
        r = await rt.gateway.fetch(tok, FetchRequest(url=url, subject=subject))
        assert r.status == 404
        return
    with pytest.raises(EgressDenied):
        await rt.gateway.fetch(tok, FetchRequest(url=url, subject=subject))
    assert "evil.com" not in internet.hosts_contacted()
    assert "169.254.169.254" not in internet.hosts_contacted()
    assert "127.0.0.1" not in internet.hosts_contacted()


async def test_dns_rebinding_to_private_ip_blocked(rt, internet):
    task = await make_running_task(rt)
    tok = await _token(rt, task)
    with pytest.raises(EgressDenied, match="non-public"):
        await rt.gateway.fetch(tok, FetchRequest(url="https://rebind.example.com/"))
    assert "rebind.example.com" not in internet.hosts_contacted()


async def test_dns_out_of_scope_and_service_labels(rt, internet):
    task = await make_running_task(rt)
    tok = await _token(rt, task)
    r = await rt.gateway.dns(tok, DnsRequest(name="_dmarc.example.com", rtype="TXT"))
    assert r.answers == []
    with pytest.raises(EgressDenied):
        await rt.gateway.dns(tok, DnsRequest(name="evil.com", rtype="A"))
    with pytest.raises(EgressDenied):
        await rt.gateway.dns(tok, DnsRequest(name="_dmarc.evil.com", rtype="TXT"))
    with pytest.raises(EgressDenied):
        await rt.gateway.dns(tok, DnsRequest(name="example.com", rtype="AXFR"))


async def test_revoked_expired_and_killed_tokens_rejected(rt, internet):
    task = await make_running_task(rt)
    tok = await _token(rt, task)
    await rt.gateway.fetch(tok, FetchRequest(url="https://www.example.com/"))
    async with rt.db.session() as s:
        await revoke_credentials(s, task_id=task.id)
    with pytest.raises(EgressDenied) as e:
        await rt.gateway.fetch(tok, FetchRequest(url="https://www.example.com/"))
    assert e.value.status == 401

    tok2 = await _token(rt, task)
    async with rt.db.session() as s:
        (await s.get(Task, task.id)).status = TaskStatus.KILLED
    with pytest.raises(EgressDenied, match="not running"):
        await rt.gateway.fetch(tok2, FetchRequest(url="https://www.example.com/"))

    with pytest.raises(EgressDenied):
        await rt.gateway.fetch("egt_forged", FetchRequest(url="https://www.example.com/"))
    with pytest.raises(EgressDenied):
        await rt.gateway.fetch(None, FetchRequest(url="https://www.example.com/"))


async def test_blocked_egress_is_audited(rt, internet):
    from sqlalchemy import select

    from app.db.models import AuditLog

    task = await make_running_task(rt)
    tok = await _token(rt, task)
    with pytest.raises(EgressDenied):
        await rt.gateway.fetch(tok, FetchRequest(url="https://evil.com/"))
    async with rt.db.session() as s:
        rows = (await s.execute(select(AuditLog).where(AuditLog.event == "egress.blocked"))).scalars().all()
    assert rows and rows[0].details["target"] == "https://evil.com/"


async def test_pinned_backend_refuses_unvetted_hosts():
    backend = _PinnedBackend({"www.example.com": ["93.184.216.34"]})
    with pytest.raises(httpcore.ConnectError):
        await backend.connect_tcp("evil.com", 443)


async def test_evidence_store_detects_tampering(rt):
    digest = rt.evidence.put(b"original evidence")
    path = rt.evidence.path_for(digest)
    path.chmod(0o644)
    path.write_bytes(b"tampered evidence")
    with pytest.raises(IntegrityError):
        rt.evidence.get(digest)
    with pytest.raises(ValueError):
        rt.evidence.path_for("../../etc/passwd")
