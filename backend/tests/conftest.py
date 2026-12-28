"""Shared fixtures: an isolated runtime with a deterministic fake internet.

No test touches the real network: the gateway's upstream transport is an
``httpx.MockTransport`` and its resolver is a dict. ``FakeInternet.requests``
records every request that actually *left* the gateway, so tests can assert
that out-of-scope traffic never got out.
"""

from __future__ import annotations

import json
import os
from typing import Any
from urllib.parse import parse_qs

import httpx
import pytest

os.environ["AEGIS_ALLOW_UNSAFE_INPROCESS"] = "1"

from app.agents.base import MockLLMProvider  # noqa: E402
from app.config import Tier, load_settings  # noqa: E402
from app.db.models import Task, TaskStatus  # noqa: E402
from app.orchestrator import build_runtime  # noqa: E402
from app.policy.scope_gate import ScopePolicy  # noqa: E402

RTYPE_CODES = {"A": 1, "NS": 2, "CNAME": 5, "MX": 15, "TXT": 16, "AAAA": 28}

SCOPE = ScopePolicy(
    allow_domains=["example.com", "*.example.com"],
    deny_domains=["admin.example.com"],
    allow_cidrs=["203.0.113.0/24"],
    max_risk_tier="ACTIVE_PROBE",
)


class FakeInternet:
    def __init__(self) -> None:
        self.requests: list[httpx.Request] = []
        self.dns: dict[tuple[str, str], list[str]] = {
            ("example.com", "A"): ["93.184.216.34"],
            ("example.com", "AAAA"): [],
            ("example.com", "MX"): ["10 mail.example.com."],
            ("example.com", "NS"): ["a.iana-servers.net.", "b.iana-servers.net."],
            ("example.com", "TXT"): ['"v=spf1 -all"'],
            ("_dmarc.example.com", "TXT"): [],  # DMARC missing → real finding
            ("www.example.com", "A"): ["93.184.216.34"],
        }
        self.addresses: dict[str, list[str]] = {
            "www.example.com": ["93.184.216.34"],
            "example.com": ["93.184.216.34"],
            "rdap.org": ["104.21.0.1"],
            "cloudflare-dns.com": ["104.16.248.249"],
            "rebind.example.com": ["10.0.0.5"],  # in-scope name → private IP
        }
        self.sites: dict[str, tuple[int, dict[str, str], bytes]] = {
            "https://www.example.com/": (
                200,
                {"server": "nginx/1.18.0", "strict-transport-security": "max-age=63072000", "content-type": "text/html"},
                b"<html><head><title>Example Domain</title></head><body>hi</body></html>",
            ),
        }
        self.rdap = {
            "example.com": {
                "objectClassName": "domain",
                "ldhName": "EXAMPLE.COM",
                "status": ["client delete prohibited"],
                "events": [{"eventAction": "registration", "eventDate": "1995-08-14T04:00:00Z"}],
                "nameservers": [{"ldhName": "A.IANA-SERVERS.NET"}],
                "entities": [{"roles": ["registrar"], "vcardArray": ["vcard", [["fn", {}, "text", "RESERVED-IANA"]]]}],
            }
        }

    async def resolve(self, host: str) -> list[str]:
        if host not in self.addresses:
            raise OSError(f"NXDOMAIN {host}")
        return self.addresses[host]

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        host = request.url.host
        if host == "cloudflare-dns.com":
            q = parse_qs(request.url.query.decode())
            name, rtype = q["name"][0], q["type"][0]
            answers = [{"name": name, "type": RTYPE_CODES[rtype], "data": d} for d in self.dns.get((name, rtype), [])]
            return httpx.Response(200, json={"Status": 0, "Answer": answers})
        if host == "rdap.org":
            key = request.url.path.rsplit("/", 1)[-1]
            if key in self.rdap:
                return httpx.Response(200, json=self.rdap[key])
            return httpx.Response(404, json={"errorCode": 404})
        url = str(request.url)
        if url in self.sites:
            status, headers, body = self.sites[url]
            return httpx.Response(status, headers=headers, content=body)
        return httpx.Response(404, text="not found")

    def hosts_contacted(self) -> set[str]:
        return {r.url.host for r in self.requests}


def make_settings(tmp_path, **overrides):
    base: dict[str, Any] = {
        "env": "test",
        "data_dir": tmp_path,
        "api_key": "test-key",
        "sandbox": {"mode": "inprocess", "timeout_s": 10},
        "lease_seconds": 30,
        "worker_concurrency": 3,
    }
    base.update(overrides)
    return load_settings(**base)


@pytest.fixture
def internet() -> FakeInternet:
    return FakeInternet()


@pytest.fixture
def settings(tmp_path):
    return make_settings(tmp_path)


def mock_providers(heavy_handlers: dict | None = None, fast_handlers: dict | None = None):
    heavy = MockLLMProvider(heavy_handlers or {})
    fast = MockLLMProvider(fast_handlers or {})
    return {Tier.HEAVY: heavy, Tier.FAST: fast}


@pytest.fixture
async def rt(settings, internet):
    runtime = build_runtime(
        settings,
        providers=mock_providers(),
        gateway_transport=httpx.MockTransport(internet.handler),
        gateway_resolver=internet.resolve,
    )
    await runtime.db.create_all()
    yield runtime
    await runtime.db.dispose()


async def make_running_task(rt, scope: ScopePolicy = SCOPE, objective: str = "test objective") -> Task:
    async with rt.db.session() as s:
        t = Task(objective=objective, status=TaskStatus.RUNNING, scope_policy=scope.model_dump(mode="json"))
        s.add(t)
        await s.flush()
        return t


def snapshot_from(messages) -> dict:
    # validation-retry turns append extra messages; the snapshot is always message[1]
    user = messages[1]["content"]
    return json.loads(user.split("\n", 1)[1])
