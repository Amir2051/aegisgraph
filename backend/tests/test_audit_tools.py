"""Audit chain tamper-evidence, structured-output retries, tool hygiene."""

from __future__ import annotations

import ast
from pathlib import Path

import pytest
from pydantic import BaseModel, ValidationError
from sqlalchemy import update

from app.agents.base import MockLLMProvider, StructuredCaller, StructuredOutputError
from app.config import Tier
from app.db.audit import audit, verify_chain
from app.db.models import AuditLog
from app.tools.builtin.indicators import extract
from app.tools.registry import ToolRegistry
from tests.conftest import make_running_task


async def test_audit_chain_detects_tampering(rt):
    async with rt.db.session() as s:
        for i in range(5):
            await audit(s, agent_id="t", event=f"e{i}", details={"i": i})
    async with rt.db.session() as s:
        ok, bad, head = await verify_chain(s)
    assert ok and bad is None and len(head) == 64

    async with rt.db.session() as s:
        await s.execute(update(AuditLog).where(AuditLog.seq == 3).values(details={"i": 999}))
    async with rt.db.session() as s:
        ok, bad, _ = await verify_chain(s)
    assert not ok and bad == 3


async def test_audit_chain_deletion_detected(rt):
    from sqlalchemy import delete

    async with rt.db.session() as s:
        for i in range(4):
            await audit(s, agent_id="t", event=f"e{i}")
    async with rt.db.session() as s:
        await s.execute(delete(AuditLog).where(AuditLog.seq == 2))
    async with rt.db.session() as s:
        ok, bad, _ = await verify_chain(s)
    assert not ok and bad == 3


class Out(BaseModel):
    value: int


async def test_structured_caller_retries_with_validation_feedback(rt):
    task = await make_running_task(rt)
    answers = iter(["not json", '```json\n{"value": "NaN-ish"}\n```', '```json\n{"value": 7}\n```'])
    prov = MockLLMProvider({"planner": lambda m: next(answers)})
    caller = StructuredCaller(rt.settings, {Tier.HEAVY: prov, Tier.FAST: prov}, rt.db, rt.budget)
    out = await caller.call(task_id=task.id, agent_id="planner", role="planner", system="s", user="u", output=Out)
    assert out.value == 7
    assert len(prov.calls) == 3
    assert "failed validation" in prov.calls[2][1][-1]["content"]


async def test_structured_caller_gives_up(rt):
    task = await make_running_task(rt)
    prov = MockLLMProvider({"planner": lambda m: "{}"})
    caller = StructuredCaller(rt.settings, {Tier.HEAVY: prov, Tier.FAST: prov}, rt.db, rt.budget)
    with pytest.raises(StructuredOutputError):
        await caller.call(task_id=task.id, agent_id="planner", role="planner", system="s", user="u", output=Out)


def test_builtin_tools_have_no_ambient_network_or_exec():
    """Tools may only reach the world through ToolContext."""
    forbidden = {"socket", "subprocess", "httpx", "requests", "urllib.request", "os", "ctypes", "asyncio.subprocess"}
    for path in Path("app/tools/builtin").glob("*.py"):
        tree = ast.parse(path.read_text())
        for node in ast.walk(tree):
            names = []
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                names = [node.module]
            for n in names:
                assert n not in forbidden and n.split(".")[0] not in {"socket", "subprocess", "httpx", "requests", "ctypes"}, f"{path}: imports {n}"


def test_indicator_extraction():
    iocs = extract("from 198.51.100.7 to http://evil.com/x mail bob@corp.example hash e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 CVE-2024-3094 wallet 0x52908400098527886E0F7030069857D2E4169EE7 file app.log")
    assert iocs["ip"] == ["198.51.100.7"]
    assert iocs["url"] == ["http://evil.com/x"]
    assert iocs["cve"] == ["CVE-2024-3094"]
    assert len(iocs["sha256"]) == 1 and "md5" not in iocs
    assert "eth_wallet" in iocs
    assert "app.log" not in iocs.get("domain", [])


def test_registry_rejects_bad_specs_and_loads_mcp():
    from app.config import McpServerConfig

    reg = ToolRegistry()
    reg.load_mcp_servers(
        [McpServerConfig(name="shodan", command=["shodan-mcp"], tools={"host": {"description": "lookup", "input_schema": {"type": "object", "properties": {"ip": {"type": "string"}}, "required": ["ip"]}, "target_params": ["ip"]}})]
    )
    spec = reg.get("mcp.shodan.host")
    assert spec.kind == "mcp" and spec.targets({"ip": "203.0.113.5"}) == ["203.0.113.5"]
    with pytest.raises(ValidationError):  # extra="forbid": unknown params rejected
        spec.validate_params({"ip": "1.1.1.1", "extra": "x"})
    with pytest.raises(ValueError):
        reg.register(spec)
