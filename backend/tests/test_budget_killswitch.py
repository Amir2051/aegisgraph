"""Budget circuit breaker and hard kill-switch."""

from __future__ import annotations

import httpx
from sqlalchemy import select

from app.agents.blackboard import enqueue_intent
from app.agents.worker import Worker
from app.db.models import EgressCredential, Intent, IntentStatus, Task, TaskStatus
from app.killswitch import engage
from app.orchestrator import Orchestrator, build_runtime
from app.sandbox.proxy import EgressDenied, FetchRequest, issue_credential
from tests.conftest import SCOPE, make_running_task, make_settings, mock_providers


def _runtime(tmp_path, internet, heavy=None, **overrides):
    s = make_settings(tmp_path, **overrides)
    return build_runtime(s, providers=mock_providers(heavy), gateway_transport=httpx.MockTransport(internet.handler), gateway_resolver=internet.resolve)


async def test_token_budget_trips_breaker(tmp_path, internet):
    chatty = {"intake": lambda m: {"summary": "x" * 4000, "proposed_scope": SCOPE.model_dump(mode="json"), "goals": ["g"]}, "planner": lambda m: {"intents": [], "done": False}}
    rt = _runtime(tmp_path, internet, chatty, budget={"max_tokens_per_task": 500})
    await rt.db.create_all()
    orch = Orchestrator(rt)
    task = await orch.create_task("probe example.com", SCOPE, autostart=False)  # intake alone burns >500 tokens
    res = await orch.run_to_completion(task.id, timeout=10)
    assert res.status == TaskStatus.HALTED_BUDGET
    async with rt.db.session() as s:
        t = await s.get(Task, task.id)
    assert "token budget" in t.halt_reason
    await orch.shutdown()
    await rt.db.dispose()


async def test_tool_call_rate_limit_trips_breaker(tmp_path, internet):
    rt = _runtime(tmp_path, internet, budget={"max_tool_calls_per_minute": 2})
    await rt.db.create_all()
    Orchestrator(rt)  # constructing it wires budget.on_trip → kill path
    task = await make_running_task(rt)
    async with rt.db.session() as s:
        t = await s.get(Task, task.id)
        for k in range(4):
            await enqueue_intent(rt, s, t, tool="indicator_parser", params={"text": f"ip 203.0.113.{k}"}, agent_id="planner")
    w = Worker(rt, "w")
    for _ in range(4):
        await w.run_once()
    async with rt.db.session() as s:
        t = await s.get(Task, task.id)
        statuses = (await s.execute(select(Intent.status))).scalars().all()
    assert t.status == TaskStatus.HALTED_BUDGET and "rate" in t.halt_reason
    assert statuses.count(IntentStatus.COMPLETED) == 2
    assert IntentStatus.PENDING not in statuses  # everything else cancelled
    await rt.db.dispose()


async def test_kill_switch_cuts_egress_and_cancels_work(rt, internet):
    task = await make_running_task(rt)
    async with rt.db.session() as s:
        t = await s.get(Task, task.id)
        await enqueue_intent(rt, s, t, tool="dns_lookup", params={"domain": "example.com"}, agent_id="planner")
        await enqueue_intent(rt, s, t, tool="http_inspect", params={"url": "https://www.example.com/"}, agent_id="planner")
        tok = await issue_credential(s, task_id=task.id, intent_id="i", execution_id="e", ttl_s=300)
    await rt.gateway.fetch(tok, FetchRequest(url="https://www.example.com/"))  # works before kill

    res = await engage(rt.db, task_id=task.id, reason="red button", actor="operator:test", runner=rt.runner)
    assert res["tasks"] == [task.id] and res["intents_cancelled"] == 2 and res["credentials_revoked"] >= 1

    try:
        await rt.gateway.fetch(tok, FetchRequest(url="https://www.example.com/"))
        raise AssertionError("egress should be revoked")
    except EgressDenied as e:
        assert e.status == 401
    assert await Worker(rt, "w").run_once() is False
    async with rt.db.session() as s:
        assert (await s.get(Task, task.id)).status == TaskStatus.KILLED
        assert all(c.revoked for c in (await s.execute(select(EgressCredential))).scalars())


async def test_kill_switch_interrupts_in_flight_sandbox(rt, internet):
    """A tool blocked mid-execution is cancelled by the runner without its cooperation."""
    import asyncio

    from app.tools.registry import ToolResult

    started = asyncio.Event()
    spec = rt.registry.get("dns_lookup")
    original = spec.run

    async def hang(params, ctx):
        started.set()
        await asyncio.sleep(3600)
        return ToolResult()

    spec.run = hang
    try:
        task = await make_running_task(rt)
        async with rt.db.session() as s:
            t = await s.get(Task, task.id)
            i = await enqueue_intent(rt, s, t, tool="dns_lookup", params={"domain": "example.com"}, agent_id="planner")
        job = asyncio.create_task(Worker(rt, "w").run_once())
        await asyncio.wait_for(started.wait(), 5)
        res = await engage(rt.db, task_id=task.id, reason="stop now", actor="operator:test", runner=rt.runner)
        assert res["sandboxes_killed"] == 1
        await asyncio.wait_for(job, 5)
        async with rt.db.session() as s:
            assert (await s.get(Intent, i.id)).status == IntentStatus.CANCELLED
    finally:
        spec.run = original


async def test_kill_all(rt):
    a = await make_running_task(rt)
    b = await make_running_task(rt)
    res = await engage(rt.db, task_id=None, reason="global stop", actor="operator:test", runner=rt.runner)
    assert set(res["tasks"]) == {a.id, b.id}
